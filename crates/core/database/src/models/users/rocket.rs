use revolt_result::{note_guard_refusal, Error, ErrorType};
use rocket::http::Status;
use rocket::request::{self, FromRequest, Outcome, Request};

use crate::{credential_error_status, credential_lookup_error, Database, Session, User};

/// What the `User` guard resolved for this request
///
/// Rocket's request cache is keyed by type. This type is private to the
/// file so that no other guard can fill or read the slot: a guard that lets
/// guests in must never be able to hand its user to this one.
struct GuardedUser(Result<User, Error>);

/// Refuse a guest account, whichever credential it arrived with
fn refuse_guest(user: User) -> Result<User, Error> {
    if user.is_guest() {
        Err(create_error!(GuestNotAllowed))
    } else {
        Ok(user)
    }
}

/// Status for an error from this guard
///
/// A guest refusal is a 403. It must not be a 401 (that signs the client
/// out) and it is not a server fault. Everything else is unchanged: 401 for
/// `InvalidSession`, 500 for the rest.
fn guard_error_status(error: &Error) -> Status {
    if matches!(error.error_type, ErrorType::GuestNotAllowed) {
        Status::Forbidden
    } else {
        credential_error_status(error)
    }
}

/// Find the user behind the request's bot token or session token
async fn resolve_user(request: &Request<'_>) -> Result<User, Error> {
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
            .map_err(credential_lookup_error)?;

        let user = db
            .fetch_user(&bot.id)
            .await
            .map_err(credential_lookup_error)?;

        // A bot is never a guest. Should the two ever meet on one row, the
        // guest rule wins.
        refuse_guest(user)
    } else {
        match request.guard::<Session>().await {
            Outcome::Success(session) => {
                // The Session guard refuses a guest session before this
                // point. Checked again here so that this guard does not
                // depend on it.
                if session.guest {
                    return Err(create_error!(GuestNotAllowed));
                }

                let user = db
                    .fetch_user(&session.user_id)
                    .await
                    .map_err(credential_lookup_error)?;

                // The mark on the session is only the fast path. A guest
                // account behind an unmarked session is refused as well.
                refuse_guest(user)
            }
            // No credential at all: keep answering 401 InvalidSession, as before
            Outcome::Error((_, e)) if matches!(e.error_type, ErrorType::MissingHeaders) => {
                Err(create_error!(InvalidSession))
            }
            // The Session guard has already classified this error, a guest
            // refusal included
            Outcome::Error((_, e)) => Err(e),
            // Unreachable today: the Session guard never forwards
            Outcome::Forward(_) => Err(create_error!(InvalidSession)),
        }
    }
}

/// Signed-in user or bot. Guests are never let through.
///
/// A guest is refused with 403 `GuestNotAllowed` in every case:
/// - the session is marked as a guest session (the `Session` guard refuses
///   it, and that refusal is passed on as it is);
/// - the session is not marked, but the user it belongs to is a guest;
/// - a bot token leads to a user that is marked as a guest.
///
/// The mark on the session only saves a lookup. The mark on the user is
/// always checked too, so a guest account can never get in through a session
/// that was created without the mark.
///
/// Any route that takes `User` is therefore closed to guests. A route that
/// is meant to let a guest in has to ask for one of the two guards that
/// accept guests instead: `GuestOrUser`, or `GuestOrUserSession` where the
/// route needs the session as well.
///
/// Rocket answers a failed guard with a page of its own, so a refusal is
/// noted on the request first: the 403 catcher then tells the client it was
/// refused as a guest. Nothing but a guest refusal is kept by the note.
///
/// The result is cached for the request, so the user is looked up once
/// however many guards ask for it.
#[rocket::async_trait]
impl<'r> FromRequest<'r> for User {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {
        let user: &GuardedUser = request
            .local_cache_async(async { GuardedUser(resolve_user(request).await) })
            .await;

        match &user.0 {
            Ok(user) => Outcome::Success(user.clone()),
            Err(e) => {
                note_guard_refusal(request, e);
                Outcome::Error((guard_error_status(e), e.clone()))
            }
        }
    }
}

// These cover the two rules the guard is built from. The guard itself, and
// what a refused guest is sent, is run on a small Rocket in the tests of
// `guest_guard.rs`.
#[cfg(test)]
mod tests {
    use super::*;

    fn guest_user(expires_at: iso8601_timestamp::Timestamp) -> User {
        User {
            id: "01GUARDGUESTUSER0000000000".to_string(),
            guest: Some(crate::GuestInfo {
                expires_at,
                server: "01GUARDGUESTSERVER00000000".to_string(),
                upgrading: None,
            }),
            ..Default::default()
        }
    }

    fn assert_guest_refused(result: Result<User, Error>, case: &str) {
        match result {
            Err(error) => assert!(
                matches!(error.error_type, ErrorType::GuestNotAllowed),
                "{case}: expected GuestNotAllowed, got {:?}",
                error.error_type
            ),
            Ok(user) => panic!("{case}: expected GuestNotAllowed, got user {}", user.id),
        }
    }

    #[test]
    fn guest_user_row_is_refused() {
        // 2100-01-01
        let far_future = iso8601_timestamp::Timestamp::UNIX_EPOCH
            .checked_add(iso8601_timestamp::Duration::milliseconds(4_102_444_800_000))
            .unwrap();

        assert_guest_refused(refuse_guest(guest_user(far_future)), "live guest");
        assert_guest_refused(
            refuse_guest(guest_user(iso8601_timestamp::Timestamp::UNIX_EPOCH)),
            "expired guest",
        );
    }

    #[test]
    fn ordinary_user_row_is_let_through() {
        let user = User {
            id: "01GUARDORDINARYUSER0000000".to_string(),
            ..Default::default()
        };

        match refuse_guest(user) {
            Ok(user) => assert_eq!(user.id, "01GUARDORDINARYUSER0000000"),
            Err(error) => panic!("expected the user, got {:?}", error.error_type),
        }
    }

    #[test]
    fn guest_refusal_is_forbidden() {
        assert_eq!(
            guard_error_status(&create_error!(GuestNotAllowed)),
            Status::Forbidden
        );
    }

    #[test]
    fn other_statuses_are_unchanged() {
        assert_eq!(
            guard_error_status(&create_error!(InvalidSession)),
            Status::Unauthorized
        );
        assert_eq!(
            guard_error_status(&create_error!(InternalError)),
            Status::InternalServerError
        );
        assert_eq!(
            guard_error_status(&create_database_error!("find_one", "users")),
            Status::InternalServerError
        );
    }
}
