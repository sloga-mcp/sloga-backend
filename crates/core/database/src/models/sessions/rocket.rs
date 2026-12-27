use crate::{
    credential_error_status, credential_lookup_error, fetch_live_session_by_token, Account,
    Database, Session,
};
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
/// The lookup reads the session's account with it. A session whose account
/// is disabled, gone, or confirmed for deletion is answered as an unknown
/// token is, so every guard built on this layer refuses it.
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
struct SessionLookup(Outcome<(Session, Account), Error>);

/// Find the session for the request's `x-session-token` header, and its account
async fn lookup_session(request: &Request<'_>) -> Outcome<(Session, Account), Error> {
    if let Some(token) = request.headers().get("x-session-token").next() {
        let db = request.rocket().state::<Database>().expect("`Database`");

        match fetch_live_session_by_token(db, token).await {
            Ok(found) => Outcome::Success(found),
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

/// This request's lookup: made on the first call, read from the cache after
async fn cached_lookup<'r>(request: &'r Request<'_>) -> &'r SessionLookup {
    // Cached per request: the `Session`, `User`, `Account`, ratelimiter and
    // MFA ticket guards all resolve the session, and should share one lookup
    request
        .local_cache_async(async { SessionLookup(lookup_session(request).await) })
        .await
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RawSession {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match &cached_lookup(request).await.0 {
            Outcome::Success((session, _)) => Outcome::Success(RawSession(session.clone())),
            Outcome::Error(error) => Outcome::Error(error.clone()),
            Outcome::Forward(forward) => Outcome::Forward(*forward),
        }
    }
}

/// The account read by this request's session lookup (same request-local
/// cache as `RawSession`; no second read)
///
/// The outcome's error is the lookup's error, unchanged. No guest rule is
/// applied here: run the `Session` guard first, as the `Account` guard does.
pub(crate) async fn live_account(request: &Request<'_>) -> Outcome<Account, Error> {
    match &cached_lookup(request).await.0 {
        Outcome::Success((_, account)) => Outcome::Success(account.clone()),
        Outcome::Error(error) => Outcome::Error(error.clone()),
        Outcome::Forward(forward) => Outcome::Forward(*forward),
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
    use super::{live_account, refuse_guest, RawSession};
    use crate::{Account, Database, DeletionInfo, EmailVerification, Session};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::{Error, ErrorType};
    use rocket::{
        http::{Header, Status},
        local::asynchronous::{Client, LocalRequest},
        request::Outcome,
    };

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

    // The lookup itself, on a small Rocket that holds only the database. No
    // route is mounted: the guards are run on the request directly.

    /// 2100-01-01
    fn far_future() -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(4_102_444_800_000))
            .unwrap()
    }

    /// An account in good standing
    fn stored_account(id: &str) -> Account {
        Account {
            id: id.to_string(),
            email: format!("{id}@example.test"),
            email_normalised: format!("{id}@example.test"),
            password: "hash".to_string(),
            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        }
    }

    fn stored_session(id: &str, user_id: &str, guest: bool) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token-{id}"),
            ..session(guest)
        }
    }

    async fn local_rocket(db: &Database) -> Client {
        Client::untracked(rocket::build().manage(db.clone()))
            .await
            .expect("a local rocket")
    }

    /// A request that carries `token` as its session token
    fn request_with<'c>(client: &'c Client, token: &str) -> LocalRequest<'c> {
        client
            .get("/")
            .header(Header::new("x-session-token", token.to_string()))
    }

    /// Status and error type of an outcome that must be a refusal
    fn refusal<T>(outcome: Outcome<T, Error>, case: &str) -> (Status, ErrorType) {
        match outcome {
            Outcome::Error((status, error)) => (status, error.error_type),
            other => panic!("{case}: expected a refusal, got {other:?}"),
        }
    }

    /// Fails if: a session is let in while its account is disabled, its
    /// deletion is confirmed, or it has no account row; or such a session
    /// gets another answer than a token nobody holds (a 500 for the missing
    /// row, say).
    #[rocket::async_test]
    async fn session_of_a_refusing_account_is_answered_as_an_unknown_token_is() {
        database_test!(|db| async move {
            let disabled = Account {
                disabled: true,
                ..stored_account("01LOOKUPDISABLEDACCOUNT000")
            };
            let scheduled = stored_account("01LOOKUPSCHEDULEDACCOUNT00");
            for account in [&disabled, &scheduled] {
                db.insert_account(account).await.unwrap();
            }
            // An insert stores no deletion: it has its own write
            db.set_account_deletion(
                &scheduled.id,
                Some(DeletionInfo::Scheduled {
                    after: far_future(),
                }),
            )
            .await
            .unwrap();

            let of_disabled = stored_session("01LOOKUPDISABLEDSESSION000", &disabled.id, false);
            let of_scheduled = stored_session("01LOOKUPSCHEDULEDSESSION00", &scheduled.id, false);
            let orphan = stored_session(
                "01LOOKUPORPHANSESSION00000",
                "01LOOKUPORPHANNOACCOUNT000",
                false,
            );
            for session in [&of_disabled, &of_scheduled, &orphan] {
                db.insert_session(session).await.unwrap();
            }

            let client = local_rocket(&db).await;

            // The control: what a token nobody holds gets
            let local = request_with(&client, "token-nobody-holds");
            let (status, error_type) =
                refusal(local.inner().guard::<RawSession>().await, "unknown token");
            assert_eq!(status, Status::Unauthorized);
            assert!(
                matches!(error_type, ErrorType::InvalidSession),
                "expected InvalidSession, got {error_type:?}"
            );

            for (case, session) in [
                ("disabled", &of_disabled),
                ("deletion scheduled", &of_scheduled),
                ("no account row", &orphan),
            ] {
                let local = request_with(&client, &session.token);
                let request = local.inner();

                for (reader, (status, error_type)) in [
                    (
                        "RawSession",
                        refusal(request.guard::<RawSession>().await, case),
                    ),
                    ("Session", refusal(request.guard::<Session>().await, case)),
                    ("live_account", refusal(live_account(request).await, case)),
                ] {
                    assert_eq!(status, Status::Unauthorized, "{case}: {reader}");
                    assert!(
                        matches!(error_type, ErrorType::InvalidSession),
                        "{case}: {reader}: expected InvalidSession, got {error_type:?}"
                    );
                }
            }
        });
    }

    /// Fails if: a deletion that was asked for and never confirmed signs
    /// the account out; or a guard reads the database again instead of
    /// taking this request's lookup.
    #[rocket::async_test]
    async fn one_lookup_serves_every_reader_of_a_request() {
        database_test!(|db| async move {
            let account = stored_account("01LOOKUPWAITINGACCOUNT0000");
            db.insert_account(&account).await.unwrap();
            db.set_account_deletion(
                &account.id,
                Some(DeletionInfo::WaitingForVerification {
                    token: "deletion-token".to_string(),
                    expiry: far_future(),
                }),
            )
            .await
            .unwrap();

            let held = stored_session("01LOOKUPWAITINGSESSION0000", &account.id, false);
            db.insert_session(&held).await.unwrap();

            let client = local_rocket(&db).await;
            let local = request_with(&client, &held.token);
            let request = local.inner();

            match request.guard::<RawSession>().await {
                Outcome::Success(RawSession(found)) => assert_eq!(found.id, held.id),
                other => panic!("a session of an account in use must pass, got {other:?}"),
            }

            // With the row gone, a second read would find nothing
            db.delete_session(&held.id).await.unwrap();

            match request.guard::<Session>().await {
                Outcome::Success(found) => assert_eq!(found.id, held.id),
                other => panic!("`Session` must take the lookup already made, got {other:?}"),
            }
            match live_account(request).await {
                Outcome::Success(found) => assert_eq!(found.id, account.id),
                other => panic!("`live_account` must take the lookup already made, got {other:?}"),
            }

            // The control: a request that has not looked yet finds no session
            let local = request_with(&client, &held.token);
            let (status, error_type) =
                refusal(local.inner().guard::<RawSession>().await, "deleted row");
            assert_eq!(status, Status::Unauthorized);
            assert!(
                matches!(error_type, ErrorType::InvalidSession),
                "expected InvalidSession, got {error_type:?}"
            );
        });
    }

    /// Fails if: reading the account changes what a guest is told. A guest
    /// session of an account in good standing is still found by the lower
    /// layer and still refused with a 403 by `Session`.
    #[rocket::async_test]
    async fn guest_session_of_a_live_account_is_still_refused_as_a_guest() {
        database_test!(|db| async move {
            let placeholder = crate::util::email::generate_placeholder_email();
            let account = Account {
                email: placeholder.clone(),
                email_normalised: placeholder,
                password_absent: true,
                email_absent: true,
                ..stored_account("01LOOKUPGUESTACCOUNT000000")
            };
            db.insert_account(&account).await.unwrap();

            let held = stored_session("01LOOKUPGUESTSESSION000000", &account.id, true);
            db.insert_session(&held).await.unwrap();

            let client = local_rocket(&db).await;
            let local = request_with(&client, &held.token);
            let request = local.inner();

            match request.guard::<RawSession>().await {
                Outcome::Success(RawSession(found)) => {
                    assert_eq!(found.id, held.id);
                    assert!(found.guest, "the guest mark is kept");
                }
                other => panic!("the lower layer must find a guest session, got {other:?}"),
            }

            let (status, error_type) = refusal(request.guard::<Session>().await, "Session");
            assert_eq!(status, Status::Forbidden);
            assert!(
                matches!(error_type, ErrorType::GuestNotAllowed),
                "expected GuestNotAllowed, got {error_type:?}"
            );

            // The account accessor has no guest rule of its own, which is
            // why its caller runs `Session` first
            match live_account(request).await {
                Outcome::Success(found) => assert_eq!(found.id, account.id),
                other => panic!("the account was read with the session, got {other:?}"),
            }
        });
    }
}
