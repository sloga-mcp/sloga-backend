//! Revoke all sessions
//! DELETE /session/all
use revolt_database::{
    tv_cascade, tv_on_sign_out_everywhere, Account, Database, Session, ValidatedTicket,
};
use revolt_result::Result;
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Delete All Sessions
///
/// Delete all active sessions, optionally including current one.
#[openapi(tag = "Session")]
#[delete("/all?<revoke_self>")]
pub async fn revoke_all(
    db: &State<Database>,
    _ticket: ValidatedTicket,
    session: Session,
    account: Account,
    revoke_self: Option<bool>,
) -> Result<EmptyResponse> {
    let ignore = if revoke_self.unwrap_or(false) {
        None
    } else {
        Some(session.id)
    };

    let removed = account.delete_all_sessions(db, ignore).await;

    // Also when that failed: everything that can be signed out is. The first
    // error is the answer, so that the caller can try again.
    let signed_out = tv_cascade(
        "a sign-out everywhere",
        tv_on_sign_out_everywhere(db, &account.id),
    )
    .await;

    removed.and(signed_out).map(|_| EmptyResponse)
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{MFATicket, Totp};
    use rocket::http::{Header, Status};

    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let harness = TestHarness::new().await;
        let (account, session, _) = harness.new_user().await;

        for i in 1..=3 {
            account
                .create_session(&harness.db, format!("session{}", i))
                .await
                .unwrap();
        }

        let ticket = MFATicket::new(account.id.to_string(), true);
        ticket.save(&harness.db).await.unwrap();

        let res = harness.client
            .delete("/auth/session/all?revoke_self=true")
            .header(Header::new("X-Session-Token", session.token))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);
        assert!(harness.db
            .fetch_sessions(&session.user_id)
            .await
            .unwrap()
            .is_empty());
    }

    #[test]
    fn success_not_including_self() {
        crate::util::test::rt().block_on(success_not_including_self_case())
    }

    async fn success_not_including_self_case() {
        let harness = TestHarness::new().await;
        let (account, session, _) = harness.new_user().await;

        for i in 1..=3 {
            account
                .create_session(&harness.db, format!("session{}", i))
                .await
                .unwrap();
        }

        let ticket = MFATicket::new(account.id.to_string(), true);
        ticket.save(&harness.db).await.unwrap();

        let res = harness.client
            .delete("/auth/session/all?revoke_self=false")
            .header(Header::new("X-Session-Token", session.token))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);
        let sessions = harness.db
                .fetch_sessions(&session.user_id)
                .await
                .unwrap();

        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, session.id);
    }

    #[test]
    fn success_mfa() {
        crate::util::test::rt().block_on(success_mfa_case())
    }

    async fn success_mfa_case() {
        let harness = TestHarness::new().await;
        let (mut account, session, _) = harness.new_user().await;

        let totp = Totp::Enabled {
            secret: "secret".to_string(),
        };

        account.mfa.totp_token = totp.clone();
        account.save(&harness.db).await.unwrap();

        for i in 1..=3 {
            account
                .create_session(&harness.db, format!("session{}", i))
                .await
                .unwrap();
        }

        let ticket = MFATicket::new(account.id.to_string(), true);
        ticket.save(&harness.db).await.unwrap();

        let res = harness.client
            .delete("/auth/session/all?revoke_self=true")
            .header(Header::new("X-Session-Token", session.token))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);
        assert!(harness.db
            .fetch_sessions(&session.user_id)
            .await
            .unwrap()
            .is_empty());
    }

    #[test]
    fn success_not_including_self_mfa() {
        crate::util::test::rt().block_on(success_not_including_self_mfa_case())
    }

    async fn success_not_including_self_mfa_case() {
        let harness = TestHarness::new().await;
        let (mut account, session, _) = harness.new_user().await;

        let totp = Totp::Enabled {
            secret: "secret".to_string(),
        };

        account.mfa.totp_token = totp.clone();
        account.save(&harness.db).await.unwrap();

        for i in 1..=3 {
            account
                .create_session(&harness.db, format!("session{}", i))
                .await
                .unwrap();
        }

        let ticket = MFATicket::new(account.id.to_string(), true);
        ticket.save(&harness.db).await.unwrap();

        let res = harness.client
            .delete("/auth/session/all?revoke_self=false")
            .header(Header::new("X-Session-Token", session.token))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);
        let sessions = harness.db
                .fetch_sessions(&session.user_id)
                .await
                .unwrap();

        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, session.id);
    }

    #[test]
    fn fail_mfa() {
        crate::util::test::rt().block_on(fail_mfa_case())
    }

    async fn fail_mfa_case() {
        let harness = TestHarness::new().await;
        let (mut account, session, _) = harness.new_user().await;

        let totp = Totp::Enabled {
            secret: "secret".to_string(),
        };

        account.mfa.totp_token = totp.clone();
        account.save(&harness.db).await.unwrap();

        let res = harness.client
            .delete("/auth/session/all")
            .header(Header::new("X-Session-Token", session.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Unauthorized);
    }
}

/// What signing out everywhere, a password reset and a password change do to
/// the TVs, apps and home servers of an account
#[cfg(test)]
pub(crate) mod tv_tests {
    use crate::{rocket, util::test::TestHarness};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{
        mongodb::bson::{doc, Document},
        now_ms, Account, Database, MFATicket, MongoDb, PasswordReset, Session, TvDevice,
        TvDeviceKind, TvNoticeKind, TvServer, TvServerState,
    };
    use revolt_result::{Error, ErrorType};
    use rocket::http::{ContentType, Header, Status};

    /// A route that signs out, or changes the password
    #[derive(Debug, Clone, Copy)]
    enum Route {
        RevokeAll { revoke_self: bool },
        Reset { remove_sessions: bool },
        Change,
    }

    /// Store a home server, a TV and an app for a user
    pub(crate) async fn link(harness: &TestHarness, user_id: &str) {
        let server = TvServer {
            id: format!("server-{user_id}"),
            owner_id: user_id.to_string(),
            name: "Home".to_string(),
            label: format!("label-{user_id}"),
            credential_hash: format!("credential-{user_id}"),
            public_key: "key".to_string(),
            key_fingerprint: "fingerprint".to_string(),
            state: TvServerState::Active,
            desired_version: 1,
            desired_digest: String::new(),
            acked_version: 1,
            high_port: 20_001,
            port: None,
            version: "1.0.0".to_string(),
            created_at: 1_000,
            last_seen: None,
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
        assert!(harness.db.insert_tv_server(&server).await.unwrap());

        for (kind, name) in [(TvDeviceKind::Tv, "tv"), (TvDeviceKind::App, "app")] {
            let id = format!("{name}-{user_id}");
            let device = TvDevice {
                id: id.clone(),
                user_id: user_id.to_string(),
                kind,
                credential_hash: (kind == TvDeviceKind::Tv).then(|| id.clone()),
                session_id: (kind == TvDeviceKind::App).then_some(id),
                name: "Device".to_string(),
                created_at: 1_000,
                last_seen: 1_000,
            };
            assert!(harness.db.insert_tv_device(&device).await.unwrap());
        }
    }

    /// How many devices a user has, and which notices their server has. The
    /// credential of the TV works as long as there are devices.
    pub(crate) async fn state(harness: &TestHarness, user_id: &str) -> (usize, Vec<TvNoticeKind>) {
        let devices = harness.db.fetch_tv_devices_by_user(user_id).await.unwrap();
        let tv = harness
            .db
            .fetch_tv_device_by_credential(&format!("tv-{user_id}"))
            .await
            .unwrap();
        assert_eq!(tv.is_some(), !devices.is_empty());
        let server = harness
            .db
            .fetch_tv_server(&format!("server-{user_id}"))
            .await
            .unwrap();
        assert_eq!(server.state, TvServerState::Active, "it stays linked");

        let now = now_ms();
        for notice in &server.notices {
            assert!((now - 60_000..=now).contains(&notice.at));
        }
        let kinds = server.notices.iter().map(|notice| notice.kind).collect();
        (devices.len(), kinds)
    }

    /// Call the route for an account, with a valid ticket, token or password
    /// or without one
    async fn send(
        harness: &TestHarness,
        account: &mut Account,
        session: &Session,
        route: Route,
        valid: bool,
    ) -> Status {
        let client = &harness.client;

        let request = match route {
            Route::RevokeAll { revoke_self } => {
                let ticket = MFATicket::new(account.id.to_string(), valid);
                ticket.save(&harness.db).await.unwrap();
                client
                    .delete(format!("/auth/session/all?revoke_self={revoke_self}"))
                    .header(Header::new("X-MFA-Ticket", ticket.token))
            }
            Route::Reset { remove_sessions } => {
                let token = TestHarness::rand_string();
                account.password_reset = Some(PasswordReset {
                    token: token.clone(),
                    expiry: Timestamp::now_utc() + Duration::seconds(100),
                });
                account.save(&harness.db).await.unwrap();
                client.patch("/auth/account/reset_password").body(
                    json!({
                        "token": if valid { token.as_str() } else { "a wrong one" },
                        "password": "valid-password",
                        "remove_sessions": remove_sessions
                    })
                    .to_string(),
                )
            }
            Route::Change => client.patch("/auth/account/change/password").body(
                json!({
                    "password": "valid-password",
                    "current_password": if valid { "password_insecure" } else { "a wrong one" }
                })
                .to_string(),
            ),
        };

        request
            .header(ContentType::JSON)
            .header(Header::new("X-Session-Token", session.token.clone()))
            .dispatch()
            .await
            .status()
    }

    /// Put a view in place of a collection: it reads the same, and every write
    /// to it fails
    pub(crate) async fn make_read_only(mongo: &MongoDb, col: &str) {
        rename(mongo, col, &format!("kept_{col}")).await;
        mongo
            .db()
            .run_command(doc! {
                "create": col,
                "viewOn": format!("kept_{col}"),
                "pipeline": [],
            })
            .await
            .unwrap();
    }

    pub(crate) async fn make_writable(mongo: &MongoDb, col: &str) {
        mongo.col::<Document>(col).drop().await.unwrap();
        rename(mongo, &format!("kept_{col}"), col).await;
    }

    async fn rename(mongo: &MongoDb, from: &str, to: &str) {
        let name = &mongo.1;
        mongo
            .database("admin")
            .run_command(doc! {
                "renameCollection": format!("{name}.{from}"),
                "to": format!("{name}.{to}"),
            })
            .await
            .unwrap();
    }

    async fn check(route: Route, devices: usize, notice: TvNoticeKind) {
        let harness = TestHarness::new().await;
        let (other, _, _) = harness.new_user().await;
        link(&harness, &other.id).await;

        let (mut account, session, _) = harness.new_user().await;
        link(&harness, &account.id).await;

        // A refused request does nothing
        let status = send(&harness, &mut account, &session, route, false).await;
        assert_ne!(status, Status::NoContent, "{route:?}");
        assert_eq!(state(&harness, &account.id).await, (2, vec![]), "{route:?}");

        let status = send(&harness, &mut account, &session, route, true).await;
        assert_eq!(status, Status::NoContent, "{route:?}");
        assert_eq!(
            state(&harness, &account.id).await,
            (devices, vec![notice]),
            "{route:?}"
        );

        assert_eq!(state(&harness, &other.id).await, (2, vec![]), "{route:?}");
    }

    #[test]
    fn signing_out_everywhere_signs_out_the_tvs() {
        crate::util::test::rt().block_on(async {
            for revoke_self in [true, false] {
                let route = Route::RevokeAll { revoke_self };
                check(route, 0, TvNoticeKind::SignedOutEverywhere).await;
            }
        })
    }

    #[test]
    fn a_reset_that_signs_out_everywhere_signs_out_the_tvs() {
        let route = Route::Reset {
            remove_sessions: true,
        };
        crate::util::test::rt().block_on(check(route, 0, TvNoticeKind::SignedOutEverywhere))
    }

    #[test]
    fn a_reset_that_keeps_the_sessions_keeps_the_tvs() {
        let route = Route::Reset {
            remove_sessions: false,
        };
        crate::util::test::rt().block_on(check(route, 2, TvNoticeKind::PasswordChanged))
    }

    #[test]
    fn a_password_change_keeps_the_tvs() {
        crate::util::test::rt().block_on(check(Route::Change, 2, TvNoticeKind::PasswordChanged))
    }

    /// A sign-out everywhere that fails in part does the rest, answers with
    /// the first error, and can be repeated. MongoDB only, where that can be
    /// made to happen.
    #[test]
    fn a_sign_out_that_fails_in_part_says_so_and_can_be_repeated() {
        crate::util::test::rt().block_on(async {
            let notice = vec![TvNoticeKind::SignedOutEverywhere];

            for (broken, failed, devices) in [
                (&["tv_devices"][..], "tv_devices", 2),
                (&["sessions"][..], "sessions", 0),
                (&["sessions", "tv_devices"][..], "sessions", 2),
            ] {
                let harness = TestHarness::new().await;
                let Database::MongoDb(mongo) = &harness.db else {
                    return;
                };
                let (mut account, session, _) = harness.new_user().await;
                account
                    .create_session(&harness.db, "Second device".to_string())
                    .await
                    .unwrap();
                link(&harness, &account.id).await;
                for col in broken {
                    make_read_only(mongo, col).await;
                }

                let ticket = MFATicket::new(account.id.to_string(), true);
                ticket.save(&harness.db).await.unwrap();
                let answer = harness
                    .client
                    .delete("/auth/session/all")
                    .header(Header::new("X-MFA-Ticket", ticket.token))
                    .header(Header::new("X-Session-Token", session.token.clone()))
                    .dispatch()
                    .await;
                assert_eq!(answer.status(), Status::InternalServerError, "{broken:?}");
                let error = answer.into_json::<Error>().await.unwrap().error_type;
                assert!(
                    matches!(&error, ErrorType::DatabaseError { collection, .. } if collection == failed),
                    "{:?}: {:?}",
                    broken,
                    error
                );
                assert_eq!(
                    state(&harness, &account.id).await,
                    (devices, notice.clone()),
                    "{broken:?}"
                );
                let sessions = harness.db.fetch_sessions(&account.id).await.unwrap();
                let left = if broken.contains(&"sessions") { 2 } else { 1 };
                assert_eq!(sessions.len(), left, "{broken:?}");

                for col in broken {
                    make_writable(mongo, col).await;
                }
                let route = Route::RevokeAll { revoke_self: false };
                let status = send(&harness, &mut account, &session, route, true).await;
                assert_eq!(status, Status::NoContent, "{broken:?}");
                assert_eq!(state(&harness, &account.id).await, (0, notice.clone()));
                let sessions = harness.db.fetch_sessions(&account.id).await.unwrap();
                assert_eq!(sessions.len(), 1, "{broken:?}");
            }
        })
    }

    /// A password change or reset stays a success when the servers and
    /// devices cannot be written. MongoDB only, as above.
    #[test]
    fn a_new_password_stands_when_the_tvs_cannot_be_signed_out() {
        crate::util::test::rt().block_on(async {
            for route in [
                Route::Reset {
                    remove_sessions: true,
                },
                Route::Reset {
                    remove_sessions: false,
                },
                Route::Change,
            ] {
                let harness = TestHarness::new().await;
                let Database::MongoDb(mongo) = &harness.db else {
                    return;
                };
                let (mut account, session, _) = harness.new_user().await;
                link(&harness, &account.id).await;
                for col in ["tv_servers", "tv_devices"] {
                    make_read_only(mongo, col).await;
                }

                let status = send(&harness, &mut account, &session, route, true).await;
                assert_eq!(status, Status::NoContent, "{route:?}");
                assert_eq!(
                    state(&harness, &account.id).await,
                    (2, vec![]),
                    "the control: nothing could be written"
                );
                let account = harness.db.fetch_account(&account.id).await.unwrap();
                assert!(account.verify_password("valid-password").is_ok());
            }
        })
    }
}
