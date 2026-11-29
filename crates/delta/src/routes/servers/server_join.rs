use revolt_database::{
    util::{noemail_guard, reference::Reference},
    Database, Member, User,
};
use revolt_models::v0::{self, InviteJoinResponse};
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

/// # Join Discoverable Server
///
/// Join a publicly discoverable server without an invite.
///
/// Returns an identical NotFound for "does not exist" and "not discoverable"
/// so this route cannot be used to probe private server ids. Ban enforcement
/// and the max-servers cap come from `Member::create` / `can_acquire_server`,
/// matching the invite join path exactly.
#[openapi(tag = "Discovery")]
#[post("/<target>/join")]
pub async fn join(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
) -> Result<Json<v0::InviteJoinResponse>> {
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    user.can_acquire_server(db).await?;

    let server = target.as_server(db).await?;
    if !server.discoverable {
        return Err(create_error!(NotFound));
    }

    // The welcome server takes only accounts with a confirmed email
    noemail_guard::welcome_join_allowed(db, &user, &server.id).await?;

    let (_, channels) = Member::create(db, &server, &user, None).await?;

    Ok(Json(InviteJoinResponse::Server {
        channels: channels.into_iter().map(|c| c.into()).collect(),
        server: server.into(),
    }))
}

#[cfg(test)]
mod test {
    use crate::routes::onboard::complete::welcome_fixtures::{
        assert_email_required, is_member, new_welcome_id, store_server_as,
    };
    use crate::util::test::TestHarness;
    use revolt_database::{PartialServer, Server, ServerBan, Session};
    use revolt_models::v0;
    use rocket::http::{Header, Status};

    async fn join(harness: &TestHarness, server_id: &str, session: &Session) -> Status {
        harness
            .client
            .post(format!("/servers/{}/join", server_id))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await
            .status()
    }

    #[test]
    fn join_gated_on_discoverable_and_bans() {
        crate::util::test::rt().block_on(join_gated_on_discoverable_and_bans_case())
    }

    async fn join_gated_on_discoverable_and_bans_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, joiner_session, joiner) = harness.new_user().await;
        let (_, banned_session, banned_user) = harness.new_user().await;

        let (server, _) = Server::create(
            &harness.db,
            v0::DataCreateServer {
                name: "Joinable".to_string(),
                ..Default::default()
            },
            &owner,
            true,
        )
        .await
        .expect("`Server`");

        // Not discoverable: identical NotFound (no existence probing).
        assert_eq!(
            join(&harness, &server.id, &joiner_session).await,
            Status::NotFound
        );

        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    discoverable: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("approve listing");

        // Banned users are rejected by Member::create.
        ServerBan::create(&harness.db, &server, &banned_user.id, None)
            .await
            .expect("`ServerBan`");
        assert_eq!(
            join(&harness, &server.id, &banned_session).await,
            Status::Forbidden
        );

        // Plain user joins without an invite.
        assert_eq!(
            join(&harness, &server.id, &joiner_session).await,
            Status::Ok
        );
        assert!(harness
            .db
            .fetch_member(&server.id, &joiner.id)
            .await
            .is_ok());

        // Idempotence guard: joining again conflicts instead of duplicating.
        assert_eq!(
            join(&harness, &server.id, &joiner_session).await,
            Status::Conflict
        );
    }

    /// Regression: `can_acquire_server` used `count <= limit`, letting a
    /// user AT the cap join one more (limit+1 servers total).
    #[test]
    fn join_rejected_at_server_cap() {
        crate::util::test::rt().block_on(join_rejected_at_server_cap_case())
    }

    async fn join_rejected_at_server_cap_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, joiner_session, joiner) = harness.new_user().await;

        let limit = joiner.limits().await.servers;

        // Fill the joiner up to the cap (memberships, not ownership —
        // fetch_server_count counts server_members rows).
        for i in 0..limit {
            let (server, _) = Server::create(
                &harness.db,
                v0::DataCreateServer {
                    name: format!("Filler {}", i),
                    ..Default::default()
                },
                &owner,
                false,
            )
            .await
            .expect("`Server`");

            revolt_database::Member::create(&harness.db, &server, &joiner, None)
                .await
                .expect("`Member`");
        }

        // At the cap: acquiring one more must be rejected...
        assert!(joiner.can_acquire_server(&harness.db).await.is_err());

        // ...including through the discover join route.
        let (extra, _) = Server::create(
            &harness.db,
            v0::DataCreateServer {
                name: "One too many".to_string(),
                ..Default::default()
            },
            &owner,
            false,
        )
        .await
        .expect("`Server`");
        harness
            .db
            .update_server(
                &extra.id,
                &PartialServer {
                    discoverable: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("approve listing");

        assert_eq!(
            join(&harness, &extra.id, &joiner_session).await,
            Status::BadRequest
        );
        assert_eq!(
            harness.db.fetch_server_count(&joiner.id).await.unwrap(),
            limit
        );
    }

    /// Status and parsed body (`Null` when empty or not JSON)
    async fn join_answer(
        harness: &TestHarness,
        server_id: &str,
        session: &Session,
    ) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .post(format!("/servers/{}/join", server_id))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&body).unwrap_or_default())
    }

    #[test]
    fn welcome_server_discover_join_needs_a_confirmed_email() {
        crate::util::test::rt().block_on(async {
            let welcome_id = new_welcome_id();
            let configured = welcome_id.clone();
            revolt_config::overwrite_config(move |settings| {
                settings.features.welcome_server = Some(configured);
            })
            .await;
            welcome_server_discover_join_needs_a_confirmed_email_case(welcome_id).await
        })
    }

    /// With `welcome_id` as the welcome server, listed (nextest only: the
    /// override is per process).
    ///
    /// Fails if: an account with no email joins the welcome server from
    /// discover, is refused with anything but `EmailRequired` /
    /// `join_server`, or is refused another listed server; or an account
    /// with a confirmed email is refused the welcome server.
    async fn welcome_server_discover_join_needs_a_confirmed_email_case(welcome_id: String) {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, no_email_session, no_email) = harness.new_no_email_user().await;
        let (_, session, confirmed) = harness.new_user().await;

        let welcome = store_server_as(&harness, &owner, &welcome_id, true).await;
        let other = store_server_as(&harness, &owner, &new_welcome_id(), true).await;

        let (status, body) = join_answer(&harness, &welcome.id, &no_email_session).await;
        assert_email_required(status, &body, "join_server");
        assert!(!is_member(&harness, &welcome.id, &no_email.id).await);

        let (status, body) = join_answer(&harness, &other.id, &no_email_session).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert!(is_member(&harness, &other.id, &no_email.id).await);

        let (status, body) = join_answer(&harness, &welcome.id, &session).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert!(is_member(&harness, &welcome.id, &confirmed.id).await);
    }
}
