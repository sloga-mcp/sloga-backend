use iso8601_timestamp::Timestamp;
use revolt_database::{
    events::client::EventV1,
    util::audit_reason::AuditLogReason,
    voice::{end_server_calls, VoiceClient},
    Database, User, ValidatedTicket,
};
use revolt_result::{create_error, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Terminate Protected Server
///
/// End a Protected server for abuse, for good: no text, no files and no
/// calls from then on. Running calls are ended. The server stays until its
/// owner deletes it.
///
/// Works whether or not the server was ever granted anything, and may be
/// repeated, which also tries again to end a call that could not be ended.
/// Refused for an ordinary server.
///
/// Requires a privileged account, an MFA ticket and `X-Audit-Log-Reason`.
#[openapi(tag = "E2EE")]
#[post("/servers/<server_id>/terminate")]
pub async fn terminate_server(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    user: User,
    ticket: ValidatedTicket,
    reason: AuditLogReason,
    server_id: String,
) -> Result<EmptyResponse> {
    if !user.privileged {
        return Err(create_error!(NotPrivileged));
    }

    // Bind the MFA ticket to this user
    if ticket.account_id != user.id {
        return Err(create_error!(InvalidToken));
    }

    let reason = reason.validated()?.ok_or_else(|| {
        create_error!(FailedValidation {
            error: "AuditLogReasonRequired".to_string()
        })
    })?;

    // Server ids are ULIDs, and the id goes into the audit line
    if !super::is_plain_id(&server_id) {
        return Err(create_error!(FailedValidation {
            error: "server_id may only contain letters, digits, '-' and '_'".to_string()
        }));
    }

    let server = db.fetch_server(&server_id).await?;
    if !server.protected_mode {
        return Err(create_error!(InvalidOperation));
    }

    log::info!(
        "AUDIT protected_server_terminate: actor={} server={} reason={:?}",
        user.id,
        server.id,
        reason
    );

    // First, so that nobody joins a call again while they are being ended
    db.terminate_server_protection(&server.id, &user.id, &reason, Timestamp::now_utc())
        .await?;

    // Every channel, as stored now. One that fails doesn't keep the others
    // running, nor the event from being sent.
    let calls = end_calls(db, voice_client, &server.id).await;
    EventV1::ServerProtectionChanged {
        server_id: server.id.clone(),
    }
    .p(server.id.clone())
    .await;

    calls.map(|()| EmptyResponse)
}

/// End the call of every channel of a server, recorded or not; the first
/// error once all were tried
async fn end_calls(db: &Database, voice_client: &VoiceClient, server_id: &str) -> Result<()> {
    let channel_ids = db.fetch_channel_ids_by_server(server_id).await?;
    end_server_calls(db, voice_client, server_id, &channel_ids).await
}

#[cfg(test)]
mod tests {
    //! On whichever driver `TEST_DB` names. "Control" says what has to be
    //! taken out of the code for the test to fail.

    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        events::client::EventV1,
        refuse_call_outsider,
        voice::{
            create_voice_state, delete_channel_node, get_voice_channel_members, set_channel_node,
            UserVoiceChannel,
        },
        MlsGroup, MlsGroupKind, MlsMemberDevice, ServerProtectionState, Session,
    };
    use rocket::http::Status;
    use rocket::local::asynchronous::LocalResponse;
    use ulid::Ulid;

    use super::super::tests::{error_type, new_staff, with_own_ticket};
    use crate::routes::servers::protected_state::fixture::{store_server, world, Lists};
    use crate::util::test::{rt, without_comments, TestHarness};

    async fn terminate<'c>(
        harness: &'c TestHarness,
        session: &Session,
        reason: Option<&str>,
        server_id: &str,
    ) -> LocalResponse<'c> {
        let request = harness
            .client
            .post(format!("/admin/servers/{}/terminate", server_id));
        with_own_ticket(harness, request, session, reason)
            .await
            .dispatch()
            .await
    }

    async fn state(harness: &TestHarness, server_id: &str) -> Option<ServerProtectionState> {
        harness
            .db
            .fetch_server_protection(server_id)
            .await
            .expect("read")
            .map(|row| row.state)
    }

    /// Staff who are in no such server end it: calls stop, with a roster or
    /// without one, the open call group is closed, nobody gets into a call
    /// again, and members are told. Once more changes nothing.
    ///
    /// The server's row says who ended it, and why.
    ///
    /// Controls: `terminate_server_protection` dropped (the state, and the
    /// member still gets in); `end_calls` dropped (the roster and the group
    /// stay); the event dropped; the reason not handed on.
    #[test]
    fn ending_a_server_ends_its_calls_and_keeps_everyone_out() {
        rt().block_on(Box::pin(ending_a_server_case()))
    }

    async fn ending_a_server_case() {
        let mut world = world(Lists::First).await;
        let (session, staff) = new_staff(&world.harness).await;
        let member = &world.member.user;
        let lounge = &world.lounge;
        let call = UserVoiceChannel::from_channel(lounge);
        create_voice_state(&call, &member.id, Timestamp::now_utc())
            .await
            .expect("in the call");
        let device = MlsMemberDevice {
            user_id: member.id.clone(),
            device_id: format!("{:032x}", Ulid::new().0),
        };
        let group = MlsGroup {
            id: format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0),
            channel_id: lounge.id().to_string(),
            open: true,
            created_by: device.clone(),
            created_at: Timestamp::now_utc(),
            current_epoch: 0,
            members: vec![device],
            closed_at: None,
            superseded_by: None,
            kind: MlsGroupKind::Call,
            generation: None,
            seat_list_ad_sha256: None,
            pending_removals: vec![],
            member_added: vec![],
            pending_device_removals: vec![],
            signer_lost: None,
            rejoin_readd: vec![],
            history_visible_at_create: None,
        };
        let db = world.harness.db.clone();
        db.create_mls_group(&group, None)
            .await
            .expect("a call group");
        assert!(refuse_call_outsider(&db, member, lounge)
            .await
            .expect("read")
            .is_ok());

        let id = world.server.id.clone();
        let response = terminate(&world.harness, &session, Some("abuse"), &id).await;
        assert_eq!(response.status(), Status::NoContent);
        drop(response);

        assert_eq!(
            state(&world.harness, &id).await,
            Some(ServerProtectionState::Terminated)
        );
        let left = get_voice_channel_members(&call).await.expect("the roster");
        assert!(left.unwrap_or_default().is_empty());
        let open = db
            .fetch_open_mls_group_for_channel(lounge.id(), MlsGroupKind::Call)
            .await
            .expect("read");
        assert!(open.is_none());
        for person in [&world.owner, &world.member] {
            assert!(refuse_call_outsider(&db, &person.user, lounge)
                .await
                .expect("read")
                .is_err());
        }

        let row = db.fetch_server_protection(&id).await.expect("read");
        let ended = row.as_ref().and_then(|row| row.termination.as_ref());
        let ended = ended.expect("who ended it");
        assert_eq!(
            (ended.by.as_str(), ended.reason.as_str()),
            (staff.id.as_str(), "abuse")
        );
        let response = terminate(&world.harness, &session, Some("again"), &id).await;
        assert_eq!(response.status(), Status::NoContent, "once more");
        drop(response);
        let again = db.fetch_server_protection(&id).await.expect("read");
        assert_eq!(
            again
                .as_ref()
                .map(|row| (row.state, row.slot_cap, &row.termination)),
            row.as_ref()
                .map(|row| (row.state, row.slot_cap, &row.termination))
        );
        assert!(db.fetch_member(&id, &staff.id).await.is_err());

        world
            .harness
            .wait_for_event(&id, |event| {
                matches!(
                    event,
                    EventV1::ServerProtectionChanged { server_id } if *server_id == id
                )
            })
            .await;
    }

    /// A call on a node that can't be reached is not ended, and the answer
    /// says so. The server is ended all the same, with its other calls, and
    /// members are told. Once the call can be ended, doing it again finishes.
    ///
    /// Controls: the error of the calls handed back before the event; a
    /// return at the first error in `end_server_calls`.
    #[test]
    fn a_call_that_cannot_be_ended_stops_nothing_else() {
        rt().block_on(Box::pin(a_call_that_cannot_be_ended_case()))
    }

    async fn a_call_that_cannot_be_ended_case() {
        let mut world = world(Lists::First).await;
        let (session, _) = new_staff(&world.harness).await;
        let member = world.member.user.id.clone();
        let id = world.server.id.clone();
        let channels = [&world.lounge, &world.shown, &world.open, &world.hidden];
        let calls = channels.map(UserVoiceChannel::from_channel);
        for call in calls.iter() {
            create_voice_state(call, &member, Timestamp::now_utc())
                .await
                .expect("in the call");
        }
        set_channel_node(&calls[0].id, "test-node-with-no-sfu")
            .await
            .expect("node");

        let response = terminate(&world.harness, &session, Some("abuse"), &id).await;
        let status = response.status();
        let error = error_type(response).await;
        let mut left = Vec::new();
        for call in calls.iter() {
            let roster = get_voice_channel_members(call).await.expect("the roster");
            left.push(roster.unwrap_or_default().len());
        }
        delete_channel_node(&calls[0].id).await.expect("cleanup");

        assert_ne!(status, Status::NoContent);
        assert_eq!(error, "UnknownNode");
        assert_eq!(left, [1, 0, 0, 0]);
        assert_eq!(
            state(&world.harness, &id).await,
            Some(ServerProtectionState::Terminated)
        );
        world
            .harness
            .wait_for_event(&id, |event| {
                matches!(
                    event,
                    EventV1::ServerProtectionChanged { server_id } if *server_id == id
                )
            })
            .await;

        let response = terminate(&world.harness, &session, Some("abuse"), &id).await;
        assert_eq!(response.status(), Status::NoContent, "again");
        drop(response);
        let roster = get_voice_channel_members(&calls[0]).await;
        assert!(roster.expect("the roster").unwrap_or_default().is_empty());
    }

    /// A server that was never granted anything has no row and is ended all
    /// the same, and nothing can be granted to it afterwards.
    ///
    /// Control: refuse without a row.
    #[test]
    fn a_server_that_was_never_granted_is_ended_too() {
        rt().block_on(Box::pin(a_server_that_was_never_granted_case()))
    }

    async fn a_server_that_was_never_granted_case() {
        let harness = TestHarness::new().await;
        let (session, _) = new_staff(&harness).await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = store_server(&harness, &owner).await;
        assert_eq!(state(&harness, &server.id).await, None);

        let response = terminate(&harness, &session, Some("abuse"), &server.id).await;
        assert_eq!(response.status(), Status::NoContent);
        assert_eq!(
            state(&harness, &server.id).await,
            Some(ServerProtectionState::Terminated)
        );
        assert!(harness
            .db
            .upsert_server_grant(&server.id, 10, 4, "staff", Timestamp::now_utc())
            .await
            .is_err());
    }

    /// Refused: anyone who isn't staff, the owner included; no reason, or
    /// one with nothing in it; an id that is none; a missing server; an
    /// ordinary one. The server goes on.
    ///
    /// Controls: each check dropped.
    #[test]
    fn ending_a_server_is_refused() {
        rt().block_on(Box::pin(ending_a_server_is_refused_case()))
    }

    async fn ending_a_server_is_refused_case() {
        let harness = TestHarness::new().await;
        let (session, _) = new_staff(&harness).await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = store_server(&harness, &owner).await;
        let (ordinary, _) = harness.new_server(&owner).await;
        let missing = Ulid::new().to_string();
        let blank = Some("%20%E2%80%8B%0A");
        let abuse = Some("abuse");

        for (session, reason, id, status, error) in [
            (
                &owner_session,
                abuse,
                server.id.as_str(),
                Status::Forbidden,
                "NotPrivileged",
            ),
            (
                &session,
                None,
                server.id.as_str(),
                Status::BadRequest,
                "FailedValidation",
            ),
            (
                &session,
                blank,
                server.id.as_str(),
                Status::BadRequest,
                "FailedValidation",
            ),
            (
                &session,
                abuse,
                "two%0Alines",
                Status::BadRequest,
                "FailedValidation",
            ),
            (
                &session,
                abuse,
                missing.as_str(),
                Status::NotFound,
                "NotFound",
            ),
            (
                &session,
                abuse,
                ordinary.id.as_str(),
                Status::BadRequest,
                "InvalidOperation",
            ),
        ] {
            let response = terminate(&harness, session, reason, id).await;
            assert_eq!(response.status(), status, "{} {:?}", id, reason);
            assert_eq!(error_type(response).await, error, "{} {:?}", id, reason);
        }

        assert_eq!(state(&harness, &server.id).await, None);
        assert_eq!(state(&harness, &ordinary.id).await, None);
    }

    /// A server is ended whatever is switched off, and its state is stored
    /// before any call is ended.
    ///
    /// Controls: ask for a switch; end the calls first.
    #[test]
    fn ending_a_server_asks_for_no_switch_and_stops_joins_first() {
        let source = include_str!("server_terminate.rs");
        let route = source.split("#[cfg(test)]").next().expect("route code");
        let code = without_comments(route);
        for switch in ["config()", "require_", "can_create_protected_servers"] {
            assert!(!code.contains(switch), "the route reads `{}`", switch);
        }

        let first = code.find(".terminate_server_protection(").expect("ended");
        let then = code.find("end_calls(db,").expect("the calls");
        assert!(first < then);
    }
}
