use revolt_database::{
    util::{
        audit_reason::AuditLogReason,
        guest_teardown::{finish_guest_removal, GuestRemovalCause, GuestScope},
        permissions::DatabasePermissionQuery,
        reference::Reference,
    },
    voice::{remove_user_from_server_voice, VoiceClient},
    AuditLogAction, AuditLogDraft, AuditLogEntry, Database, RemovalIntention, User,
};
use revolt_permissions::{calculate_server_permissions, ChannelPermission};
use revolt_result::{create_error, ErrorType, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Kick Member
///
/// Removes a member from the server.
#[openapi(tag = "Server Members")]
#[delete("/<server_id>/members/<member_id>")]
pub async fn kick(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    user: User,
    server_id: Reference<'_>,
    member_id: Reference<'_>,
    reason: AuditLogReason,
) -> Result<EmptyResponse> {
    // Validated before anything else: a too-long reason must refuse the
    // kick, never answer 400 after it.
    let reason = reason.validated()?;

    let server = server_id.as_server(db).await?;

    if member_id.id == user.id {
        return Err(create_error!(CannotRemoveYourself));
    }

    if member_id.id == server.owner {
        return Err(create_error!(InvalidOperation));
    }

    let mut query = DatabasePermissionQuery::new(db, &user).server(&server);
    calculate_server_permissions(&mut query)
        .await
        .throw_if_lacking_channel_permission(ChannelPermission::KickMembers)?;

    let member = member_id.as_member(db, &server.id).await?;
    if member.get_ranking(query.server_ref().as_ref().unwrap())
        <= query.get_member_rank().unwrap_or(i64::MIN)
    {
        return Err(create_error!(NotElevated));
    }

    // Protected channels 6.3 (S2-D20, O-2): after the rank check, before
    // anything is written. Not keyed on the target's seat.
    refuse_removal_without_reason(db, &server.id, reason.as_deref()).await?;

    // An error here is a kick that did not happen (the membership is still
    // in place, nothing to record or evict: a retry runs it all again). A
    // kick that went through but whose second seat release failed is handed
    // back as `ReleasePending` (protected channels 6.3, decision 11 (W2)):
    // the membership is gone, so the record and the eviction below still
    // run, and the release's error is answered after them.
    let removal = member
        .remove_with_outcome(db, &server, RemovalIntention::Kick, false)
        .await?;

    // Recorded once the kick is durable and BEFORE the eviction: a failed
    // eviction answers an error, but the kick it follows still happened. The
    // self-kick was refused above, so the actor is never the target.
    AuditLogEntry::record(
        db,
        AuditLogDraft {
            server: server.id.clone(),
            actor: Some(user.id.clone()),
            action: AuditLogAction::MemberKick,
            target: Some(member_id.id.to_string()),
            reason,
            ..Default::default()
        },
    )
    .await;

    // The membership is removed FIRST, so a rejoin racing this eviction is
    // refused by the join-time membership re-check (AFK S-3 D-3). Every call
    // in the server is reached, not only the one the per-server pointer names
    // (S-3 F-3).
    //
    // Residual (S-3 D-2): an eviction that fails here answers an error AFTER
    // the kick is durable, and a retried kick then answers NotFound, since
    // the target is no longer a member, so the retry cannot re-run the
    // eviction. The recovery is a ban, which evicts non-members too.
    remove_user_from_server_voice(db, voice_client, &server, member_id.id).await?;

    // A kicked guest has nowhere else to be: its account, its sessions and
    // what it wrote here go with it, recorded in the kicker's name. Only a
    // guest of this server, which the scope holds it to. For any other
    // account this does nothing. It never fails the kick: the removal above
    // already ended the guest's time, and what is left undone here is
    // finished by the purge task.
    finish_guest_removal(
        db,
        voice_client,
        member_id.id,
        GuestScope::Server(&server.id),
        GuestRemovalCause::Kicked,
        Some(user.id.as_str()),
    )
    .await;

    // A failed second seat release fails the kick (500), now that it is
    // recorded and the target evicted. The seat it left shows to the owner
    // as `seated_without_access`; a ban releases it, and so does a rejoin.
    removal.into_result()?;

    Ok(EmptyResponse)
}

/// `RemovalReasonRequired` for a kick or ban without a reason in a server
/// with at least one protected channel (protected channels 6.3, S2-D20).
/// `reason` is the route's sanitized reason; a blank one counts as none.
///
/// Never keyed on the target (O-2): a refusal only for seated targets would
/// tell a moderator who cannot view the channel whether the target holds a
/// seat. What the refusal does reveal, that the server has a protected
/// channel, is residual R26.
///
/// "Protected channel" is the channel's `protected` flag, the read the
/// client's reason prompt uses (S2-D40), so an entitlement granted to a
/// channel that was never protected requires nothing. The channels looked
/// at are the server's entitlements: protect needs an Active entitlement of
/// the channel's server, and only the channel's delete cascade removes one,
/// so every protected channel of the server is among them, and a server
/// without one costs a single read. An entitlement whose channel is gone is
/// skipped; any other read error is returned, so the removal is refused
/// rather than let through on an unreadable channel. With a reason nothing
/// is read.
pub(crate) async fn refuse_removal_without_reason(
    db: &Database,
    server_id: &str,
    reason: Option<&str>,
) -> Result<()> {
    if reason.is_some_and(|reason| !reason.trim().is_empty()) {
        return Ok(());
    }

    for channel_id in db.fetch_entitled_channel_ids(server_id).await? {
        match db.fetch_channel(&channel_id).await {
            Ok(channel) if channel.is_protected() => {
                return Err(create_error!(RemovalReasonRequired));
            }
            Ok(_) => {}
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

#[cfg(test)]
mod test {
    use crate::util::test::TestHarness;
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        voice::{
            create_voice_state, delete_channel_voice_state, get_user_voice_channel_in_server,
            get_voice_channel_members, is_in_voice_channel, record_voice_connection,
            recorded_voice_connections, set_channel_node, UserVoiceChannel,
        },
        AuditLogAction, AuditLogEntry, Channel, Database, Member, PartialMember, PartialRole, Role,
        Server, User,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};

    // ---- behavior (needs RabbitMQ and Redis) ------------------------------
    //
    // Compile-only on a box without those services, like every other route
    // test. The eviction is observed through the ghost of an ended call: a
    // channel with NO node pinned, which `remove_user_from_server_voice`
    // reaches through the per-server pointer and tears down from the
    // recorded connections, with no SFU involved.

    /// A node name deliberately absent from `Revolt.toml`: an eviction
    /// addressed to it fails with `UnknownNode` before any network.
    const ABSENT_NODE: &str = "test-node-with-no-sfu";

    async fn voice_channel(harness: &TestHarness, server: &Server, name: &str) -> Channel {
        Channel::create_server_channel(
            &harness.db,
            &mut server.clone(),
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: name.to_string(),
                description: None,
                nsfw: Some(false),
                spoiler: None,
                voice: Some(v0::VoiceInformation {
                    max_users: None,
                    disabled: false,
                    ..Default::default()
                }),
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("voice channel")
    }

    /// A join as voice-ingress records it: the connection first, then the
    /// state, created only for the user's first connection.
    async fn join_recorded(uvc: &UserVoiceChannel, user_id: &str, sid: &str, identity: &str) {
        if record_voice_connection(uvc, user_id, sid, identity)
            .await
            .expect("record")
        {
            create_voice_state(uvc, user_id, Timestamp::now_utc())
                .await
                .expect("voice state");
        }
    }

    /// Whether any trace of `user_id` is left in `uvc`: a recorded
    /// connection, `vc:` membership, `vc_members:` membership, or the
    /// per-server pointer naming this channel.
    async fn voice_traces(uvc: &UserVoiceChannel, user_id: &str) -> (usize, bool, bool, bool) {
        let recorded = recorded_voice_connections(uvc, user_id)
            .await
            .expect("recorded read")
            .len();
        let listed = is_in_voice_channel(user_id, uvc).await.expect("vc read");
        let member = get_voice_channel_members(uvc)
            .await
            .expect("members read")
            .is_some_and(|members| members.iter().any(|id| id == user_id));
        let pointer = get_user_voice_channel_in_server(
            user_id,
            uvc.server_id.as_deref().expect("a server channel"),
        )
        .await
        .expect("pointer read")
        .as_deref()
            == Some(uvc.id.as_str());
        (recorded, listed, member, pointer)
    }

    async fn kick<'a>(
        harness: &'a TestHarness,
        token: &str,
        server_id: &str,
        target_id: &str,
    ) -> rocket::local::asynchronous::LocalResponse<'a> {
        harness
            .client
            .delete(format!("/servers/{server_id}/members/{target_id}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await
    }

    /// `kick` with an `X-Audit-Log-Reason` header, sent as given (the
    /// client percent-encodes it).
    async fn kick_with_reason<'a>(
        harness: &'a TestHarness,
        token: &str,
        server_id: &str,
        target_id: &str,
        reason: &str,
    ) -> rocket::local::asynchronous::LocalResponse<'a> {
        harness
            .client
            .delete(format!("/servers/{server_id}/members/{target_id}"))
            .header(Header::new("x-session-token", token.to_string()))
            .header(Header::new("X-Audit-Log-Reason", reason.to_string()))
            .dispatch()
            .await
    }

    async fn assert_rejected(
        response: rocket::local::asynchronous::LocalResponse<'_>,
        status: Status,
        error_type: &str,
    ) {
        assert_eq!(response.status(), status);
        let body = response.into_string().await.unwrap_or_default();
        assert!(
            body.contains(error_type),
            "expected a {} error, got: {}",
            error_type,
            body
        );
    }

    /// Every audit log entry of `server_id`, newest first.
    async fn audit_entries(harness: &TestHarness, server_id: &str) -> Vec<AuditLogEntry> {
        harness
            .db
            .fetch_audit_log(server_id, None, 50, None, None)
            .await
            .expect("audit log read")
    }

    /// A role with explicit rank and permissions. `Role::create` derives the
    /// rank from the (stale) server passed in, so it is set here instead.
    async fn ranked_role(harness: &TestHarness, server: &Server, rank: i64, allow: i64) -> Role {
        let mut role = harness
            .new_role(server, rank, Some(OverrideField { a: allow, d: 0 }))
            .await;
        role.update(
            &harness.db,
            &server.id,
            PartialRole {
                rank: Some(rank),
                ..Default::default()
            },
            Vec::new(),
        )
        .await
        .expect("role rank");
        role
    }

    async fn member_with_role(harness: &TestHarness, server: &Server, user: &User, role: &Role) {
        let (mut member, _) = Member::create(&harness.db, server, user, None)
            .await
            .expect("member");
        member
            .update(
                &harness.db,
                PartialMember {
                    roles: Some(vec![role.id.clone()]),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("role");
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kick_evicts_the_member() {
        crate::util::test::rt().block_on(a_kick_evicts_the_member_case())
    }

    /// AFK S-3 F-3: a kicked member's connections in the server's calls are
    /// torn down, here a ghost of an ended call with two recorded
    /// connections. Mutation: the eviction removed.
    async fn a_kick_evicts_the_member_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, user_a) = harness.new_user().await; // owner
        let (_b, _session_b, user_b) = harness.new_user().await; // target
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let channel = voice_channel(&harness, &server, "Ended").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &user_b.id, "PA_kick_bare", &user_b.id).await;
        join_recorded(
            &uvc,
            &user_b.id,
            "PA_kick_device",
            &format!("{}:DEV", user_b.id),
        )
        .await;
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (2, true, true, true),
            "the ghost is in place"
        );

        let response = kick(&harness, &session_a.token, &server.id, &user_b.id).await;
        assert_eq!(response.status(), Status::NoContent, "the kick succeeds");

        assert!(harness
            .db
            .fetch_member(&server.id, &user_b.id)
            .await
            .is_err());
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (0, false, false, false),
            "the kicked member's ghost must be torn down"
        );

        delete_channel_voice_state(&uvc, &[user_b.id.clone()])
            .await
            .expect("cleanup");
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kick_removes_the_membership_before_the_eviction() {
        crate::util::test::rt().block_on(a_kick_removes_the_membership_before_the_eviction_case())
    }

    /// AFK S-3 D-2: the membership goes first, so the join-time re-check
    /// refuses a rejoin that races the eviction. Observed with an eviction
    /// that fails (ABSENT_NODE, UnknownNode before any network): the error
    /// is answered, the membership is already gone, and the failed eviction
    /// tore nothing down. Mutation: the eviction moved above the membership
    /// removal.
    async fn a_kick_removes_the_membership_before_the_eviction_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, user_a) = harness.new_user().await; // owner
        let (_b, _session_b, user_b) = harness.new_user().await; // target
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let channel = voice_channel(&harness, &server, "Live").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &user_b.id, "PA_live", &user_b.id).await;
        set_channel_node(channel.id(), ABSENT_NODE)
            .await
            .expect("node");

        let response = kick(&harness, &session_a.token, &server.id, &user_b.id).await;
        assert_eq!(response.status(), Status::BadRequest);
        let body = response.into_string().await.unwrap_or_default();
        assert!(body.contains("UnknownNode"), "{}", body);

        assert!(
            harness
                .db
                .fetch_member(&server.id, &user_b.id)
                .await
                .is_err(),
            "the membership is removed before the eviction runs"
        );
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (1, true, true, true),
            "a failed eviction tears nothing down"
        );
        // The kick is durable, so it is in the audit log although the
        // eviction after it failed. Mutation: the record moved below the
        // eviction.
        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(
            entries.len(),
            1,
            "the durable kick is recorded: {:?}",
            entries
        );
        assert_eq!(entries[0].action, AuditLogAction::MemberKick);
        assert_eq!(entries[0].target.as_deref(), Some(user_b.id.as_str()));

        delete_channel_voice_state(&uvc, &[user_b.id.clone()])
            .await
            .expect("cleanup");
    }

    // ---- the audit log entry ----------------------------------------------

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kick_records_one_member_kick_with_the_header_reason() {
        crate::util::test::rt()
            .block_on(a_kick_records_one_member_kick_with_the_header_reason_case())
    }

    /// A kick writes exactly one `member_kick` entry: the kicker as actor,
    /// the kicked user as target, no channel or changes, and the reason
    /// percent-decoded from the header.
    async fn a_kick_records_one_member_kick_with_the_header_reason_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, user_a) = harness.new_user().await; // owner
        let (_b, _session_b, user_b) = harness.new_user().await; // target
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let response = kick_with_reason(
            &harness,
            &session_a.token,
            &server.id,
            &user_b.id,
            "kick%20reason",
        )
        .await;
        assert_eq!(response.status(), Status::NoContent, "the kick succeeds");
        assert!(harness
            .db
            .fetch_member(&server.id, &user_b.id)
            .await
            .is_err());

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "exactly one entry: {:?}", entries);
        let entry = &entries[0];
        assert_eq!(entry.server, server.id);
        assert_eq!(entry.action, AuditLogAction::MemberKick);
        assert_eq!(entry.actor.as_deref(), Some(user_a.id.as_str()));
        assert_eq!(entry.target.as_deref(), Some(user_b.id.as_str()));
        assert_eq!(entry.channel, None);
        assert!(entry.changes.is_empty(), "{:?}", entry.changes);
        assert_eq!(entry.count, None);
        assert_eq!(entry.reason.as_deref(), Some("kick reason"));
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_too_long_reason_refuses_the_kick() {
        crate::util::test::rt().block_on(a_too_long_reason_refuses_the_kick_case())
    }

    /// A 513-character reason is refused with AuditLogReasonTooLong before
    /// anything happens: the target is still a member and nothing is
    /// recorded. Mutation: the validation moved below the removal.
    async fn a_too_long_reason_refuses_the_kick_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, user_a) = harness.new_user().await; // owner
        let (_b, _session_b, user_b) = harness.new_user().await; // target
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let response = kick_with_reason(
            &harness,
            &session_a.token,
            &server.id,
            &user_b.id,
            &"a".repeat(513),
        )
        .await;
        assert_rejected(response, Status::BadRequest, "AuditLogReasonTooLong").await;

        assert!(
            harness
                .db
                .fetch_member(&server.id, &user_b.id)
                .await
                .is_ok(),
            "a refused kick must leave the target a member"
        );
        assert!(audit_entries(&harness, &server.id).await.is_empty());
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn kicking_the_owner_is_refused_and_records_nothing() {
        crate::util::test::rt().block_on(kicking_the_owner_is_refused_and_records_nothing_case())
    }

    /// The owner guard: a moderator holding KickMembers cannot kick the
    /// owner, and the refusal records nothing.
    async fn kicking_the_owner_is_refused_and_records_nothing_case() {
        let harness = TestHarness::new().await;
        let (_a, _session_a, user_a) = harness.new_user().await; // owner
        let (_m, session_m, user_m) = harness.new_user().await; // moderator
        let (server, _channels) = harness.new_server(&user_a).await;
        let role = ranked_role(&harness, &server, 1, ChannelPermission::KickMembers as i64).await;
        member_with_role(&harness, &server, &user_m, &role).await;

        // `new_server` does not create the owner's member row (the create
        // route does that separately), so compare membership before and after
        // rather than assuming the owner is a member.
        let owner_was_member = harness
            .db
            .fetch_member(&server.id, &user_a.id)
            .await
            .is_ok();

        let response =
            kick_with_reason(&harness, &session_m.token, &server.id, &user_a.id, "owner").await;
        assert_rejected(response, Status::BadRequest, "InvalidOperation").await;

        assert_eq!(
            harness
                .db
                .fetch_member(&server.id, &user_a.id)
                .await
                .is_ok(),
            owner_was_member,
            "a refused owner kick must not change the owner's membership"
        );
        assert_eq!(
            harness
                .db
                .fetch_server(&server.id)
                .await
                .expect("server")
                .owner,
            user_a.id,
            "the owner is unchanged"
        );
        assert!(audit_entries(&harness, &server.id).await.is_empty());
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kicker_not_above_the_target_is_refused_and_records_nothing() {
        crate::util::test::rt()
            .block_on(a_kicker_not_above_the_target_is_refused_and_records_nothing_case())
    }

    /// A moderator holding KickMembers whose role ranks below the target's
    /// (a larger rank number) is refused with NotElevated: the target is
    /// still a member and nothing is recorded.
    async fn a_kicker_not_above_the_target_is_refused_and_records_nothing_case() {
        let harness = TestHarness::new().await;
        let (_a, _session_a, user_a) = harness.new_user().await; // owner
        let (_m, session_m, user_m) = harness.new_user().await; // moderator
        let (_b, _session_b, user_b) = harness.new_user().await; // target
        let (server, _channels) = harness.new_server(&user_a).await;
        let moderator =
            ranked_role(&harness, &server, 5, ChannelPermission::KickMembers as i64).await;
        let senior = ranked_role(&harness, &server, 1, 0).await;
        member_with_role(&harness, &server, &user_m, &moderator).await;
        member_with_role(&harness, &server, &user_b, &senior).await;

        let response =
            kick_with_reason(&harness, &session_m.token, &server.id, &user_b.id, "rank").await;
        assert_rejected(response, Status::Forbidden, "NotElevated").await;

        assert!(
            harness
                .db
                .fetch_member(&server.id, &user_b.id)
                .await
                .is_ok(),
            "a refused kick must leave the target a member"
        );
        assert!(audit_entries(&harness, &server.id).await.is_empty());
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_self_kick_is_refused_and_records_nothing() {
        crate::util::test::rt().block_on(a_self_kick_is_refused_and_records_nothing_case())
    }

    /// Kicking yourself is refused before anything happens, so there is
    /// never a self-targeted entry.
    async fn a_self_kick_is_refused_and_records_nothing_case() {
        let harness = TestHarness::new().await;
        let (_a, _session_a, user_a) = harness.new_user().await; // owner
        let (_b, session_b, user_b) = harness.new_user().await; // member
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let response =
            kick_with_reason(&harness, &session_b.token, &server.id, &user_b.id, "self").await;
        assert_rejected(response, Status::BadRequest, "CannotRemoveYourself").await;

        assert!(harness
            .db
            .fetch_member(&server.id, &user_b.id)
            .await
            .is_ok());
        assert!(audit_entries(&harness, &server.id).await.is_empty());
    }

    // ---- protected channels: a failed second seat release (6.3, C3) -------

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_failed_second_release_still_records_and_evicts_then_fails_the_kick() {
        crate::util::test::rt()
            .block_on(a_failed_second_release_still_records_and_evicts_then_fails_the_kick_case())
    }

    /// A kick whose second seat release fails (its Text group claim refused
    /// after the first release's went through) has removed the membership,
    /// so a retried kick answers NotFound and could never record or evict:
    /// the `member_kick` entry is written and the target torn down from the
    /// server's calls, THEN the release's error is answered (500). MONGODB
    /// only: the reference store cannot fail a write. Control: the route's
    /// `.remove(..).await?` of 2acdf5f0 (no entry, no eviction). The kick
    /// carries a reason, which a server with a protected channel requires
    /// (S2-D20).
    async fn a_failed_second_release_still_records_and_evicts_then_fails_the_kick_case() {
        use crate::routes::servers::ban_create::test::{fail_the_claim_after_next, text_group_raw};

        const GROUP: &str = "01C3KICKGROUP";

        let harness = TestHarness::new().await;
        let Database::MongoDb(mongo) = &harness.db else {
            return;
        };
        let (_a, session_a, owner) = harness.new_user().await;
        let (_b, _session_b, target) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &session_a, &[&target])
            .await;
        let server_id = protected.server.id.clone();
        text_group_raw(
            mongo,
            GROUP,
            protected.channel.id(),
            &[&owner.id, &target.id],
        )
        .await;

        let channel = voice_channel(&harness, &protected.server, "Ended").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &target.id, "PA_kick_c3", &target.id).await;
        assert_eq!(
            voice_traces(&uvc, &target.id).await,
            (1, true, true, true),
            "the ghost is in place"
        );

        fail_the_claim_after_next(mongo, GROUP).await;
        let response =
            kick_with_reason(&harness, &session_a.token, &server_id, &target.id, "c3").await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        let traces = voice_traces(&uvc, &target.id).await;
        delete_channel_voice_state(&uvc, &[target.id.clone()])
            .await
            .expect("cleanup");

        assert_eq!(
            status,
            Status::InternalServerError,
            "the failed release is answered: {body}"
        );
        assert!(body.contains("DatabaseError"), "{}", body);
        assert!(
            harness
                .db
                .fetch_member(&server_id, &target.id)
                .await
                .is_err(),
            "precondition: the kick went through (the second release, not the first, failed)"
        );
        let kicks: Vec<AuditLogEntry> = audit_entries(&harness, &server_id)
            .await
            .into_iter()
            .filter(|entry| entry.action == AuditLogAction::MemberKick)
            .collect();
        assert_eq!(kicks.len(), 1, "the kick is recorded: {:?}", kicks);
        assert_eq!(kicks[0].target.as_deref(), Some(target.id.as_str()));
        assert_eq!(
            traces,
            (0, false, false, false),
            "the kicked member is evicted before the error is answered"
        );
    }

    // ---- protected channels: the removal reason (6.3, S2-D20) --------------
    //
    // In a server with a protected channel every kick needs a reason, whether
    // or not the target holds a seat (O-2). `refuse_removal_without_reason`
    // is shared with the ban.

    /// Whether `user_id` holds an active seat in `channel_id`
    async fn seated(harness: &TestHarness, channel_id: &str, user_id: &str) -> bool {
        harness
            .db
            .fetch_channel_seats(channel_id)
            .await
            .expect("the seats read")
            .iter()
            .any(|seat| seat.user_id == user_id && seat.is_active())
    }

    /// Every `member_kick` entry of `server_id`
    async fn kick_entries(harness: &TestHarness, server_id: &str) -> Vec<AuditLogEntry> {
        audit_entries(harness, server_id)
            .await
            .into_iter()
            .filter(|entry| entry.action == AuditLogAction::MemberKick)
            .collect()
    }

    /// The status and the JSON body of a response
    async fn answer(
        response: rocket::local::asynchronous::LocalResponse<'_>,
    ) -> (Status, serde_json::Value) {
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        let value = serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body));
        (status, value)
    }

    fn reason_required() -> (Status, serde_json::Value) {
        (
            Status::BadRequest,
            serde_json::json!({ "type": "RemovalReasonRequired" }),
        )
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kick_without_a_reason_in_a_protected_server_is_refused_seated_or_not() {
        crate::util::test::rt()
            .block_on(a_kick_without_a_reason_in_a_protected_server_is_refused_seated_or_not_case())
    }

    /// A kick with no reason header in a server with a protected channel is
    /// refused with `RemovalReasonRequired`, and nothing is written: the
    /// target is still a member, still seated, and nothing is recorded. A
    /// target who holds no seat gets the very same answer (O-2: no
    /// seat-keyed oracle). Controls: the reason check moved below the
    /// removal; the check made seat-keyed; the check removed.
    async fn a_kick_without_a_reason_in_a_protected_server_is_refused_seated_or_not_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, owner) = harness.new_user().await;
        let (_b, _session_b, seated_target) = harness.new_user().await;
        let (_c, _session_c, unseated_target) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &session_a, &[&seated_target])
            .await;
        let server_id = protected.server.id.clone();
        let channel_id = protected.channel.id().to_string();
        harness
            .join_server(&protected.server, &unseated_target)
            .await;
        assert!(
            seated(&harness, &channel_id, &seated_target.id).await,
            "precondition: the first target is seated"
        );
        assert!(
            !seated(&harness, &channel_id, &unseated_target.id).await,
            "precondition: the second target holds no seat"
        );

        let mut answers = vec![];
        for (what, target) in [("seated", &seated_target), ("unseated", &unseated_target)] {
            let response = kick(&harness, &session_a.token, &server_id, &target.id).await;
            let refusal = answer(response).await;
            assert_eq!(refusal, reason_required(), "the {what} target");
            assert!(
                harness
                    .db
                    .fetch_member(&server_id, &target.id)
                    .await
                    .is_ok(),
                "a refused kick must leave the {} target a member",
                what
            );
            answers.push(refusal);
        }
        assert_eq!(
            answers[0], answers[1],
            "the refusal must not tell a seated target from an unseated one"
        );
        assert!(
            seated(&harness, &channel_id, &seated_target.id).await,
            "a refused kick releases no seat"
        );
        let entries = kick_entries(&harness, &server_id).await;
        assert!(
            entries.is_empty(),
            "a refused kick records nothing: {:?}",
            entries
        );
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_blank_kick_reason_is_no_reason() {
        crate::util::test::rt().block_on(a_blank_kick_reason_is_no_reason_case())
    }

    /// A reason that is blank once sanitized (spaces, a tab and a newline,
    /// or only invisible format characters) is refused like a missing one,
    /// through the route and in the shared check itself. Control: the
    /// check's trim dropped (the direct calls then pass).
    async fn a_blank_kick_reason_is_no_reason_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, owner) = harness.new_user().await;
        let (_b, _session_b, target) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &session_a, &[&target])
            .await;
        let server_id = protected.server.id.clone();

        for header in ["   ", "%20%09%0A%20", "%E2%80%8B%E2%80%AE"] {
            let response =
                kick_with_reason(&harness, &session_a.token, &server_id, &target.id, header).await;
            assert_eq!(answer(response).await, reason_required(), "{header:?}");
            assert!(
                harness
                    .db
                    .fetch_member(&server_id, &target.id)
                    .await
                    .is_ok(),
                "{:?}: a refused kick must leave the target a member",
                header
            );
        }
        let entries = kick_entries(&harness, &server_id).await;
        assert!(
            entries.is_empty(),
            "a refused kick records nothing: {:?}",
            entries
        );

        for reason in [None, Some(""), Some("   "), Some(" \t\n ")] {
            let refused = super::refuse_removal_without_reason(&harness.db, &server_id, reason)
                .await
                .expect_err("a blank reason is refused");
            assert!(
                matches!(refused.error_type, ErrorType::RemovalReasonRequired),
                "{:?}: {:?}",
                reason,
                refused
            );
        }
        super::refuse_removal_without_reason(&harness.db, &server_id, Some(" spam "))
            .await
            .expect("a reason passes");
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kick_with_a_reason_in_a_protected_server_lands_and_records_it() {
        crate::util::test::rt()
            .block_on(a_kick_with_a_reason_in_a_protected_server_lands_and_records_it_case())
    }

    /// With a reason the kick goes through in a server with a protected
    /// channel: the membership is gone, the seat released, and the one
    /// `member_kick` entry carries the reason.
    async fn a_kick_with_a_reason_in_a_protected_server_lands_and_records_it_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, owner) = harness.new_user().await;
        let (_b, _session_b, target) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &session_a, &[&target])
            .await;
        let server_id = protected.server.id.clone();
        let channel_id = protected.channel.id().to_string();

        let response = kick_with_reason(
            &harness,
            &session_a.token,
            &server_id,
            &target.id,
            "left%20the%20team",
        )
        .await;
        assert_eq!(response.status(), Status::NoContent, "the kick succeeds");

        assert!(harness
            .db
            .fetch_member(&server_id, &target.id)
            .await
            .is_err());
        assert!(
            !seated(&harness, &channel_id, &target.id).await,
            "the kicked member's seat is released"
        );
        let entries = kick_entries(&harness, &server_id).await;
        assert_eq!(entries.len(), 1, "one kick, one entry: {entries:?}");
        assert_eq!(entries[0].target.as_deref(), Some(target.id.as_str()));
        assert_eq!(entries[0].actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(entries[0].reason.as_deref(), Some("left the team"));
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_kick_needs_no_reason_without_a_protected_channel() {
        crate::util::test::rt().block_on(a_kick_needs_no_reason_without_a_protected_channel_case())
    }

    /// As in S1, a kick needs no reason in a server with no protected
    /// channel: one with no entitlement at all, and one whose channel holds
    /// an entitlement but was never protected. Control: the check keyed on
    /// the entitlements alone (the second kick is then refused).
    async fn a_kick_needs_no_reason_without_a_protected_channel_case() {
        let harness = TestHarness::new().await;
        let (_a, session_a, owner) = harness.new_user().await;
        let (_b, _session_b, plain_target) = harness.new_user().await;
        let (_c, _session_c, granted_target) = harness.new_user().await;

        let (plain, _channels) = harness.new_server(&owner).await;
        harness.join_server(&plain, &plain_target).await;

        let (granted, channel) = harness.new_protectable_channel(&owner).await;
        harness.grant_entitlement(&channel, 10, None).await;
        harness.join_server(&granted, &granted_target).await;
        assert!(
            !harness
                .db
                .fetch_channel(channel.id())
                .await
                .expect("the channel")
                .is_protected(),
            "precondition: the entitled channel is not protected"
        );

        for (what, server, target) in [
            ("no entitlement", &plain, &plain_target),
            ("an unprotected entitlement", &granted, &granted_target),
        ] {
            let response = kick(&harness, &session_a.token, &server.id, &target.id).await;
            assert_eq!(
                response.status(),
                Status::NoContent,
                "a kick in a server with {what} needs no reason"
            );
            assert!(
                harness
                    .db
                    .fetch_member(&server.id, &target.id)
                    .await
                    .is_err(),
                "{}: the target is kicked",
                what
            );
            let entries = kick_entries(&harness, &server.id).await;
            assert_eq!(entries.len(), 1, "{what}: {entries:?}");
            assert_eq!(entries[0].reason, None, "{what}");
        }
    }

    // ---- the kick's order, pinned on its text (AFK S-3 D-2) ----------------

    /// `kick`'s body, comment lines dropped and whitespace collapsed.
    fn route_body() -> String {
        const SOURCE: &str = include_str!("member_remove.rs");
        let at = SOURCE
            .find("pub async fn kick(")
            .expect("the route is defined");
        let open = at + SOURCE[at..].find('\u{7b}').expect("a body");
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        SOURCE[open..=close.expect("a closed body")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// AFK S-3 D-2: rank check, membership removed, then the eviction from
    /// every call in the server, each once, `?`-propagated, and the
    /// single-pointer removal gone. Protected channels 6.3 (audit C3): the
    /// removal's kept seat-release error is answered only after the
    /// eviction. Mutations: the eviction moved above the membership removal;
    /// the eviction removed; the kept error answered before the eviction.
    #[test]
    fn the_kick_removes_the_membership_then_evicts() {
        const RANK: &str = "return Err(create_error!(NotElevated));";
        const REMOVE: &str =
            ".remove_with_outcome(db, &server, RemovalIntention::Kick, false) .await?;";
        const EVICT: &str =
            "remove_user_from_server_voice(db, voice_client, &server, member_id.id).await?;";
        const RELEASED: &str = "removal.into_result()?; Ok(EmptyResponse)";

        let body = route_body();
        let mut last = 0;
        for needle in [RANK, REMOVE, EVICT, RELEASED] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the kick must carry `{needle}` exactly once: {body}"
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
        for banned in [
            "get_user_voice_channel_in_server(",
            "remove_user_from_voice_channel(",
        ] {
            assert!(
                !body.contains(banned),
                "the kick must not call `{}`: {}",
                banned,
                body
            );
        }
    }

    /// The reason is validated before the rank check and the removal, and
    /// the `member_kick` entry is recorded after the removal and before the
    /// eviction, each once. Mutations: the validation moved below the
    /// removal; the record moved above the removal or below the eviction.
    #[test]
    fn the_kick_validates_the_reason_first_and_records_before_the_eviction() {
        const VALIDATE: &str = "let reason = reason.validated()?;";
        const RANK: &str = "return Err(create_error!(NotElevated));";
        const REMOVE: &str =
            ".remove_with_outcome(db, &server, RemovalIntention::Kick, false) .await?;";
        const RECORD: &str = "AuditLogEntry::record(";
        const EVICT: &str =
            "remove_user_from_server_voice(db, voice_client, &server, member_id.id).await?;";

        let body = route_body();
        let mut last = 0;
        for needle in [VALIDATE, RANK, REMOVE, RECORD, EVICT] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the kick must carry `{needle}` exactly once: {body}"
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
        assert!(
            body.contains("action: AuditLogAction::MemberKick,"),
            "the kick records a member_kick: {}",
            body
        );
    }

    /// Protected channels 6.3 (S2-D20): the removal reason is checked once,
    /// after the rank check (a moderator who cannot kick the target learns
    /// nothing of the server's channels) and before the removal, with the
    /// validated reason and nothing about the target. Controls: the check
    /// moved above the rank check; the check moved below the removal.
    #[test]
    fn the_kick_checks_the_removal_reason_after_the_rank_check() {
        const RANK: &str = "return Err(create_error!(NotElevated));";
        const REASON: &str =
            "refuse_removal_without_reason(db, &server.id, reason.as_deref()).await?;";
        const REMOVE: &str =
            ".remove_with_outcome(db, &server, RemovalIntention::Kick, false) .await?;";

        let body = route_body();
        let mut last = 0;
        for needle in [RANK, REASON, REMOVE] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the kick must carry `{needle}` exactly once: {body}"
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
        assert_eq!(
            body.matches("refuse_removal_without_reason(").count(),
            1,
            "one reason check: {body}"
        );
    }

    // ---- a kicked guest is removed for good --------------------------------

    /// A message stored as it is, with no send path and no events. Returns
    /// its id.
    #[allow(clippy::disallowed_methods)] // a test fixture, stored directly
    async fn stored_message(harness: &TestHarness, channel: &str, author: &str) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_message(&revolt_database::Message {
                id: id.clone(),
                channel: channel.to_string(),
                author: author.to_string(),
                content: Some("guest check".to_string()),
                ..Default::default()
            })
            .await
            .expect("message");
        id
    }

    /// Every `guest_remove` entry of `server_id`
    async fn guest_removals(harness: &TestHarness, server_id: &str) -> Vec<AuditLogEntry> {
        audit_entries(harness, server_id)
            .await
            .into_iter()
            .filter(|entry| entry.action == AuditLogAction::GuestRemove)
            .collect()
    }

    // Nextest only: the guest switch is set once per process. Compile-only
    // without RabbitMQ and Redis: see the section note above.
    #[test]
    fn kicking_a_guest_removes_its_account_and_what_it_wrote() {
        crate::util::test::rt().block_on(async {
            crate::util::test::guests_on().await;
            kicking_a_guest_removes_its_account_and_what_it_wrote_case().await
        })
    }

    /// A kicked guest is gone for good: no member row, user row, account or
    /// session, and none of its messages. The kick is recorded as any kick
    /// is, and one `guest_remove` entry names the kicker, the guest, the
    /// cause and how many messages went. Control: an ordinary member kicked
    /// right after keeps its account, its session and its messages, and
    /// gets no `guest_remove` entry. Mutation: the guest removal dropped
    /// from the route (the guest's rows then stay until the purge task).
    async fn kicking_a_guest_removes_its_account_and_what_it_wrote_case() {
        use revolt_database::{AuditLogChange, AuditValue};

        let harness = TestHarness::new().await;
        let (_a, session_a, owner) = harness.new_user().await;
        let (account_b, session_b, member) = harness.new_user().await;
        let (server, _channels) = harness.new_server(&owner).await;
        let channel = harness.new_channel(&server).await;
        Member::create(&harness.db, &server, &member, None)
            .await
            .expect("member");
        let (guest, guest_session) = crate::util::test::new_guest(&harness.db, &server).await;

        let guest_messages = [
            stored_message(&harness, channel.id(), &guest.id).await,
            stored_message(&harness, channel.id(), &guest.id).await,
        ];
        let member_message = stored_message(&harness, channel.id(), &member.id).await;

        let response = kick(&harness, &session_a.token, &server.id, &guest.id).await;
        assert_eq!(response.status(), Status::NoContent, "the kick succeeds");

        for (what, gone) in [
            (
                "member row",
                harness
                    .db
                    .fetch_member(&server.id, &guest.id)
                    .await
                    .is_err(),
            ),
            ("user row", harness.db.fetch_user(&guest.id).await.is_err()),
            (
                "account",
                harness.db.fetch_account(&guest.id).await.is_err(),
            ),
            (
                "session",
                harness
                    .db
                    .fetch_session(&guest_session.id)
                    .await
                    .is_err(),
            ),
        ] {
            assert!(gone, "the kicked guest's {} must be gone", what);
        }
        assert!(
            harness
                .db
                .fetch_sessions(&guest.id)
                .await
                .expect("the sessions read")
                .is_empty(),
            "the kicked guest must have no session left"
        );
        for id in &guest_messages {
            let read = harness.db.fetch_message(id).await;
            assert!(
                matches!(&read, Err(error) if matches!(error.error_type, ErrorType::NotFound)),
                "the kicked guest's message must be deleted, found {:?}",
                read
            );
        }
        harness
            .db
            .fetch_message(&member_message)
            .await
            .expect("another member's message survives the guest's kick");

        let kicks = kick_entries(&harness, &server.id).await;
        assert_eq!(kicks.len(), 1, "the kick is recorded as a kick: {kicks:?}");
        assert_eq!(kicks[0].target.as_deref(), Some(guest.id.as_str()));
        let removals = guest_removals(&harness, &server.id).await;
        assert_eq!(removals.len(), 1, "one guest_remove entry: {removals:?}");
        let removal = &removals[0];
        assert_eq!(removal.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(removal.target.as_deref(), Some(guest.id.as_str()));
        assert_eq!(removal.count, Some(2), "{removal:?}");
        assert_eq!(
            removal.changes.first(),
            Some(&AuditLogChange::new(
                "cause",
                None,
                Some(AuditValue::String("kicked".to_string()))
            )),
            "{removal:?}"
        );

        // Control: an ordinary member, kicked by the same owner.
        let response = kick(&harness, &session_a.token, &server.id, &member.id).await;
        assert_eq!(response.status(), Status::NoContent, "the kick succeeds");
        assert!(harness
            .db
            .fetch_member(&server.id, &member.id)
            .await
            .is_err());
        harness
            .db
            .fetch_user(&member.id)
            .await
            .expect("an ordinary account survives its kick");
        harness
            .db
            .fetch_account(&account_b.id)
            .await
            .expect("an ordinary account survives its kick");
        harness
            .db
            .fetch_session(&session_b.id)
            .await
            .expect("an ordinary session survives the kick");
        harness
            .db
            .fetch_message(&member_message)
            .await
            .expect("a kick deletes no message of an ordinary member");
        assert_eq!(kick_entries(&harness, &server.id).await.len(), 2);
        let removals = guest_removals(&harness, &server.id).await;
        assert_eq!(
            removals.len(),
            1,
            "an ordinary kick writes no guest_remove entry: {removals:?}"
        );
    }

    /// The guest removal is a statement of the kick itself, run once, for
    /// the kicked id, held to the kick's own server, as a kick, in the
    /// kicker's name: after the eviction and before the kept seat-release
    /// error is answered, so that error cannot skip it. Nothing of it can
    /// fail the kick. Controls: the call moved below
    /// `removal.into_result()?;` (this and
    /// `the_kick_removes_the_membership_then_evicts` go red); a `?` put on
    /// it; the cause changed; the scope dropped, or changed to
    /// `GuestScope::Own` or to any other id.
    #[test]
    fn the_kick_removes_a_guest_after_the_eviction() {
        const EVICT: &str =
            "remove_user_from_server_voice(db, voice_client, &server, member_id.id).await?;";
        const GUEST: &str = "finish_guest_removal( db, voice_client, member_id.id, \
             GuestScope::Server(&server.id), GuestRemovalCause::Kicked, \
             Some(user.id.as_str()), ) .await;";
        const RELEASED: &str = "removal.into_result()?; Ok(EmptyResponse)";

        let body = route_body();
        assert_eq!(
            body.matches("finish_guest_removal(").count(),
            1,
            "one guest removal: {body}"
        );
        assert_eq!(
            body.matches("GuestScope::").count(),
            1,
            "one scope, the kick's own server: {body}"
        );
        let mut last = 0;
        for needle in [EVICT, GUEST, RELEASED] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the kick must carry `{needle}` exactly once: {body}"
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
    }
}
