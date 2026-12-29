use revolt_database::{
    prot_check_server_delete,
    util::{
        guest_teardown::{finish_guest_removal, GuestRemovalCause, GuestScope},
        reference::Reference,
    },
    voice::{delete_voice_channel, remove_user_from_server_voice, UserVoiceChannel, VoiceClient},
    Database, GuestOrUser, RemovalIntention,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result, ToRevoltError};
use rocket::State;

use rocket_empty::EmptyResponse;

/// # Delete / Leave Server
///
/// Deletes a server if owner otherwise leaves.
///
/// A guest can only leave, and a guest that leaves its server is removed.
#[openapi(tag = "Server Information")]
#[delete("/<target>?<options..>")]
pub async fn delete(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    user: GuestOrUser,
    target: Reference<'_>,
    options: v0::OptionsServerDelete,
) -> Result<EmptyResponse> {
    let GuestOrUser(user) = user;
    let server = target.as_server(db).await?;

    if server.owner == user.id {
        // No membership is asked of the owner: a create or a delete that
        // stopped half way leaves them the server, but maybe not that row.
        //
        // A guest never owns a server. Should a row ever say so, a guest
        // still deletes nothing.
        if user.is_guest() {
            return Err(create_error!(GuestNotAllowed));
        }

        // Asked before any call is ended: a server whose delete is refused
        // keeps its calls
        prot_check_server_delete(db, &server.id).await?;

        // `Server::delete` ends a Protected server's calls itself, once
        // nobody can add a channel any more
        if !server.protected_mode {
            for channel_id in &server.channels {
                delete_voice_channel(
                    db,
                    voice_client,
                    &UserVoiceChannel {
                        id: channel_id.clone(),
                        server_id: Some(server.id.clone()),
                    },
                )
                .await?;
            }
        }

        server.delete(db).await
    } else {
        let member = db.fetch_member(target.id, &user.id).await?;

        // The membership is removed FIRST (AFK S-3 S6A-1), as a kick and a
        // ban do, so a rejoin racing the eviction below is refused by the
        // join-time Connect re-check (S-3 D-3), which also closes the
        // sibling-token window of WB-7. An error here is a leave that did not
        // happen (a retry runs it again); a leave whose second seat release
        // failed is handed back as `ReleasePending` (protected channels 6.3,
        // audit C3) and answered after the eviction below.
        let removal = member
            .remove_with_outcome(
                db,
                &server,
                RemovalIntention::Leave,
                options.leave_silently.unwrap_or_default(),
            )
            .await?;

        // A guest that leaves its server is removed for good: sessions,
        // messages and account. The removal above already stopped its
        // token; whatever this does not finish, the purge task does. Held
        // to the server that was left, which is the only one a guest has.
        if user.is_guest() {
            finish_guest_removal(
                db,
                voice_client,
                &user.id,
                GuestScope::Server(&server.id),
                GuestRemovalCause::Left,
                None,
            )
            .await;
        }

        // Every call in the server is reached, not only the one the
        // per-server pointer names (S-3 F-3). Leaving is the user's own
        // action and must not depend on an SFU: with the eviction first, a
        // user holding voice state on a node that cannot be reached (breaker
        // open, a pin naming a node missing from the config, a failed
        // listing) could never leave the server. The membership is gone and a
        // retried leave answers NotFound, so a failed eviction is reported
        // and the leave still answers success (decision DS-1), whatever the
        // failure (a connection the SFU listed and could not remove
        // included). Reported exactly once: an `InternalError` already went
        // through `to_internal_error()` (ERROR + Sentry) where it arose; any
        // other error (`UnknownNode`) was reported nowhere and goes through
        // it here.
        if let Err(error) = remove_user_from_server_voice(db, voice_client, &server, &user.id).await
        {
            log::warn!(
                "{} left server {}, but evicting them from its calls failed: {error:?}",
                user.id,
                server.id
            );
            if !matches!(error.error_type, ErrorType::InternalError) {
                let _ = Err::<(), _>(error).to_internal_error();
            }
        }

        // A failed second seat release fails the leave (500, never "left"),
        // now that the user is evicted: the membership is gone and a retried
        // leave answers NotFound, so the eviction could not run later. The
        // seat it left is released by a rejoin or a ban.
        removal.into_result()
    }
    .map(|_| EmptyResponse)
}

#[cfg(test)]
mod test {
    use crate::util::test::TestHarness;
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        events::client::EventV1,
        voice::{
            create_voice_state, delete_channel_node, delete_channel_voice_state,
            get_user_voice_channel_in_server, get_voice_channel_members, is_in_voice_channel,
            record_voice_connection, recorded_voice_connections, set_channel_node,
            UserVoiceChannel,
        },
        Channel, Database, Member, Server,
    };
    use revolt_models::v0;
    use rocket::http::{Header, Status};

    /// A delete that will be refused ends no call: the route asks before its
    /// first `delete_voice_channel`. Control: the question moved below the
    /// loop, or dropped.
    #[test]
    fn a_refused_delete_is_known_before_any_call_ends() {
        const SOURCE: &str = include_str!("server_delete.rs");

        let body = &SOURCE[..SOURCE.find("#[cfg(test)]").expect("the tests")];
        let position = |needle: &str| {
            assert_eq!(body.matches(needle).count(), 1, "`{needle}`");
            body.find(needle).expect("counted above")
        };
        let question = position("prot_check_server_delete(db, &server.id).await?;");
        assert!(position("if server.owner == user.id {") < question);
        assert!(question < position("            delete_voice_channel("));
    }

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

    async fn leave<'a>(
        harness: &'a TestHarness,
        token: &str,
        server_id: &str,
    ) -> rocket::local::asynchronous::LocalResponse<'a> {
        harness
            .client
            .delete(format!("/servers/{server_id}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn leaving_a_server_evicts_the_member() {
        crate::util::test::rt().block_on(leaving_a_server_evicts_the_member_case())
    }

    /// AFK S-3 F-3: a member leaving the server is torn down from its calls,
    /// here a ghost of an ended call with two recorded connections.
    /// Mutation: the eviction removed.
    async fn leaving_a_server_evicts_the_member_case() {
        let harness = TestHarness::new().await;
        let (_a, _session_a, user_a) = harness.new_user().await; // owner
        let (_b, session_b, user_b) = harness.new_user().await; // leaves
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let channel = voice_channel(&harness, &server, "Ended").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &user_b.id, "PA_leave_bare", &user_b.id).await;
        join_recorded(
            &uvc,
            &user_b.id,
            "PA_leave_device",
            &format!("{}:DEV", user_b.id),
        )
        .await;
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (2, true, true, true),
            "the ghost is in place"
        );

        let response = leave(&harness, &session_b.token, &server.id).await;
        assert_eq!(response.status(), Status::NoContent, "leaving succeeds");

        assert!(harness
            .db
            .fetch_member(&server.id, &user_b.id)
            .await
            .is_err());
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (0, false, false, false),
            "the departed member's ghost must be torn down"
        );

        delete_channel_voice_state(&uvc, &[user_b.id.clone()])
            .await
            .expect("cleanup");
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_member_in_a_call_on_an_unreachable_node_still_leaves() {
        crate::util::test::rt()
            .block_on(a_member_in_a_call_on_an_unreachable_node_still_leaves_case())
    }

    /// AFK S-3 S6A-1: a member holding voice state in a call whose node
    /// cannot be reached (ABSENT_NODE, UnknownNode before any network) still
    /// leaves the server. The membership is removed first; the eviction that
    /// then fails is reported and discarded (DS-1), so the leave answers
    /// success, and the Connect re-check refuses any rejoin. Until S6A-1 the
    /// eviction ran first and its error was the answer: 400 UnknownNode with
    /// the member kept, and the same for as long as the node stayed
    /// unreachable. Mutation: the eviction's error propagated with `?`.
    async fn a_member_in_a_call_on_an_unreachable_node_still_leaves_case() {
        let harness = TestHarness::new().await;
        let (_a, _session_a, user_a) = harness.new_user().await; // owner
        let (_b, session_b, user_b) = harness.new_user().await; // leaves
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let channel = voice_channel(&harness, &server, "Live").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &user_b.id, "PA_unreachable", &user_b.id).await;
        set_channel_node(channel.id(), ABSENT_NODE)
            .await
            .expect("node");
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (1, true, true, true),
            "the member holds voice state in the call"
        );

        let response = leave(&harness, &session_b.token, &server.id).await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        let still_member = harness
            .db
            .fetch_member(&server.id, &user_b.id)
            .await
            .is_ok();
        delete_channel_node(channel.id()).await.expect("cleanup");
        delete_channel_voice_state(&uvc, &[user_b.id.clone()])
            .await
            .expect("cleanup");

        assert_eq!(
            status,
            Status::NoContent,
            "an unreachable node must not stop a member leaving: {}",
            body
        );
        assert!(!still_member, "the member has left");
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_member_in_no_call_leaves_past_a_call_on_an_unlistable_node() {
        crate::util::test::rt()
            .block_on(a_member_in_no_call_leaves_past_a_call_on_an_unlistable_node_case())
    }

    /// AFK S-3 WB-2: a call the member was never in, pinned to a node that
    /// cannot be listed (ABSENT_NODE, UnknownNode before any network), does
    /// not fail their leave: they hold nothing there to tear down, so the
    /// failed eviction is reported and that call is skipped, and nothing is
    /// written. Since S6A-1 the leave discards ANY eviction error, so this
    /// route no longer sees the WB-2 mutation (the eviction's error
    /// propagated whatever the member holds in the call); that is pinned in
    /// `voice/mod.rs`, where the WB-2 split lives, and kick and ban still
    /// answer it.
    async fn a_member_in_no_call_leaves_past_a_call_on_an_unlistable_node_case() {
        let harness = TestHarness::new().await;
        let (_a, _session_a, user_a) = harness.new_user().await; // owner
        let (_b, session_b, user_b) = harness.new_user().await; // leaves
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member");

        let channel = voice_channel(&harness, &server, "Elsewhere").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        assert_eq!(
            voice_traces(&uvc, &user_b.id).await,
            (0, false, false, false),
            "the member is in no call"
        );
        set_channel_node(channel.id(), ABSENT_NODE)
            .await
            .expect("node");

        let response = leave(&harness, &session_b.token, &server.id).await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        let still_member = harness
            .db
            .fetch_member(&server.id, &user_b.id)
            .await
            .is_ok();
        let traces = voice_traces(&uvc, &user_b.id).await;
        delete_channel_node(channel.id()).await.expect("cleanup");

        assert_eq!(
            status,
            Status::NoContent,
            "a call the member is not in must not fail the leave: {}",
            body
        );
        assert!(!still_member, "the member has left");
        assert_eq!(traces, (0, false, false, false), "nothing was written");
    }

    // ---- protected channels: a failed second seat release (6.3, C3) -------

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_failed_second_release_still_evicts_then_fails_the_leave() {
        crate::util::test::rt()
            .block_on(a_failed_second_release_still_evicts_then_fails_the_leave_case())
    }

    /// A leave whose second seat release fails (its Text group claim
    /// refused after the first release's went through) has removed the
    /// membership, so a retried leave answers NotFound and could never
    /// evict: the user is torn down from the server's calls, THEN the
    /// release's error is answered (500, never "left"). MONGODB only: the
    /// reference store cannot fail a write. Control: the route's
    /// `.remove(..).await?` of 2acdf5f0 (no eviction).
    async fn a_failed_second_release_still_evicts_then_fails_the_leave_case() {
        use crate::routes::servers::ban_create::test::{fail_the_claim_after_next, text_group_raw};

        const GROUP: &str = "01C3LEAVEGROUP";

        let harness = TestHarness::new().await;
        let Database::MongoDb(mongo) = &harness.db else {
            return;
        };
        let (_a, session_a, owner) = harness.new_user().await;
        let (_b, session_b, leaver) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &session_a, &[&leaver])
            .await;
        let server_id = protected.server.id.clone();
        text_group_raw(
            mongo,
            GROUP,
            protected.channel.id(),
            &[&owner.id, &leaver.id],
        )
        .await;

        let channel = voice_channel(&harness, &protected.server, "Ended").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &leaver.id, "PA_leave_c3", &leaver.id).await;
        assert_eq!(
            voice_traces(&uvc, &leaver.id).await,
            (1, true, true, true),
            "the ghost is in place"
        );

        fail_the_claim_after_next(mongo, GROUP).await;
        let response = leave(&harness, &session_b.token, &server_id).await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        let traces = voice_traces(&uvc, &leaver.id).await;
        delete_channel_voice_state(&uvc, &[leaver.id.clone()])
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
                .fetch_member(&server_id, &leaver.id)
                .await
                .is_err(),
            "precondition: the leave went through (the second release, not the first, failed)"
        );
        assert_eq!(
            traces,
            (0, false, false, false),
            "the user is evicted before the error is answered"
        );
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_protected_server_is_deleted_once_its_calls_can_be_ended() {
        crate::util::test::rt().block_on(Box::pin(
            a_protected_server_is_deleted_once_its_calls_can_be_ended_case(),
        ))
    }

    /// Someone is in a call on a node that can't be reached: the owner's
    /// delete fails, and the server is as it was, with no protection row
    /// left from the attempt. Once the call can be ended, deleting again
    /// finishes, also without the owner's membership. The channel with the
    /// call is not in the server's list, so the calls are found from the
    /// stored channels.
    ///
    /// Controls: the calls not ended by `Server::delete` (the first delete
    /// succeeds); the state not put back; the calls taken from the list; the
    /// owner's membership asked for
    async fn a_protected_server_is_deleted_once_its_calls_can_be_ended_case() {
        use crate::routes::servers::server_create::tests::{protected_server, servers_on, staff};
        use revolt_database::PartialServer;

        servers_on().await;
        let harness = TestHarness::new().await;
        let (session, owner) = staff(&harness).await;
        let server = protected_server(&harness, &owner).await;
        let channel = harness
            .db
            .fetch_channel(&server.channels[0])
            .await
            .expect("the voice channel");
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    channels: Some(vec![]),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("an incomplete list");

        let uvc = UserVoiceChannel::from_channel(&channel);
        join_recorded(&uvc, &owner.id, "PA_protected", &owner.id).await;
        set_channel_node(channel.id(), ABSENT_NODE)
            .await
            .expect("node");
        let response = leave(&harness, &session.token, &server.id).await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        let kept = harness.db.fetch_server(&server.id).await;
        let row = harness.db.fetch_server_protection(&server.id).await;
        delete_channel_node(channel.id()).await.expect("cleanup");
        delete_channel_voice_state(&uvc, &[owner.id.clone()])
            .await
            .expect("cleanup");
        assert_ne!(status, Status::NoContent, "{}", body);
        assert!(body.contains("UnknownNode"), "{}", body);
        kept.expect("the server stays");
        assert_eq!(row.expect("the row can be read"), None);

        harness
            .db
            .force_delete_member(&revolt_database::MemberCompositeKey {
                server: server.id.clone(),
                user: owner.id.clone(),
            })
            .await
            .expect("no membership");
        let response = leave(&harness, &session.token, &server.id).await;
        assert_eq!(response.status(), Status::NoContent);
        assert!(harness.db.fetch_server(&server.id).await.is_err());
        assert!(harness.db.fetch_channel(channel.id()).await.is_err());
        assert_eq!(
            harness
                .db
                .fetch_server_protection(&server.id)
                .await
                .expect("the row can be read"),
            None
        );
    }

    // Compile-only without RabbitMQ and Redis: see the section note above.
    #[test]
    fn a_stranger_is_told_the_same_of_either_kind_of_server() {
        crate::util::test::rt().block_on(Box::pin(
            a_stranger_is_told_the_same_of_either_kind_of_server_case(),
        ))
    }

    /// Someone who is not a member gets the 404 of a missing server, from a
    /// Protected server as from an ordinary one, and nothing is deleted. The
    /// owner of either deletes it without a membership, as a delete that
    /// stopped half way may have left them, and the server's own people are
    /// told.
    /// Controls: the membership not asked for in the branch of whoever is not
    /// the owner; asked for in the owner's, for either kind
    async fn a_stranger_is_told_the_same_of_either_kind_of_server_case() {
        use crate::routes::servers::server_create::tests::{protected_server, servers_on, staff};

        servers_on().await;
        let mut harness = TestHarness::new().await;
        let (owner_session, owner) = staff(&harness).await;
        let (stranger, _) = staff(&harness).await;
        let (_, ordinary_session, ordinary_owner) = harness.new_user().await;
        let protected = protected_server(&harness, &owner).await;
        let (ordinary, _) = harness.new_server(&ordinary_owner).await;

        for (token, id, stored) in [
            (&stranger.token, "01MISSINGSERVER00000000000", false),
            (&stranger.token, protected.id.as_str(), true),
            (&stranger.token, ordinary.id.as_str(), true),
        ] {
            let response = leave(&harness, token, id).await;
            assert_eq!(response.status(), Status::NotFound, "{}", id);
            let body = response.into_string().await.unwrap_or_default();
            assert!(body.contains("NotFound"), "{}: {}", id, body);
            assert_eq!(harness.db.fetch_server(id).await.is_ok(), stored, "{}", id);
        }

        // `new_server` made the ordinary one without a membership
        harness
            .db
            .force_delete_member(&revolt_database::MemberCompositeKey {
                server: protected.id.clone(),
                user: owner.id.clone(),
            })
            .await
            .expect("no membership");
        for (token, id, owner) in [
            (&owner_session.token, &protected.id, &owner),
            (&ordinary_session.token, &ordinary.id, &ordinary_owner),
        ] {
            assert!(harness.db.fetch_member(id, &owner.id).await.is_err());
            let response = leave(&harness, token, id).await;
            assert_eq!(response.status(), Status::NoContent, "{}", id);
            drop(response);
            assert!(harness.db.fetch_server(id).await.is_err(), "{}", id);
            harness
                .wait_for_event(
                    id,
                    |event| matches!(event, EventV1::ServerDelete { id: gone } if gone == id),
                )
                .await;
        }
    }

    // ---- the leave's order, pinned on its text (AFK S-3 D-2, S6A-1) --------

    /// `delete`'s body, comment lines dropped and whitespace collapsed.
    fn route_body() -> String {
        const SOURCE: &str = include_str!("server_delete.rs");
        let at = SOURCE
            .find("pub async fn delete(")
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

    /// AFK S-3 S6A-1 (amending D-2 for the leave): in the leave branch (the
    /// one after the owner's `server.delete`), the membership removal,
    /// `?`-propagated, precedes the eviction from every call in the server,
    /// whose error is reported exactly once and discarded (DS-1), never
    /// propagated; and the single-pointer removal is gone. The report is
    /// pinned here because no route test observes it: an `InternalError` was
    /// already reported where it arose, anything else goes through
    /// `to_internal_error()` once. Protected channels 6.3 (audit C3): the
    /// removal's kept seat-release error is the branch's answer, after the
    /// eviction. Mutations: the eviction moved back above the membership
    /// removal; its error propagated with `?`; the report dropped; the
    /// report made unconditional (an `InternalError` reported twice); the
    /// kept error answered before the eviction or dropped.
    #[test]
    fn a_leave_removes_the_membership_before_evicting() {
        const BRANCH: &str = "server.delete(db).await \u{7d} else \u{7b}";
        const REMOVE: &str = "member .remove_with_outcome( db, &server, RemovalIntention::Leave, \
                              options.leave_silently.unwrap_or_default(), ) .await?;";
        const EVICT: &str = "if let Err(error) = \
                             remove_user_from_server_voice(db, voice_client, &server, &user.id).await \
                             \u{7b}";
        const REPORT: &str = "if !matches!(error.error_type, ErrorType::InternalError) \u{7b} \
                              let _ = Err::<(), _>(error).to_internal_error(); \u{7d} \u{7d} \
                              removal.into_result() \u{7d}";

        let body = route_body();
        let mut last = 0;
        for needle in [BRANCH, REMOVE, EVICT, REPORT] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the route must carry `{needle}` exactly once: {body}"
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
        assert_eq!(
            body.matches("remove_user_from_server_voice(").count(),
            1,
            "the leave evicts once, and never with `?`: {body}"
        );
        assert_eq!(
            body.matches("to_internal_error()").count(),
            1,
            "a failed eviction is reported exactly once: {body}"
        );
        for banned in [
            "get_user_voice_channel_in_server(",
            "remove_user_from_voice_channel(",
        ] {
            assert!(
                !body.contains(banned),
                "the route must not call `{}`: {}",
                banned,
                body
            );
        }
    }
}

#[cfg(test)]
mod guest_test {
    use crate::util::test::{guests_on, new_guest, TestHarness};
    use revolt_database::{Member, Message, PartialServer, User};
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    /// The status and the error `type` ("" when the body has none)
    async fn leave(harness: &TestHarness, token: &str, server_id: &str) -> (Status, String) {
        let response = harness
            .client
            .delete(format!("/servers/{server_id}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let kind = response
            .into_json::<Value>()
            .await
            .and_then(|body| body["type"].as_str().map(str::to_string))
            .unwrap_or_default();
        (status, kind)
    }

    async fn fetch_self(harness: &TestHarness, token: &str) -> Status {
        harness
            .client
            .get("/users/@me")
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await
            .status()
    }

    /// A plain message row from `author` in `channel`
    #[allow(clippy::disallowed_methods)] // fixtures are stored directly
    async fn stored_message(harness: &TestHarness, channel: &str, author: &User) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.to_string(),
            author: author.id.clone(),
            content: Some("stored message".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&message).await.expect("message");
        message
    }

    #[test]
    fn a_guest_that_leaves_its_server_is_removed() {
        crate::util::test::rt().block_on(a_guest_that_leaves_its_server_is_removed_case())
    }

    /// A guest leaving its server is removed: member row, user, account,
    /// session and its messages are gone and its token is dead. The server
    /// is still there. An ordinary member who leaves only loses the
    /// membership.
    ///
    /// Control: the removal call dropped -> the guest's user row, session
    /// and message are still there.
    async fn a_guest_that_leaves_its_server_is_removed_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &member, None)
            .await
            .expect("member");
        let (guest, session) = new_guest(&harness.db, &server).await;

        let theirs = stored_message(&harness, channels[0].id(), &guest).await;
        let kept = stored_message(&harness, channels[0].id(), &member).await;

        // A server the guest is not in is not there for it, and costs it
        // nothing
        let (other, _) = harness.new_server(&owner).await;
        let (status, kind) = leave(&harness, &session.token, &other.id).await;
        assert_eq!(status, Status::NotFound, "{kind}");
        assert!(harness.db.fetch_user(&guest.id).await.is_ok());
        assert!(harness
            .db
            .fetch_member(&server.id, &guest.id)
            .await
            .is_ok());

        let (status, kind) = leave(&harness, &session.token, &server.id).await;
        assert_eq!(status, Status::NoContent, "{kind}");

        assert!(harness
            .db
            .fetch_member(&server.id, &guest.id)
            .await
            .is_err());
        assert!(matches!(
            harness
                .db
                .fetch_user(&guest.id)
                .await
                .expect_err("the user row is gone")
                .error_type,
            ErrorType::NotFound
        ));
        assert!(harness.db.fetch_account(&guest.id).await.is_err());
        assert!(harness.db.fetch_session(&session.id).await.is_err());
        assert!(harness.db.fetch_message(&theirs.id).await.is_err());
        assert_eq!(
            fetch_self(&harness, &session.token).await,
            Status::Unauthorized
        );
        assert!(
            harness.db.fetch_server(&server.id).await.is_ok(),
            "a guest leaves, and never deletes"
        );

        // An ordinary member: the membership goes, the rest stays
        let (status, kind) = leave(&harness, &member_session.token, &server.id).await;
        assert_eq!(status, Status::NoContent, "{kind}");
        assert!(harness
            .db
            .fetch_member(&server.id, &member.id)
            .await
            .is_err());
        assert!(harness.db.fetch_user(&member.id).await.is_ok());
        assert!(harness.db.fetch_account(&member.id).await.is_ok());
        assert!(harness.db.fetch_session(&member_session.id).await.is_ok());
        assert!(harness.db.fetch_message(&kept.id).await.is_ok());
        assert_eq!(
            fetch_self(&harness, &member_session.token).await,
            Status::Ok
        );
    }

    #[test]
    fn a_guest_never_deletes_a_server() {
        crate::util::test::rt().block_on(a_guest_never_deletes_a_server_case())
    }

    /// A guest whose server row names it as the owner (no path writes
    /// that; the row is edited by hand) is refused, and nothing is deleted.
    ///
    /// Control: the guest check in the owner branch dropped -> 204 and the
    /// server is gone.
    async fn a_guest_never_deletes_a_server_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    owner: Some(guest.id.clone()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the guest written in as the owner");
        assert_eq!(
            harness
                .db
                .fetch_server(&server.id)
                .await
                .expect("server")
                .owner,
            guest.id,
            "the fixture: the stored row names the guest as its owner"
        );

        let (status, kind) = leave(&harness, &session.token, &server.id).await;
        assert_eq!(status, Status::Forbidden);
        assert_eq!(kind, "GuestNotAllowed");

        assert!(harness.db.fetch_server(&server.id).await.is_ok());
        assert!(harness.db.fetch_user(&guest.id).await.is_ok());
        assert!(harness
            .db
            .fetch_member(&server.id, &guest.id)
            .await
            .is_ok());
    }
}
