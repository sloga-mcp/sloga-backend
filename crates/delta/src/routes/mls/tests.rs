//! In-crate Rocket tests for the MLS delivery service (plan §2.6). Run
//! under both `TEST_DB=REFERENCE` and `TEST_DB=MONGODB`; the driver-level
//! concurrency matrix (create race, commit race, claim atomicity,
//! one-device CAS, supersedes, sweeps) lives in
//! `revolt-database::models::mls::tests`.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::Signer;
use revolt_database::{
    mls_credential_binding_payload, mls_join_intent_payload, Channel, E2EEContentType,
    E2EEEnvelope, Member, Session, User, E2EE_PROTOCOL_VERSION,
};
use revolt_models::v0;
use rocket::http::{ContentType, Header, Status};
use ulid::Ulid;

use crate::routes::e2ee::tests::{publish_device, TestDevice};
use crate::util::test::TestHarness;

/// A user's E2EE device plus its MLS signing material
pub struct MlsTestDevice {
    pub device: TestDevice,
    pub mls_signature_key: String,
}

impl MlsTestDevice {
    fn binding_signature(&self, user_id: &str) -> String {
        let identity_key =
            STANDARD_NO_PAD.encode(self.device.signing_key.verifying_key().as_bytes());
        let payload = mls_credential_binding_payload(
            user_id,
            &self.device.device_id,
            &self.mls_signature_key,
            &identity_key,
        );
        STANDARD_NO_PAD.encode(self.device.signing_key.sign(payload.as_bytes()).to_bytes())
    }

    fn join_signature(&self, user_id: &str, group_id: &str, key_package_ref: &str) -> String {
        let payload = mls_join_intent_payload(
            user_id,
            &self.device.device_id,
            group_id,
            key_package_ref,
        );
        STANDARD_NO_PAD.encode(self.device.signing_key.sign(payload.as_bytes()).to_bytes())
    }

    fn publish_body(
        &self,
        user_id: &str,
        refs: &[&str],
        last_resort: Option<&str>,
    ) -> v0::DataPublishMlsKeyPackages {
        v0::DataPublishMlsKeyPackages {
            device_id: self.device.device_id.clone(),
            mls_signature_key: self.mls_signature_key.clone(),
            binding_signature: self.binding_signature(user_id),
            key_packages: refs
                .iter()
                .map(|reference| v0::MlsKeyPackageUpload {
                    key_package_ref: reference.to_string(),
                    key_package: STANDARD_NO_PAD.encode(b"opaque key package bytes"),
                })
                .collect(),
            last_resort: last_resort.map(|reference| v0::MlsKeyPackageUpload {
                key_package_ref: reference.to_string(),
                key_package: STANDARD_NO_PAD.encode(b"opaque last resort bytes"),
            }),
        }
    }
}

fn group_id(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

/// Enroll an E2EE device for the user and publish MLS packages for it
async fn enroll_mls_device(
    harness: &TestHarness,
    account_id: &str,
    user_id: &str,
    session_token: &str,
    refs: &[&str],
    last_resort: Option<&str>,
) -> MlsTestDevice {
    let device = publish_device(harness, account_id, session_token, 1).await;
    let mls_device = MlsTestDevice {
        device,
        mls_signature_key: STANDARD_NO_PAD.encode([7u8; 32]),
    };

    // No MFA ticket: the device-bound session + verified credential binding
    // is the publish credential (publish-UX plan §3.1)
    let response = harness
        .client
        .put("/mls/key_packages")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session_token.to_string()))
        .body(serde_json::to_string(&mls_device.publish_body(user_id, refs, last_resort)).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "mls publish must succeed");

    mls_device
}

/// A server with a voice channel, owned by `owner`, with `member` added —
/// the stranger-co-member topology (plan §2.3): the two users share ONLY
/// this channel
async fn voice_channel_with_members(
    harness: &TestHarness,
    owner: &User,
    members: &[&User],
) -> Channel {
    let (server, _channels) = harness.new_server(owner).await;

    let channel = Channel::create_server_channel(
        &harness.db,
        &mut server.clone(),
        v0::DataCreateServerChannel {
            channel_type: v0::LegacyServerChannelType::Text,
            name: "Voice".to_string(),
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
    .expect("voice channel");

    for member in members {
        Member::create(&harness.db, &server, member, None)
            .await
            .expect("member");
    }

    // Group creation requires call presence (plan §2.3 "is in the call
    // of"); the dev config defines LiveKit nodes, so the check is live in
    // tests — seed the Redis voice state the ingress would have written
    let voice_channel = revolt_database::voice::UserVoiceChannel::from_channel(&channel);
    for user in std::iter::once(owner).chain(members.iter().copied()) {
        revolt_database::voice::create_voice_state(
            &voice_channel,
            &user.id,
            iso8601_timestamp::Timestamp::now_utc(),
        )
        .await
        .expect("voice state");
    }

    channel
}

async fn post_json<'a>(
    harness: &'a TestHarness,
    session: &Session,
    uri: String,
    body: String,
) -> rocket::local::asynchronous::LocalResponse<'a> {
    harness
        .client
        .post(uri)
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(body)
        .dispatch()
        .await
}

#[test]
fn full_flow_create_join_commit_fanout() {
    crate::util::test::rt().block_on(full_flow_create_join_commit_fanout_case())
}

async fn full_flow_create_join_commit_fanout_case() {
    let mut harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    // A and B are STRANGERS sharing only a server voice channel — the
    // co-presence eligibility class is what admits them (plan §2.3)
    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;

    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0", "a1"],
        Some("alast"),
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0", "b1"],
        Some("blast"),
    )
    .await;

    // A registers the group. (Responses borrow the harness, so each request
    // is scoped — wait_for_event below needs &mut harness.)
    let gid = group_id(1);
    {
        let response = post_json(
            &harness,
            &session_a,
            "/mls/groups".to_string(),
            serde_json::to_string(&v0::DataCreateMlsGroup {
                group_id: gid.clone(),
                channel_id: channel.id().to_string(),
                device_id: device_a.device.device_id.clone(),
                supersedes: None,
                kind: None,
                generation: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }

    // B racing with a DIFFERENT group id gets 409 carrying A's group id
    {
        let response = post_json(
            &harness,
            &session_b,
            "/mls/groups".to_string(),
            serde_json::to_string(&v0::DataCreateMlsGroup {
                group_id: group_id(2),
                channel_id: channel.id().to_string(),
                device_id: device_b.device.device_id.clone(),
                supersedes: None,
                kind: None,
                generation: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Conflict);
        match response.into_json::<v0::ResponseCreateMlsGroup>().await {
            Some(v0::ResponseCreateMlsGroup::Conflict {
                open_group_id,
                channel_id,
            }) => {
                assert_eq!(open_group_id, gid);
                // The DS asserts the open group's channel — the client's T-15
                // guard compares this against its route-truth channel (H2)
                assert_eq!(channel_id, channel.id().to_string());
            }
            other => panic!("expected conflict body, got {:?}", other),
        }
    }

    // B signals join intent (signed) — members receive MlsJoinRequested
    {
        let response = post_json(
            &harness,
            &session_b,
            format!("/mls/groups/{gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_b.device.device_id.clone(),
                key_package_ref: "b0".to_string(),
                signature: device_b.join_signature(&user_b.id, &gid, "b0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NoContent);
    }

    let event = harness
        .wait_for_event(&format!("{}!", user_a.id), |event| {
            matches!(
                event,
                revolt_database::events::client::EventV1::MlsJoinRequested { .. }
            )
        })
        .await;
    if let revolt_database::events::client::EventV1::MlsJoinRequested {
        group_id: event_group,
        user_id: event_user,
        key_package_ref,
        rejoin,
        ..
    } = event
    {
        assert_eq!(event_group, gid);
        assert_eq!(event_user, user_b.id);
        assert_eq!(key_package_ref, "b0");
        assert!(!rejoin, "a non-member's intent is a normal join");
    }

    // A (stranger co-member) claims B's KeyPackage — the co-presence class
    let response = post_json(
        &harness,
        &session_a,
        "/mls/key_packages/claim".to_string(),
        serde_json::to_string(&v0::DataClaimMlsKeyPackages {
            device_id: device_a.device.device_id.clone(),
            group_id: gid.clone(),
            targets: vec![v0::MlsMemberDevice {
                user_id: user_b.id.clone(),
                device_id: device_b.device.device_id.clone(),
            }],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseClaimMlsKeyPackages = response.into_json().await.unwrap();
    assert_eq!(body.results.len(), 1);
    match &body.results[0].status {
        v0::MlsClaimStatus::Claimed { reused, .. } => assert!(!*reused),
        other => panic!("expected claim, got {:?}", other),
    }

    // A commits epoch 1 adding B, with a Welcome
    let commit_body = |payload: &str| {
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_a.device.device_id.clone(),
            epoch: 1,
            commit: STANDARD_NO_PAD.encode(payload.as_bytes()),
            welcome: Some(STANDARD_NO_PAD.encode(b"welcome bytes")),
            added: vec![v0::MlsMemberDevice {
                user_id: user_b.id.clone(),
                device_id: device_b.device.device_id.clone(),
            }],
            removed: vec![],
        })
        .unwrap()
    };

    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        commit_body("commit one"),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // Fan-out set correctness: B's device got the WELCOME (a joiner cannot
    // read a commit for a group it is not in yet); A, the committer, got
    // nothing
    let envelopes_b = harness
        .db
        .fetch_e2ee_envelopes(&user_b.id, &device_b.device.device_id, 10)
        .await
        .unwrap();
    assert_eq!(envelopes_b.len(), 1);
    assert!(matches!(
        envelopes_b[0].content_type,
        E2EEContentType::MlsWelcome
    ));
    assert_eq!(envelopes_b[0].group_id.as_deref(), Some(gid.as_str()));
    assert_eq!(envelopes_b[0].epoch, Some(1));

    let envelopes_a = harness
        .db
        .fetch_e2ee_envelopes(&user_a.id, &device_a.device.device_id, 10)
        .await
        .unwrap();
    assert!(envelopes_a.is_empty());

    // A re-submitting epoch 1 loses: 409 + the winning commit bytes
    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        commit_body("commit one prime"),
    )
    .await;
    assert_eq!(response.status(), Status::Conflict);
    match response.into_json::<v0::ResponseSubmitMlsCommit>().await {
        Some(v0::ResponseSubmitMlsCommit::Lost { winning }) => {
            assert_eq!(winning.epoch, 1);
            assert_eq!(
                winning.commit,
                STANDARD_NO_PAD.encode(b"commit one".as_slice())
            );
        }
        other => panic!("expected lost body, got {:?}", other),
    }

    // B (now a member) commits epoch 2 removing itself — commit envelope
    // goes to A's device
    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_b.device.device_id.clone(),
            epoch: 2,
            commit: STANDARD_NO_PAD.encode(b"commit two"),
            welcome: None,
            added: vec![],
            removed: vec![v0::MlsMemberDevice {
                user_id: user_b.id.clone(),
                device_id: device_b.device.device_id.clone(),
            }],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    let envelopes_a = harness
        .db
        .fetch_e2ee_envelopes(&user_a.id, &device_a.device.device_id, 10)
        .await
        .unwrap();
    assert_eq!(envelopes_a.len(), 1);
    assert!(matches!(
        envelopes_a[0].content_type,
        E2EEContentType::MlsCommit
    ));
    assert_eq!(envelopes_a[0].epoch, Some(2));

    // Gap refetch returns both commits ascending, with the current epoch —
    // for A, who is still a group member
    let response = harness
        .client
        .get(format!("/mls/groups/{gid}/commits?from_epoch=1"))
        .header(Header::new("x-session-token", session_a.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseFetchMlsCommits = response.into_json().await.unwrap();
    assert_eq!(body.current_epoch, 2);
    assert_eq!(body.commits.len(), 2);
    assert_eq!(body.commits[0].epoch, 1);
    assert_eq!(body.commits[1].epoch, 2);
    assert_eq!(body.commits[1].committer.user_id, user_b.id);

    // B was removed at epoch 2: though B still has channel access, B is no
    // longer a group MEMBER and must NOT be able to read the per-device
    // roster history — NotFound, not the commit metadata (gate finding 1,
    // device ids stay off channel co-members §3.5)
    let response = harness
        .client
        .get(format!("/mls/groups/{gid}/commits?from_epoch=0"))
        .header(Header::new("x-session-token", session_b.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::NotFound);
}

#[test]
fn rejoin_affordance_flags_and_solo_close() {
    crate::util::test::rt().block_on(rejoin_affordance_flags_and_solo_close_case())
}

async fn rejoin_affordance_flags_and_solo_close_case() {
    let mut harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;
    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        Some("alast"),
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        Some("blast"),
    )
    .await;

    // A registers the group and commits epoch 1 adding B (the DS commit
    // route does not require a prior intent — B being a MEMBER is the
    // precondition the rejoin arm keys on, and skipping the HTTP intent
    // keeps B's rejoin below outside the per-device intent slowmode).
    let gid = group_id(3);
    {
        let response = post_json(
            &harness,
            &session_a,
            "/mls/groups".to_string(),
            serde_json::to_string(&v0::DataCreateMlsGroup {
                group_id: gid.clone(),
                channel_id: channel.id().to_string(),
                device_id: device_a.device.device_id.clone(),
                supersedes: None,
                kind: None,
                generation: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }
    {
        let response = post_json(
            &harness,
            &session_a,
            format!("/mls/groups/{gid}/commits"),
            serde_json::to_string(&v0::DataSubmitMlsCommit {
                device_id: device_a.device.device_id.clone(),
                epoch: 1,
                commit: STANDARD_NO_PAD.encode(b"add b"),
                welcome: Some(STANDARD_NO_PAD.encode(b"welcome b")),
                added: vec![v0::MlsMemberDevice {
                    user_id: user_b.id.clone(),
                    device_id: device_b.device.device_id.clone(),
                }],
                removed: vec![],
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }

    // B — already a member (stale leaf after a local rejoin-fresh) —
    // signals join intent again: accepted (204, NOT the old 400) and fanned
    // out flagged `rejoin` so verifying members remove the stale leaf.
    {
        let response = post_json(
            &harness,
            &session_b,
            format!("/mls/groups/{gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_b.device.device_id.clone(),
                key_package_ref: "b0".to_string(),
                signature: device_b.join_signature(&user_b.id, &gid, "b0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NoContent);
    }
    let event = harness
        .wait_for_event(&format!("{}!", user_a.id), |event| {
            matches!(
                event,
                revolt_database::events::client::EventV1::MlsJoinRequested { .. }
            )
        })
        .await;
    if let revolt_database::events::client::EventV1::MlsJoinRequested {
        user_id: event_user,
        device_id: event_device,
        rejoin,
        ..
    } = event
    {
        assert_eq!(event_user, user_b.id);
        assert_eq!(event_device, device_b.device.device_id);
        assert!(rejoin, "an already-member device's intent is a rejoin");
    }

    // Solo-stale: A is the SOLE member of a fresh group on a second channel
    // and rejoins it — nobody can serve the rejoin (no other leaf-holder),
    // so the DS closes the group instead of fanning out.
    let solo_channel = voice_channel_with_members(&harness, &user_a, &[]).await;
    let solo_gid = group_id(4);
    {
        let response = post_json(
            &harness,
            &session_a,
            "/mls/groups".to_string(),
            serde_json::to_string(&v0::DataCreateMlsGroup {
                group_id: solo_gid.clone(),
                channel_id: solo_channel.id().to_string(),
                device_id: device_a.device.device_id.clone(),
                supersedes: None,
                kind: None,
                generation: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }
    {
        let response = post_json(
            &harness,
            &session_a,
            format!("/mls/groups/{solo_gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_a.device.device_id.clone(),
                key_package_ref: "a0".to_string(),
                signature: device_a.join_signature(&user_a.id, &solo_gid, "a0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NoContent);
    }
    // The group is now CLOSED: a further intent 404s (open == false), which
    // the joiner surfaces as `not_found` → re-establish → CREATE path.
    {
        let response = post_json(
            &harness,
            &session_a,
            format!("/mls/groups/{solo_gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_a.device.device_id.clone(),
                key_package_ref: "a0".to_string(),
                signature: device_a.join_signature(&user_a.id, &solo_gid, "a0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NotFound);
    }
}

#[test]
fn rejoin_outstanding_policy_requires_every_member_fresh() {
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{MlsJoinIntent, MlsMemberDevice};

    use super::join_intent::all_member_devices_rejoining;
    use super::REJOIN_OUTSTANDING_WINDOW_SECONDS;

    fn member(user: &str, device: &str) -> MlsMemberDevice {
        MlsMemberDevice {
            user_id: user.to_string(),
            device_id: device.to_string(),
        }
    }

    fn intent(now: Timestamp, user: &str, device: &str, age_seconds: i64) -> MlsJoinIntent {
        MlsJoinIntent {
            id: MlsJoinIntent::composite_id("g", user, device),
            group_id: "g".to_string(),
            user_id: user.to_string(),
            device_id: device.to_string(),
            key_package_ref: "ref0".to_string(),
            signature: "c2ln".to_string(),
            created_at: now.checked_sub(Duration::seconds(age_seconds)).unwrap(),
            generation: None,
            issued_at: None,
            protocol: None,
        }
    }

    let now = Timestamp::now_utc();
    let members = [member("a", "d1"), member("b", "d2")];

    // Every member device actively re-broadcasting → deadlocked
    assert!(all_member_devices_rejoining(
        &members,
        &[intent(now, "a", "d1", 0), intent(now, "b", "d2", 9)],
        now
    ));

    // One member holds no intent — it can still serve → not deadlocked
    assert!(!all_member_devices_rejoining(
        &members,
        &[intent(now, "a", "d1", 0)],
        now
    ));

    // An abandoned (stale) row does not count as outstanding
    assert!(!all_member_devices_rejoining(
        &members,
        &[
            intent(now, "a", "d1", 0),
            intent(now, "b", "d2", REJOIN_OUTSTANDING_WINDOW_SECONDS + 1)
        ],
        now
    ));

    // A different device of the same user does not cover the member device
    assert!(!all_member_devices_rejoining(
        &members,
        &[intent(now, "a", "d1", 0), intent(now, "b", "d9", 0)],
        now
    ));
}

#[test]
fn dual_reload_rejoin_closes_group() {
    crate::util::test::rt().block_on(dual_reload_rejoin_closes_group_case())
}

async fn dual_reload_rejoin_closes_group_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;
    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        Some("alast"),
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        Some("blast"),
    )
    .await;

    let gid = group_id(5);
    {
        let response = post_json(
            &harness,
            &session_a,
            "/mls/groups".to_string(),
            serde_json::to_string(&v0::DataCreateMlsGroup {
                group_id: gid.clone(),
                channel_id: channel.id().to_string(),
                device_id: device_a.device.device_id.clone(),
                supersedes: None,
                kind: None,
                generation: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }

    // B signals a NORMAL pre-admit join intent, storing an intent row
    {
        let response = post_json(
            &harness,
            &session_b,
            format!("/mls/groups/{gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_b.device.device_id.clone(),
                key_package_ref: "b0".to_string(),
                signature: device_b.join_signature(&user_b.id, &gid, "b0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NoContent);
    }

    // A admits B at epoch 1 — admission consumes B's intent row
    {
        let response = post_json(
            &harness,
            &session_a,
            format!("/mls/groups/{gid}/commits"),
            serde_json::to_string(&v0::DataSubmitMlsCommit {
                device_id: device_a.device.device_id.clone(),
                epoch: 1,
                commit: STANDARD_NO_PAD.encode(b"add b"),
                welcome: Some(STANDARD_NO_PAD.encode(b"welcome b")),
                added: vec![v0::MlsMemberDevice {
                    user_id: user_b.id.clone(),
                    device_id: device_b.device.device_id.clone(),
                }],
                removed: vec![],
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }

    // A rejoins (reload). B's pre-admit intent was consumed by the Add, so
    // B does NOT read as mid-rejoin: the group must stay open and the
    // rejoin must fan out for B to serve.
    {
        let response = post_json(
            &harness,
            &session_a,
            format!("/mls/groups/{gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_a.device.device_id.clone(),
                key_package_ref: "a0".to_string(),
                signature: device_a.join_signature(&user_a.id, &gid, "a0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NoContent);
    }
    let group = harness.db.fetch_mls_group(&gid).await.unwrap();
    assert!(
        group.open,
        "a consumed pre-admit intent must not count toward the dual-reload close"
    );

    // B rejoins too — now EVERY member device is mid-rejoin, nobody is
    // left to serve anyone: the DS closes the group (dual-reload deadlock)
    {
        let response = post_json(
            &harness,
            &session_b,
            format!("/mls/groups/{gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_b.device.device_id.clone(),
                key_package_ref: "b0".to_string(),
                signature: device_b.join_signature(&user_b.id, &gid, "b0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NoContent);
    }
    let group = harness.db.fetch_mls_group(&gid).await.unwrap();
    assert!(!group.open, "dual-reload deadlock must close the group");

    // Both sides now converge via CREATE: a further intent 404s (open ==
    // false), which the joiner surfaces as not_found → re-establish
    {
        let response = post_json(
            &harness,
            &session_a,
            format!("/mls/groups/{gid}/join_intent"),
            serde_json::to_string(&v0::DataMlsJoinIntent {
                device_id: device_a.device.device_id.clone(),
                key_package_ref: "a0".to_string(),
                signature: device_a.join_signature(&user_a.id, &gid, "a0"),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .unwrap(),
        )
        .await;
        assert_eq!(response.status(), Status::NotFound);
    }
}

#[test]
fn voice_participant_identity_mapping_round_trips() {
    crate::util::test::rt().block_on(voice_participant_identity_mapping_round_trips_case())
}

async fn voice_participant_identity_mapping_round_trips_case() {
    use revolt_database::voice::{
        clear_voice_participant_identities, delete_voice_participant_identity,
        get_voice_participant_identity, set_voice_participant_identity,
    };

    let _harness = TestHarness::new().await;
    let channel = format!("channel_{}", TestHarness::rand_string());
    let user = "01KX7HASD9FHBYA3XGKA5YACYX";
    let device = "4208aa7e9ff58761b2d7a5d6c45f7383";
    let identity = format!("{user}:{device}");

    // Absent mapping → bare user id (correct for non-E2EE participants;
    // logged for device-qualified ones)
    assert_eq!(
        get_voice_participant_identity(&channel, user).await.unwrap(),
        user
    );

    // Ingress records the device-qualified identity on join
    set_voice_participant_identity(&channel, user, &identity)
        .await
        .unwrap();
    assert_eq!(
        get_voice_participant_identity(&channel, user).await.unwrap(),
        identity
    );

    // Cleared on leave → back to the bare fallback
    delete_voice_participant_identity(&channel, user)
        .await
        .unwrap();
    assert_eq!(
        get_voice_participant_identity(&channel, user).await.unwrap(),
        user
    );

    // room_finished wipes the whole channel map (backstop for missed leaves)
    set_voice_participant_identity(&channel, user, &identity)
        .await
        .unwrap();
    clear_voice_participant_identities(&channel).await.unwrap();
    assert_eq!(
        get_voice_participant_identity(&channel, user).await.unwrap(),
        user
    );
}

#[test]
fn strangers_without_shared_channel_cannot_claim_or_create() {
    crate::util::test::rt().block_on(strangers_without_shared_channel_cannot_claim_or_create_case())
}

async fn strangers_without_shared_channel_cannot_claim_or_create_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    let (account_c, session_c, user_c) = harness.new_user().await;

    // A and B share a voice channel; C is a total stranger
    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;

    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        None,
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        None,
    )
    .await;
    let device_c = enroll_mls_device(
        &harness,
        &account_c.id,
        &user_c.id,
        &session_c.token,
        &["c0"],
        None,
    )
    .await;

    let gid = group_id(1);
    let response = post_json(
        &harness,
        &session_a,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: gid.clone(),
            channel_id: channel.id().to_string(),
            device_id: device_a.device.device_id.clone(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // C cannot create a group in a channel it cannot see
    let response = post_json(
        &harness,
        &session_c,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: group_id(3),
            channel_id: channel.id().to_string(),
            device_id: device_c.device.device_id.clone(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_ne!(response.status(), Status::Ok);
    assert_ne!(response.status(), Status::Conflict);

    // C cannot claim against the group either (no channel access)
    let response = post_json(
        &harness,
        &session_c,
        "/mls/key_packages/claim".to_string(),
        serde_json::to_string(&v0::DataClaimMlsKeyPackages {
            device_id: device_c.device.device_id.clone(),
            group_id: gid.clone(),
            targets: vec![v0::MlsMemberDevice {
                user_id: user_b.id.clone(),
                device_id: device_b.device.device_id.clone(),
            }],
        })
        .unwrap(),
    )
    .await;
    assert_ne!(response.status(), Status::Ok);

    // B claiming C (co-member claiming a NON-member stranger with no shared
    // channel/DM eligibility) is refused per target — NotFound, not a probe.
    // (The Reference driver's mutual queries were `todo!()` panics until the
    // 6.1 crypto gate; both drivers now fail closed here.)
    let response = post_json(
        &harness,
        &session_b,
        "/mls/key_packages/claim".to_string(),
        serde_json::to_string(&v0::DataClaimMlsKeyPackages {
            device_id: device_b.device.device_id.clone(),
            group_id: gid.clone(),
            targets: vec![v0::MlsMemberDevice {
                user_id: user_c.id.clone(),
                device_id: device_c.device.device_id.clone(),
            }],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseClaimMlsKeyPackages = response.into_json().await.unwrap();
    assert!(matches!(
        body.results[0].status,
        v0::MlsClaimStatus::NotFound
    ));
}

#[test]
fn blocked_pair_in_shared_channel_cannot_claim() {
    crate::util::test::rt().block_on(blocked_pair_in_shared_channel_cannot_claim_case())
}

async fn blocked_pair_in_shared_channel_cannot_claim_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;

    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        None,
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        None,
    )
    .await;

    let gid = group_id(1);
    let response = post_json(
        &harness,
        &session_a,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: gid.clone(),
            channel_id: channel.id().to_string(),
            device_id: device_a.device.device_id.clone(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // A blocks B — claim is FETCH-like, so the blocked pair is refused even
    // though they share the channel (slice-5 deliver-vs-fetch asymmetry)
    user_a
        .clone()
        .apply_relationship(
            &harness.db,
            &mut user_b.clone(),
            revolt_database::RelationshipStatus::Blocked,
            revolt_database::RelationshipStatus::BlockedOther,
            None,
        )
        .await
        .expect("block");

    let response = post_json(
        &harness,
        &session_a,
        "/mls/key_packages/claim".to_string(),
        serde_json::to_string(&v0::DataClaimMlsKeyPackages {
            device_id: device_a.device.device_id.clone(),
            group_id: gid.clone(),
            targets: vec![v0::MlsMemberDevice {
                user_id: user_b.id.clone(),
                device_id: device_b.device.device_id.clone(),
            }],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseClaimMlsKeyPackages = response.into_json().await.unwrap();
    assert!(matches!(
        body.results[0].status,
        v0::MlsClaimStatus::NotFound
    ));
}

#[test]
fn publish_validates_binding_caps_and_immutability() {
    crate::util::test::rt().block_on(publish_validates_binding_caps_and_immutability_case())
}

async fn publish_validates_binding_caps_and_immutability_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;

    let e2ee_device = publish_device(&harness, &account.id, &session.token, 1).await;
    let mls_device = MlsTestDevice {
        device: e2ee_device,
        mls_signature_key: STANDARD_NO_PAD.encode([7u8; 32]),
    };

    // Tampered binding signature is refused
    let mut body = mls_device.publish_body(&user.id, &["k0"], None);
    body.binding_signature = STANDARD_NO_PAD.encode([0u8; 64]);
    let response = harness
        .client
        .put("/mls/key_packages")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&body).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);

    // Valid FIRST publish needs no MFA ticket (publish-UX plan §3.1): the
    // device-bound session + verified credential binding is the credential.
    // A stray X-MFA-Ticket header from an older client is simply ignored —
    // it must never fail the request.
    let response = harness
        .client
        .put("/mls/key_packages")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", "stray-legacy-ticket"))
        .body(
            serde_json::to_string(&mls_device.publish_body(&user.id, &["k0", "k1"], Some("lr")))
                .unwrap(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);

    // Replenish; upsert-aware accounting: same refs don't double-count
    let response = post_put_publish(&harness, &session, &mls_device, &user.id, &["k0", "k2"], None)
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponsePublishMlsKeyPackages = response.into_json().await.unwrap();
    assert_eq!(body.key_package_count, 3, "k0 replaced in place, k2 added");

    // The MLS signature key is immutable while packages are stored
    let impostor = MlsTestDevice {
        device: TestDevice {
            signing_key: mls_device.device.signing_key.clone(),
            device_id: mls_device.device.device_id.clone(),
            curve25519_key: mls_device.device.curve25519_key.clone(),
        },
        mls_signature_key: STANDARD_NO_PAD.encode([9u8; 32]),
    };
    let response = post_put_publish(&harness, &session, &impostor, &user.id, &["k9"], None).await;
    assert_eq!(response.status(), Status::BadRequest);

    // Cap self-heal (publish-UX plan §3.4): pushing past MAX_KEY_PACKAGES
    // prunes the device's oldest packages instead of refusing — the fresh
    // batch survives intact and the count converges on the cap
    let too_many: Vec<String> = (0..99).map(|i| format!("bulk{i}")).collect();
    let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let response = post_put_publish(&harness, &session, &mls_device, &user.id, &refs, None).await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponsePublishMlsKeyPackages = response.into_json().await.unwrap();
    assert_eq!(
        body.key_package_count, 100,
        "prune converges on MAX_KEY_PACKAGES"
    );

    // A single batch that ALONE exceeds the cap is still structurally refused
    // (no amount of pruning makes room for it)
    let way_too_many: Vec<String> = (0..101).map(|i| format!("flood{i}")).collect();
    let refs: Vec<&str> = way_too_many.iter().map(String::as_str).collect();
    let response = post_put_publish(&harness, &session, &mls_device, &user.id, &refs, None).await;
    assert_eq!(response.status(), Status::BadRequest);
}

async fn post_put_publish<'a>(
    harness: &'a TestHarness,
    session: &Session,
    device: &MlsTestDevice,
    user_id: &str,
    refs: &[&str],
    last_resort: Option<&str>,
) -> rocket::local::asynchronous::LocalResponse<'a> {
    harness
        .client
        .put("/mls/key_packages")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&device.publish_body(user_id, refs, last_resort)).unwrap())
        .dispatch()
        .await
}

#[test]
fn join_intent_signature_one_device_and_rate_limit() {
    crate::util::test::rt().block_on(join_intent_signature_one_device_and_rate_limit_case())
}

async fn join_intent_signature_one_device_and_rate_limit_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;

    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        None,
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        None,
    )
    .await;

    let gid = group_id(1);
    let response = post_json(
        &harness,
        &session_a,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: gid.clone(),
            channel_id: channel.id().to_string(),
            device_id: device_a.device.device_id.clone(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // Forged signature is refused (defense in depth)
    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/join_intent"),
        serde_json::to_string(&v0::DataMlsJoinIntent {
            device_id: device_b.device.device_id.clone(),
            key_package_ref: "b0".to_string(),
            signature: STANDARD_NO_PAD.encode([0u8; 64]),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::BadRequest);

    // A member's OWN device signalling intent is refused (one-device rule:
    // the creator's user already has a live leaf). The second device is on
    // its own session so the first stays registered.
    let session_a2 = account_a
        .create_session(&harness.db, String::new())
        .await
        .expect("second session");
    let second_device = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a2.token,
        &["a20"],
        None,
    )
    .await;
    let response = post_json(
        &harness,
        &session_a2,
        format!("/mls/groups/{gid}/join_intent"),
        serde_json::to_string(&v0::DataMlsJoinIntent {
            device_id: second_device.device.device_id.clone(),
            key_package_ref: "a20".to_string(),
            signature: second_device.join_signature(&user_a.id, &gid, "a20"),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::BadRequest);

    // Valid intent works once, then rapid re-broadcast is rate-limited
    let intent = serde_json::to_string(&v0::DataMlsJoinIntent {
        device_id: device_b.device.device_id.clone(),
        key_package_ref: "b0".to_string(),
        signature: device_b.join_signature(&user_b.id, &gid, "b0"),
        generation: None,
        issued_at: None,
        protocol: None,
    })
    .unwrap();

    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/join_intent"),
        intent.clone(),
    )
    .await;
    assert_eq!(response.status(), Status::NoContent);

    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/join_intent"),
        intent,
    )
    .await;
    assert_eq!(response.status(), Status::TooManyRequests);
}

#[test]
fn commit_size_caps_and_welcome_pairing() {
    crate::util::test::rt().block_on(commit_size_caps_and_welcome_pairing_case())
}

async fn commit_size_caps_and_welcome_pairing_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;

    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        None,
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        None,
    )
    .await;

    let gid = group_id(1);
    let response = post_json(
        &harness,
        &session_a,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: gid.clone(),
            channel_id: channel.id().to_string(),
            device_id: device_a.device.device_id.clone(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    let added_b = vec![v0::MlsMemberDevice {
        user_id: user_b.id.clone(),
        device_id: device_b.device.device_id.clone(),
    }];

    // Oversized commit (over the 64 KiB raw budget) is refused
    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_a.device.device_id.clone(),
            epoch: 1,
            commit: "A".repeat(super::encoded_len(super::MAX_MLS_COMMIT_RAW_SIZE) + 4),
            welcome: None,
            added: vec![],
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::UnprocessableEntity);

    // Oversized welcome (over the 256 KiB raw budget) is refused
    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_a.device.device_id.clone(),
            epoch: 1,
            commit: STANDARD_NO_PAD.encode(b"small"),
            welcome: Some("A".repeat(super::encoded_len(super::MAX_MLS_WELCOME_RAW_SIZE) + 4)),
            added: added_b.clone(),
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::UnprocessableEntity);

    // A welcome-SIZED welcome (just under the cap) is accepted — the size
    // class the old 64 KiB olm cap would have rejected (plan §2.2.4)
    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_a.device.device_id.clone(),
            epoch: 1,
            commit: STANDARD_NO_PAD.encode(b"real commit"),
            welcome: Some("A".repeat(super::encoded_len(super::MAX_MLS_WELCOME_RAW_SIZE) - 4)),
            added: added_b.clone(),
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // Welcome/added pairing violations are refused
    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_a.device.device_id.clone(),
            epoch: 2,
            commit: STANDARD_NO_PAD.encode(b"commit"),
            welcome: Some(STANDARD_NO_PAD.encode(b"welcome")),
            added: vec![],
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::BadRequest);

    // Oversized OLM envelope stays refused: the text-E2EE abuse budget is
    // NOT widened by the MLS caps (plan §2.2.4)
    let response = post_json(
        &harness,
        &session_a,
        "/e2ee/messages".to_string(),
        serde_json::to_string(&v0::DataSendE2EEMessages {
            mark_dm: None,
            device_id: device_a.device.device_id.clone(),
            protocol_version: E2EE_PROTOCOL_VERSION,
            envelopes: vec![v0::DataE2EEEnvelope {
                recipient_user_id: user_b.id.clone(),
                recipient_device_id: device_b.device.device_id.clone(),
                sequence: 0,
                ciphertext: "A".repeat(crate::routes::e2ee::MAX_CIPHERTEXT_LENGTH + 1),
            }],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::UnprocessableEntity);
}

#[test]
fn fanout_skips_devices_over_queue_budget() {
    crate::util::test::rt().block_on(fanout_skips_devices_over_queue_budget_case())
}

async fn fanout_skips_devices_over_queue_budget_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b]).await;

    let device_a = enroll_mls_device(
        &harness,
        &account_a.id,
        &user_a.id,
        &session_a.token,
        &["a0"],
        None,
    )
    .await;
    let device_b = enroll_mls_device(
        &harness,
        &account_b.id,
        &user_b.id,
        &session_b.token,
        &["b0"],
        None,
    )
    .await;

    let gid = group_id(1);
    let response = post_json(
        &harness,
        &session_a,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: gid.clone(),
            channel_id: channel.id().to_string(),
            device_id: device_a.device.device_id.clone(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // Pre-fill B's queue past the BYTE budget (three 11 MiB envelopes >
    // 32 MiB — inserted at the DB layer; route caps do not apply to the
    // budget seed, that is the point of the budget)
    // Built from the stored shape, naming only the fields it sets, so every
    // optional MLS field (all serde-defaulted) is absent: a plain Olm row
    let envelopes: Vec<E2EEEnvelope> = (0..3)
        .map(|_| {
            serde_json::from_value(serde_json::json!({
                "_id": Ulid::new().to_string(),
                "recipient_user_id": user_b.id,
                "recipient_device_id": device_b.device.device_id,
                "sender_user_id": user_a.id,
                "sender_device_id": device_a.device.device_id,
                "protocol_version": E2EE_PROTOCOL_VERSION,
                "sequence": 0,
                "ciphertext": "A".repeat(11 * 1024 * 1024),
                "timestamp": iso8601_timestamp::Timestamp::now_utc(),
                "content_type": "olm",
            }))
            .expect("an Olm envelope")
        })
        .collect();
    assert!(envelopes.iter().all(|envelope| {
        matches!(envelope.content_type, E2EEContentType::Olm)
            && envelope.group_id.is_none()
            && envelope.epoch.is_none()
    }));
    harness.db.insert_e2ee_envelopes(&envelopes).await.unwrap();

    // A's commit adding B: the Welcome for B is SKIPPED (budget), loudly
    // recoverable via gap refetch — availability-only (T-19 shape)
    let response = post_json(
        &harness,
        &session_a,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: device_a.device.device_id.clone(),
            epoch: 1,
            commit: STANDARD_NO_PAD.encode(b"commit"),
            welcome: Some(STANDARD_NO_PAD.encode(b"welcome")),
            added: vec![v0::MlsMemberDevice {
                user_id: user_b.id.clone(),
                device_id: device_b.device.device_id.clone(),
            }],
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    let queued = harness
        .db
        .fetch_e2ee_envelopes(&user_b.id, &device_b.device.device_id, 10)
        .await
        .unwrap();
    assert_eq!(queued.len(), 3, "the welcome was skipped, not queued");

    // The commit itself is still arbitrated and gap-fetchable
    let response = harness
        .client
        .get(format!("/mls/groups/{gid}/commits?from_epoch=1"))
        .header(Header::new("x-session-token", session_b.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseFetchMlsCommits = response.into_json().await.unwrap();
    assert_eq!(body.commits.len(), 1);
}

/// Create a group as `creator` and grow it to `creator + added` via an
/// epoch-1 commit (the only server-side way a roster grows)
async fn seed_group_with_members(
    harness: &TestHarness,
    session: &Session,
    creator_device: &str,
    channel_id: &str,
    gid: &str,
    added: &[v0::MlsMemberDevice],
) {
    let response = post_json(
        harness,
        session,
        "/mls/groups".to_string(),
        serde_json::to_string(&v0::DataCreateMlsGroup {
            group_id: gid.to_string(),
            channel_id: channel_id.to_string(),
            device_id: creator_device.to_string(),
            supersedes: None,
            kind: None,
            generation: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok, "group create must succeed");

    if added.is_empty() {
        return;
    }
    let response = post_json(
        harness,
        session,
        format!("/mls/groups/{gid}/commits"),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: creator_device.to_string(),
            epoch: 1,
            commit: STANDARD_NO_PAD.encode(b"commit"),
            welcome: Some(STANDARD_NO_PAD.encode(b"welcome")),
            added: added.to_vec(),
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Ok, "seed commit must win");
}

#[test]
fn ctl_messages_member_gated_capped_and_fanned_out() {
    crate::util::test::rt().block_on(ctl_messages_member_gated_capped_and_fanned_out_case())
}

async fn ctl_messages_member_gated_capped_and_fanned_out_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    let (account_c, session_c, user_c) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b, &user_c]).await;

    let device_a =
        enroll_mls_device(&harness, &account_a.id, &user_a.id, &session_a.token, &["a0"], None)
            .await;
    let device_b =
        enroll_mls_device(&harness, &account_b.id, &user_b.id, &session_b.token, &["b0"], None)
            .await;
    // C is enrolled + channel member but NOT a group member
    let device_c =
        enroll_mls_device(&harness, &account_c.id, &user_c.id, &session_c.token, &["c0"], None)
            .await;

    let gid = group_id(0x11);
    seed_group_with_members(
        &harness,
        &session_a,
        &device_a.device.device_id,
        &channel.id(),
        &gid,
        &[v0::MlsMemberDevice {
            user_id: user_b.id.clone(),
            device_id: device_b.device.device_id.clone(),
        }],
    )
    .await;

    // Member B sends a ctl → 204; queued for A's device ONLY (sender
    // excluded), content_type mls_ctl, no epoch
    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/messages"),
        serde_json::to_string(&v0::DataSendMlsMessage {
            device_id: device_b.device.device_id.clone(),
            ciphertext: STANDARD_NO_PAD.encode(b"opaque ctl announce"),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::NoContent);

    let queued_a = harness
        .db
        .fetch_e2ee_envelopes(&user_a.id, &device_a.device.device_id, 10)
        .await
        .unwrap();
    assert_eq!(queued_a.len(), 1, "one ctl envelope for the other member");
    assert!(matches!(
        queued_a[0].content_type,
        revolt_database::E2EEContentType::MlsCtl
    ));
    assert_eq!(queued_a[0].group_id.as_deref(), Some(gid.as_str()));
    assert_eq!(queued_a[0].epoch, None, "a ctl never carries an epoch");
    assert_eq!(queued_a[0].sender_user_id, user_b.id, "sender server-stamped");

    // B's mailbox holds the seed Welcome but must hold NO ctl — the sender
    // never receives its own announce
    let queued_b = harness
        .db
        .fetch_e2ee_envelopes(&user_b.id, &device_b.device.device_id, 10)
        .await
        .unwrap();
    assert!(
        !queued_b
            .iter()
            .any(|env| matches!(env.content_type, revolt_database::E2EEContentType::MlsCtl)),
        "the sender never receives its own ctl"
    );

    // Non-member device (channel access, no group membership) → refused
    let response = post_json(
        &harness,
        &session_c,
        format!("/mls/groups/{gid}/messages"),
        serde_json::to_string(&v0::DataSendMlsMessage {
            device_id: device_c.device.device_id.clone(),
            ciphertext: STANDARD_NO_PAD.encode(b"forged"),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::BadRequest);

    // Over the 4 KiB raw size cap → refused
    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/messages"),
        serde_json::to_string(&v0::DataSendMlsMessage {
            device_id: device_b.device.device_id.clone(),
            ciphertext: "A".repeat(super::encoded_len(super::MAX_MLS_CTL_RAW_SIZE) + 4),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::BadRequest);

    // Rate limit: burst 2 per window per (group, sender) — B already sent 1
    // (the oversize + non-member attempts never reach the limiter)
    let ok = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/messages"),
        serde_json::to_string(&v0::DataSendMlsMessage {
            device_id: device_b.device.device_id.clone(),
            ciphertext: STANDARD_NO_PAD.encode(b"second announce"),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(ok.status(), Status::NoContent);
    let limited = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/messages"),
        serde_json::to_string(&v0::DataSendMlsMessage {
            device_id: device_b.device.device_id.clone(),
            ciphertext: STANDARD_NO_PAD.encode(b"third announce"),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(limited.status(), Status::TooManyRequests);
}

#[test]
fn open_group_probe_access_and_absence() {
    crate::util::test::rt().block_on(open_group_probe_access_and_absence_case())
}

async fn open_group_probe_access_and_absence_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (_account_s, session_s, _user_s) = harness.new_user().await; // stranger

    let channel = voice_channel_with_members(&harness, &user_a, &[]).await;
    let device_a =
        enroll_mls_device(&harness, &account_a.id, &user_a.id, &session_a.token, &["a0"], None)
            .await;

    // No open group yet → 404
    let response = harness
        .client
        .get(format!("/mls/channels/{}/open_group", channel.id()))
        .header(Header::new("x-session-token", session_a.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::NotFound);

    let gid = group_id(0x22);
    seed_group_with_members(
        &harness,
        &session_a,
        &device_a.device.device_id,
        &channel.id(),
        &gid,
        &[],
    )
    .await;

    // Channel member → 200 with the open group + roster size
    let response = harness
        .client
        .get(format!("/mls/channels/{}/open_group", channel.id()))
        .header(Header::new("x-session-token", session_a.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseOpenMlsGroup = response.into_json().await.unwrap();
    assert_eq!(body.group_id, gid);
    assert_eq!(body.member_count, 1);

    // A stranger with no channel access must not see group existence
    let response = harness
        .client
        .get(format!("/mls/channels/{}/open_group", channel.id()))
        .header(Header::new("x-session-token", session_s.token.clone()))
        .dispatch()
        .await;
    assert_ne!(
        response.status(),
        Status::Ok,
        "no channel access ⇒ no group metadata"
    );
}

#[test]
fn join_intent_call_full_boundary_and_rejoin_exemption() {
    crate::util::test::rt().block_on(join_intent_call_full_boundary_and_rejoin_exemption_case())
}

async fn join_intent_call_full_boundary_and_rejoin_exemption_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    let (account_c, session_c, user_c) = harness.new_user().await;

    let channel = voice_channel_with_members(&harness, &user_a, &[&user_b, &user_c]).await;

    let device_a =
        enroll_mls_device(&harness, &account_a.id, &user_a.id, &session_a.token, &["a0"], None)
            .await;
    let device_b =
        enroll_mls_device(&harness, &account_b.id, &user_b.id, &session_b.token, &["b0"], None)
            .await;
    let device_c =
        enroll_mls_device(&harness, &account_c.id, &user_c.id, &session_c.token, &["c0"], None)
            .await;

    // Roster at EXACTLY the cap: A + B via the route (registered devices),
    // then 98 synthetic member devices seeded at the DB layer — the route
    // rightly refuses unregistered added devices, but the cap check reads
    // the roster mirror, which is what we need at 100
    let gid = group_id(0x33);
    seed_group_with_members(
        &harness,
        &session_a,
        &device_a.device.device_id,
        &channel.id(),
        &gid,
        &[v0::MlsMemberDevice {
            user_id: user_b.id.clone(),
            device_id: device_b.device.device_id.clone(),
        }],
    )
    .await;

    let synthetic: Vec<revolt_database::MlsMemberDevice> = (0..98u32)
        .map(|index| revolt_database::MlsMemberDevice {
            user_id: format!("0SYNTHETICUSER{index:012}"),
            device_id: format!("{index:032x}"),
        })
        .collect();
    // The epoch-2 row is the stored epoch-1 row with its fields replaced, so
    // the seed names no field it does not set (a new optional commit field
    // keeps the epoch-1 row's value: empty on a Call commit)
    let mut seed = harness
        .db
        .fetch_mls_commits_from(&gid, 1, 1)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.epoch == 1)
        .expect("the epoch-1 seed commit");
    seed.id = revolt_database::MlsCommit::composite_id(&gid, 2);
    seed.group_id = gid.clone();
    seed.epoch = 2;
    seed.committer = revolt_database::MlsMemberDevice {
        user_id: user_a.id.clone(),
        device_id: device_a.device.device_id.clone(),
    };
    seed.commit = STANDARD_NO_PAD.encode(b"seed commit");
    seed.size = 16;
    seed.added = synthetic;
    seed.removed = vec![];
    seed.created_at = iso8601_timestamp::Timestamp::now_utc();
    seed.rejoin_intents = vec![];
    let outcome = harness.db.insert_mls_commit(&seed).await.unwrap();
    assert!(
        matches!(outcome, revolt_database::MlsCommitOutcome::Won),
        "db-layer roster seed must win epoch 2"
    );
    let seeded = harness.db.fetch_mls_group(&gid).await.unwrap();
    assert_eq!(seeded.members.len(), 100, "roster at exactly the cap");

    // A NEW member's intent at the cap → MlsCallFull (409), refused BEFORE
    // any claim/admit round-trip
    let response = post_json(
        &harness,
        &session_c,
        format!("/mls/groups/{gid}/join_intent"),
        serde_json::to_string(&v0::DataMlsJoinIntent {
            device_id: device_c.device.device_id.clone(),
            key_package_ref: STANDARD_NO_PAD.encode(b"ref-c"),
            signature: device_c.join_signature(
                &user_c.id,
                &gid,
                &STANDARD_NO_PAD.encode(b"ref-c"),
            ),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status(), Status::Conflict);
    assert!(
        response
            .into_string()
            .await
            .unwrap()
            .contains("MlsCallFull"),
        "the refusal must be the distinguishable MlsCallFull error"
    );

    // An EXISTING member device's re-intent (rejoin) at exactly-100 is
    // exempt — blocking it would permanently lock a crashed member out of
    // a full call (fold ME-3)
    let response = post_json(
        &harness,
        &session_b,
        format!("/mls/groups/{gid}/join_intent"),
        serde_json::to_string(&v0::DataMlsJoinIntent {
            device_id: device_b.device.device_id.clone(),
            key_package_ref: STANDARD_NO_PAD.encode(b"ref-b2"),
            signature: device_b.join_signature(
                &user_b.id,
                &gid,
                &STANDARD_NO_PAD.encode(b"ref-b2"),
            ),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        response.status(),
        Status::NoContent,
        "rejoin at cap must succeed"
    );
}

#[test]
fn flag_off_rejects_every_route() {
    crate::util::test::rt().block_on(flag_off_rejects_every_route_case())
}

/// A route's whole answer, status and JSON body. Error bodies no longer
/// carry `location` (upstream 2e8bf9d7), so this is (type, status, body).
async fn whole_answer(
    response: rocket::local::asynchronous::LocalResponse<'_>,
) -> (Status, serde_json::Value) {
    let status = response.status();
    let text = response.into_string().await.unwrap_or_default();
    let body = if text.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text))
    };
    (status, body)
}

/// The exact `FeatureDisabled { feature }` answer
fn feature_disabled(feature: &str) -> (Status, serde_json::Value) {
    (
        Status::BadRequest,
        serde_json::json!({ "type": "FeatureDisabled", "feature": feature }),
    )
}

/// A Text commit framed as a client frames it (design §3.12.2): the MLS
/// prefix for `group_id` at `epoch - 1`, the AD, then opaque bytes
fn framed_text_commit(group_id: &str, epoch: i64, ad: &[u8]) -> String {
    let mut bytes = vec![0x00, 0x01, 0x00, 0x02, 0x20];
    for index in 0..32 {
        bytes.push(u8::from_str_radix(&group_id[index * 2..index * 2 + 2], 16).expect("hex"));
    }
    bytes.extend_from_slice(&((epoch - 1) as u64).to_be_bytes());
    bytes.push(0x03);
    if ad.len() < 0x40 {
        bytes.push(ad.len() as u8);
    } else {
        bytes.push(0x40 | (ad.len() >> 8) as u8);
        bytes.push((ad.len() & 0xff) as u8);
    }
    bytes.extend_from_slice(ad);
    bytes.extend_from_slice(b"opaque private message content");
    STANDARD_NO_PAD.encode(bytes)
}

/// Media E2EE AND protected-channel growth off, E2EE on. Every Call route
/// and every unknown group id answers `FeatureDisabled { media_e2ee }`.
/// Every Text growth route (Text create, a new device's join intent,
/// KeyPackage claim, an Add commit) answers `FeatureDisabled
/// { protected_channels }` to a seated, session-bound viewer; the Text
/// maintenance routes (text group read, a rejoin intent, which is recovery
/// (S2-D32), Update commit, commit fetch) still work, and the Text send
/// refusal is unchanged (decisions 3 and 5 (W2)). Each answer is compared
/// whole.
async fn flag_off_rejects_every_route_case() {
    // overwrite_config is once-per-process and must run BEFORE the harness
    // primes the config cache (the create_account.rs test convention) —
    // process isolation comes from nextest; under plain `cargo test` this
    // test must run in its own process (e.g. filtered alone)
    revolt_config::overwrite_config(|settings| {
        settings.features.media_e2ee_enabled = false;
        settings.features.protected_channels.enabled = false;
    })
    .await;
    assert!(
        revolt_config::config().await.features.e2ee_enabled,
        "the Text plane's maintenance gate must stay open for this test"
    );

    let harness = TestHarness::new().await;
    let (_account, session, _user) = harness.new_user().await;

    // --- The Call plane and unknown group ids: the media gate answers ---

    // Bodies must deserialize (a malformed body is 422 before the handler
    // runs); the flag check must then fire FIRST in every handler
    let gid = group_id(1);
    let device = "aa".repeat(16);

    // Publish needs `e2ee && (media || protected)`: with both planes off it
    // is the media gate's own answer
    let response = harness
        .client
        .put("/mls/key_packages")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(format!(
            r#"{{"device_id":"{device}","mls_signature_key":"a","binding_signature":"a"}}"#
        ))
        .dispatch()
        .await;
    assert_eq!(
        whole_answer(response).await,
        feature_disabled("media_e2ee"),
        "publish"
    );

    for (uri, body) in [
        (
            "/mls/key_packages/claim".to_string(),
            format!(r#"{{"device_id":"{device}","group_id":"{gid}","targets":[]}}"#),
        ),
        (
            "/mls/groups".to_string(),
            format!(
                r#"{{"group_id":"{gid}","channel_id":"channel","device_id":"{device}"}}"#
            ),
        ),
        (
            format!("/mls/groups/{gid}/join_intent"),
            format!(r#"{{"device_id":"{device}","key_package_ref":"a","signature":"a"}}"#),
        ),
        (
            format!("/mls/groups/{gid}/commits"),
            format!(r#"{{"device_id":"{device}","epoch":1,"commit":"a"}}"#),
        ),
        (
            format!("/mls/groups/{gid}/messages"),
            format!(r#"{{"device_id":"{device}","ciphertext":"a"}}"#),
        ),
    ] {
        let response = post_json(&harness, &session, uri.clone(), body).await;
        assert_eq!(
            whole_answer(response).await,
            feature_disabled("media_e2ee"),
            "{uri}"
        );
    }

    // The open-group probe (GET) is flag-gated too
    let response = harness
        .client
        .get("/mls/channels/somechannel/open_group")
        .header(Header::new("x-session-token", session.token.clone()))
        .dispatch()
        .await;
    assert_eq!(
        whole_answer(response).await,
        feature_disabled("media_e2ee"),
        "open group"
    );

    let response = harness
        .client
        .get(format!("/mls/groups/{gid}/commits?from_epoch=0"))
        .header(Header::new("x-session-token", session.token.clone()))
        .dispatch()
        .await;
    assert_eq!(
        whole_answer(response).await,
        feature_disabled("media_e2ee"),
        "commit fetch"
    );

    // --- The Text plane: a seated owner, its device bound to its session ---

    let (account_owner, session_owner, owner) = harness.new_user().await;
    let protected = harness
        .new_protected_channel(&owner, &session_owner, &[])
        .await;
    let owner_device = &protected.owner_device;
    let channel_id = protected.channel.id().to_string();
    let text = harness
        .new_text_group(&protected.channel, owner_device, 0, None)
        .await;
    let ad = harness
        .db
        .fetch_seat_list(&channel_id)
        .await
        .expect("seat list read")
        .expect("a seat list")
        .commit_ad()
        .expect("commit ad");
    let owner_member = v0::MlsMemberDevice {
        user_id: owner.id.clone(),
        device_id: owner_device.device_id.clone(),
    };

    // Growth: every request is valid up to the gate, so the gate answers
    for (case, uri, body) in [
        (
            "text create",
            "/mls/groups".to_string(),
            serde_json::to_string(&v0::DataCreateMlsGroup {
                group_id: text.id.clone(),
                channel_id: channel_id.clone(),
                device_id: owner_device.device_id.clone(),
                supersedes: None,
                kind: Some(v0::MlsGroupKind::Text),
                generation: Some(0),
                protocol: None,
            })
            .unwrap(),
        ),
        (
            "text key package claim",
            "/mls/key_packages/claim".to_string(),
            serde_json::to_string(&v0::DataClaimMlsKeyPackages {
                device_id: owner_device.device_id.clone(),
                group_id: text.id.clone(),
                targets: vec![owner_member.clone()],
            })
            .unwrap(),
        ),
        (
            "text add commit",
            format!("/mls/groups/{}/commits", text.id),
            serde_json::to_string(&v0::DataSubmitMlsCommit {
                device_id: owner_device.device_id.clone(),
                epoch: 1,
                commit: framed_text_commit(&text.id, 1, &ad),
                welcome: Some(STANDARD_NO_PAD.encode(b"opaque welcome")),
                added: vec![owner_member.clone()],
                removed: vec![],
            })
            .unwrap(),
        ),
    ] {
        let response = post_json(&harness, &session_owner, uri, body).await;
        assert_eq!(
            whole_answer(response).await,
            feature_disabled("protected_channels"),
            "{case}"
        );
    }

    // A join intent is growth only for a NEW device (S2-D32): a second
    // device of the owner, bound to a second session of the owner and in
    // no group, gets the gate's answer
    let session_owner_new = account_owner
        .create_session(&harness.db, String::new())
        .await
        .expect("a second owner session");
    let new_owner_device = harness
        .new_e2ee_device(&owner, &session_owner_new.id, 0x80)
        .await;
    let response = post_json(
        &harness,
        &session_owner_new,
        format!("/mls/groups/{}/join_intent", text.id),
        serde_json::to_string(&v0::DataMlsJoinIntent {
            device_id: new_owner_device.device_id.clone(),
            key_package_ref: "a".to_string(),
            signature: "a".to_string(),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        whole_answer(response).await,
        feature_disabled("protected_channels"),
        "text join intent (new device)"
    );

    // Maintenance: the growth flag never stops these (decision 5 (W2))
    let response = harness
        .client
        .get(format!("/mls/channels/{channel_id}/text_group"))
        .header(Header::new("x-session-token", session_owner.token.clone()))
        .dispatch()
        .await;
    let (status, body) = whole_answer(response).await;
    assert_eq!(status, Status::Ok, "text group read: {body}");
    assert_eq!(body["group_id"], text.id.as_str(), "text group read");

    // A rejoin (the owner's member device) is recovery (S2-D32, doc #220):
    // it passes the gate with growth off and reaches the signature check,
    // which refuses the dummy signature
    let response = post_json(
        &harness,
        &session_owner,
        format!("/mls/groups/{}/join_intent", text.id),
        serde_json::to_string(&v0::DataMlsJoinIntent {
            device_id: owner_device.device_id.clone(),
            key_package_ref: "a".to_string(),
            signature: "a".to_string(),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        whole_answer(response).await,
        (
            Status::BadRequest,
            serde_json::json!({
                "type": "FailedValidation",
                "error": "invalid join intent signature"
            })
        ),
        "text rejoin intent"
    );

    // An Update commit (no Adds) wins with growth off; the refused Add
    // above stored nothing, so epoch 1 is still free
    let response = post_json(
        &harness,
        &session_owner,
        format!("/mls/groups/{}/commits", text.id),
        serde_json::to_string(&v0::DataSubmitMlsCommit {
            device_id: owner_device.device_id.clone(),
            epoch: 1,
            commit: framed_text_commit(&text.id, 1, &ad),
            welcome: None,
            added: vec![],
            removed: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        whole_answer(response).await,
        (Status::Ok, serde_json::json!({ "result": "Won" })),
        "text update commit"
    );

    let response = harness
        .client
        .get(format!("/mls/groups/{}/commits?from_epoch=0", text.id))
        .header(Header::new("x-session-token", session_owner.token.clone()))
        .dispatch()
        .await;
    let (status, body) = whole_answer(response).await;
    assert_eq!(status, Status::Ok, "text commit fetch: {body}");
    assert_eq!(
        body["commits"].as_array().map(Vec::len),
        Some(1),
        "text commit fetch: {body}"
    );

    // The Text send refusal is the same with every flag (B6)
    let response = post_json(
        &harness,
        &session_owner,
        format!("/mls/groups/{}/messages", text.id),
        serde_json::to_string(&v0::DataSendMlsMessage {
            device_id: owner_device.device_id.clone(),
            ciphertext: STANDARD_NO_PAD.encode(b"opaque ctl"),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        whole_answer(response).await,
        (
            Status::BadRequest,
            serde_json::json!({ "type": "InvalidOperation" })
        ),
        "text send"
    );
}

// Sibling-device close (mls-call-sibling-device-wedge plan §3, §4): the pure
// verdict the join-intent route reads before closing a call group whose sole
// leaf is the joiner's own stale sibling device, and the live set it reads.
// `join_intent_signature_one_device_and_rate_limit` above keeps asserting the
// sibling 400 on purpose: the harness pins no channel node, so the route gets
// no SFU listing (`live == None` → Refuse) and that test doubles as the
// listing-absent control for the route. It must not be "fixed" to expect the
// close.

#[test]
fn sibling_verdict_closes_only_when_an_answered_listing_lacks_the_sibling() {
    use std::collections::HashSet;

    use super::join_intent::{sibling_verdict, SiblingVerdict};

    fn live(pairs: &[(&str, &str)]) -> HashSet<(String, String)> {
        pairs
            .iter()
            .map(|(user, device)| (user.to_string(), device.to_string()))
            .collect()
    }

    // No listing (no node pinned, no room, or a listing error) → never close
    // on an SFU that did not answer
    assert_eq!(sibling_verdict("a", "d1", None), SiblingVerdict::Refuse);

    // The sibling still holds a live seat (e.g. a failed eviction) → refuse
    assert_eq!(
        sibling_verdict("a", "d1", Some(&live(&[("a", "d1")]))),
        SiblingVerdict::Refuse
    );

    // An answered listing without the sibling → the sole leaf is unservable
    assert_eq!(
        sibling_verdict("a", "d1", Some(&live(&[]))),
        SiblingVerdict::CloseUnservable
    );

    // The joiner's own seat (same user, another device) is not the sibling
    assert_eq!(
        sibling_verdict("a", "d1", Some(&live(&[("a", "d2")]))),
        SiblingVerdict::CloseUnservable
    );

    // Another user's device with the same id string is not the sibling: the
    // (user, device) pair must match, not the device alone
    assert_eq!(
        sibling_verdict("a", "d1", Some(&live(&[("b", "d1")]))),
        SiblingVerdict::CloseUnservable
    );
}

#[test]
fn live_member_devices_keeps_only_device_qualified_primaries() {
    use std::collections::HashSet;

    use revolt_database::voice::screen_leg_identity;

    use super::join_intent::live_member_devices;

    fn listed(identities: &[&str]) -> HashSet<(String, String)> {
        live_member_devices(identities.iter().map(|identity| identity.to_string()))
    }

    fn pair(user: &str, device: &str) -> (String, String) {
        (user.to_string(), device.to_string())
    }

    let user = "01KX7HASD9FHBYA3XGKA5YACYX";
    let device = "4208aa7e9ff58761b2d7a5d6c45f7383";
    let primary = format!("{user}:{device}");
    // The real leg grammar, never a hand-written literal:
    // `{user}:{device}:screen`, and `{user}::screen` for a bare primary
    let leg = screen_leg_identity(&primary);
    let bare_leg = screen_leg_identity(user);

    // A device-qualified primary is a live seat
    assert_eq!(
        listed(&[primary.as_str()]),
        HashSet::from([pair(user, device)])
    );

    // A screen leg is a helper of its owner, never a seat
    assert!(listed(&[leg.as_str()]).is_empty(), "{:?} kept", leg);
    assert!(
        listed(&[bare_leg.as_str()]).is_empty(),
        "{:?} kept",
        bare_leg
    );

    // A bare (non-device-qualified) identity names no device
    assert!(listed(&[user]).is_empty(), "{:?} kept", user);

    // Malformed: an empty segment, or anything but exactly two segments
    for malformed in ["", ":", "a:", ":d", "a:b:c", "a:b:c:d"] {
        assert!(listed(&[malformed]).is_empty(), "{:?} kept", malformed);
    }

    // Duplicates collapse, and a mixed listing yields exactly its seats
    assert_eq!(
        listed(&[
            primary.as_str(),
            leg.as_str(),
            user,
            bare_leg.as_str(),
            "b:d9",
            "b:",
            ":d9",
            "a:b:c:d",
            primary.as_str(),
            "b:d9",
        ]),
        HashSet::from([pair(user, device), pair("b", "d9")])
    );
}

#[test]
fn sibling_screen_leg_alone_is_not_a_live_seat() {
    use revolt_database::voice::screen_leg_identity;

    use super::join_intent::{live_member_devices, sibling_verdict, SiblingVerdict};

    let user = "01KX7HASD9FHBYA3XGKA5YACYX";
    let sibling = "4208aa7e9ff58761b2d7a5d6c45f7383";
    let primary = format!("{user}:{sibling}");

    // Only the sibling's screen leg is listed: a leg holds no leaf and no
    // roster slot, so it cannot serve the join → close
    let leg_only = live_member_devices(vec![screen_leg_identity(&primary)]);
    assert_eq!(
        sibling_verdict(user, sibling, Some(&leg_only)),
        SiblingVerdict::CloseUnservable
    );

    // Control: the same listing plus the sibling's primary → refuse
    let with_primary = live_member_devices(vec![screen_leg_identity(&primary), primary]);
    assert_eq!(
        sibling_verdict(user, sibling, Some(&with_primary)),
        SiblingVerdict::Refuse
    );
}
