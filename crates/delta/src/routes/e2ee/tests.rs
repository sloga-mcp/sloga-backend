use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use revolt_database::{
    E2EEIdentity, MFATicket, User, E2EE_PROTOCOL_VERSION, E2EE_SIGN_CONTEXT_FALLBACK,
    E2EE_SIGN_CONTEXT_ONE_TIME,
};
use revolt_models::v0;
use rocket::http::{ContentType, Header, Status};

use crate::util::test::TestHarness;

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

pub struct TestDevice {
    pub signing_key: SigningKey,
    pub device_id: String,
    pub curve25519_key: String,
}

impl TestDevice {
    pub fn new() -> TestDevice {
        TestDevice {
            signing_key: SigningKey::from_bytes(&random_bytes::<32>()),
            device_id: random_bytes::<16>()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            // Identity keys are immutable per device: cache so republishes
            // carry the same identity
            curve25519_key: STANDARD_NO_PAD.encode(random_bytes::<32>()),
        }
    }

    fn signed_key(&self, context: &str, key_id: &str) -> v0::E2EESignedKey {
        let key = STANDARD_NO_PAD.encode(random_bytes::<32>());
        let payload = format!(
            "{context}\nprotocol_version:{E2EE_PROTOCOL_VERSION}\ndevice_id:{}\nkey_id:{key_id}\nkey:{key}",
            self.device_id
        );

        v0::E2EESignedKey {
            key_id: key_id.to_string(),
            key,
            signature: STANDARD_NO_PAD.encode(self.signing_key.sign(payload.as_bytes()).to_bytes()),
        }
    }

    pub fn bundle(&self, one_time_keys: usize) -> v0::DataPublishE2EEKeys {
        let ed25519_key = STANDARD_NO_PAD.encode(self.signing_key.verifying_key().as_bytes());
        let curve25519_key = self.curve25519_key.clone();

        let payload = E2EEIdentity::signed_payload(
            E2EE_PROTOCOL_VERSION,
            &self.device_id,
            &ed25519_key,
            &curve25519_key,
        );

        v0::DataPublishE2EEKeys {
            device_id: self.device_id.clone(),
            protocol_version: E2EE_PROTOCOL_VERSION,
            ed25519_key,
            curve25519_key,
            signature: STANDARD_NO_PAD
                .encode(self.signing_key.sign(payload.as_bytes()).to_bytes()),
            fallback_key: self.signed_key(E2EE_SIGN_CONTEXT_FALLBACK, "fallback0"),
            one_time_keys: (0..one_time_keys)
                .map(|i| self.signed_key(E2EE_SIGN_CONTEXT_ONE_TIME, &format!("otk{i}")))
                .collect(),
            replace_one_time_keys: false,
            split_from: None,
            split_proof: None,
            features: 0,
            features_signature: None,
        }
    }
}

pub(crate) async fn mfa_ticket(harness: &TestHarness, account_id: &str) -> String {
    let ticket = MFATicket::new(account_id.to_string(), true);
    ticket.save(&harness.db).await.unwrap();
    ticket.token
}

/// Publish a device for the user and return it
pub(crate) async fn publish_device(
    harness: &TestHarness,
    account_id: &str,
    session_token: &str,
    one_time_keys: usize,
) -> TestDevice {
    let device = TestDevice::new();
    let ticket = mfa_ticket(harness, account_id).await;

    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session_token.to_string()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .body(serde_json::to_string(&device.bundle(one_time_keys)).unwrap())
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::Ok);
    device
}

/// Make the pair DM-eligible by befriending them (the REFERENCE driver has
/// no mutual-server query, so friendship is the portable eligibility path)
async fn make_dm_eligible(harness: &TestHarness, user_a: &User, user_b: &User) {
    user_a
        .clone()
        .apply_relationship(
            &harness.db,
            &mut user_b.clone(),
            revolt_database::RelationshipStatus::Friend,
            revolt_database::RelationshipStatus::Friend,
            None,
        )
        .await
        .expect("friendship");
}

#[test]
fn publish_requires_mfa_for_new_device_only() {
    crate::util::test::rt().block_on(publish_requires_mfa_for_new_device_only_case())
}

async fn publish_requires_mfa_for_new_device_only_case() {
    let harness = TestHarness::new().await;
    let (account, session, _) = harness.new_user().await;

    let device = TestDevice::new();

    // First publication without a validated MFA ticket is rejected
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&device.bundle(2)).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // With MFA it binds the device
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .body(serde_json::to_string(&device.bundle(2)).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponsePublishE2EEKeys = response.into_json().await.unwrap();
    assert_eq!(body.one_time_key_count, 2);

    // Replenishing the SAME device needs no MFA
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&device.bundle(3)).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);

    // Identity keys are immutable: same device id with a fresh identity is
    // a substitution attempt and is rejected even with MFA
    let mut impostor = TestDevice::new();
    impostor.device_id = device.device_id.clone();
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .body(serde_json::to_string(&impostor.bundle(1)).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
}

#[test]
fn publish_rejects_bad_signatures() {
    crate::util::test::rt().block_on(publish_rejects_bad_signatures_case())
}

async fn publish_rejects_bad_signatures_case() {
    let harness = TestHarness::new().await;
    let (account, session, _) = harness.new_user().await;

    let device = TestDevice::new();

    // Tampered identity signature (signature-stripping / substitution)
    let mut bundle = device.bundle(1);
    bundle.signature = STANDARD_NO_PAD.encode(random_bytes::<64>());
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .body(serde_json::to_string(&bundle).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);

    // One-time key signed by the wrong key
    let mut bundle = device.bundle(0);
    let mallory = TestDevice::new();
    bundle.one_time_keys = vec![{
        let mut key = mallory.signed_key(E2EE_SIGN_CONTEXT_ONE_TIME, "otk0");
        key.key_id = "otk0".to_string();
        key
    }];
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .body(serde_json::to_string(&bundle).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
}

#[test]
fn fetch_consumes_one_time_keys_and_never_returns_empty() {
    crate::util::test::rt().block_on(fetch_consumes_one_time_keys_and_never_returns_empty_case())
}

async fn fetch_consumes_one_time_keys_and_never_returns_empty_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    let device = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    // Fetching key material requires a device-bound session (design §8)
    publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // First fetch consumes the only one-time key
    let response = TestHarness::with_session(
        session_b.clone(),
        harness.client.get(format!("/e2ee/keys/{}", user_a.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let bundle: v0::E2EEKeyBundle = response.into_json().await.unwrap();
    assert_eq!(bundle.devices.len(), 1);
    assert_eq!(bundle.devices[0].device_id, device.device_id);
    assert!(bundle.devices[0].one_time_key.is_some());
    assert_eq!(bundle.devices[0].one_time_keys_remaining, 0);

    // Exhausted: fallback key still served — a registered device always
    // yields a usable bundle
    let response = TestHarness::with_session(
        session_b,
        harness.client.get(format!("/e2ee/keys/{}", user_a.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let bundle: v0::E2EEKeyBundle = response.into_json().await.unwrap();
    assert_eq!(bundle.devices.len(), 1);
    assert!(bundle.devices[0].one_time_key.is_none());
    assert_eq!(bundle.devices[0].fallback_key.key_id, "fallback0");
}

#[test]
fn blocked_user_cannot_fetch_keys_or_devices() {
    crate::util::test::rt().block_on(blocked_user_cannot_fetch_keys_or_devices_case())
}

async fn blocked_user_cannot_fetch_keys_or_devices_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;
    publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    // B gets a bound device so the BLOCK is the gate under test, not the
    // device-bound-session requirement
    publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // A blocks B
    let response = TestHarness::with_session(
        session_a,
        harness.client.put(format!("/users/{}/block", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // B can no longer fetch A's bundle (or probe A's device inventory)
    let response = TestHarness::with_session(
        session_b.clone(),
        harness.client.get(format!("/e2ee/keys/{}", user_a.id)),
    )
    .await;
    assert_ne!(response.status(), Status::Ok);

    let response = TestHarness::with_session(
        session_b,
        harness.client.get(format!("/e2ee/devices/{}", user_a.id)),
    )
    .await;
    assert_ne!(response.status(), Status::Ok);
}

/// Create a Group channel owned by `owner` also containing `member` (no
/// friendship — exercises the shared-group eligibility path).
async fn make_group(harness: &TestHarness, owner: &User, member: &User) -> String {
    let channel = revolt_database::Channel::create_group(
        &harness.db,
        v0::DataCreateGroup {
            name: "g".to_string(),
            description: None,
            icon: None,
            users: std::iter::once(member.id.clone()).collect(),
            nsfw: None,
            spoiler: None,
        },
        owner.id.clone(),
    )
    .await
    .expect("create group");
    channel.id().to_string()
}

#[test]
fn group_comembers_can_fetch_and_send_without_friendship() {
    crate::util::test::rt().block_on(group_comembers_can_fetch_and_send_without_friendship_case())
}

async fn group_comembers_can_fetch_and_send_without_friendship_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    // NOT friends — only a shared group
    make_group(&harness, &user_a, &user_b).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // A can fetch B's bundle (shared-group co-member)
    let response = TestHarness::with_session(
        session_a.clone(),
        harness.client.get(format!("/e2ee/keys/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // A can fetch B's device listing
    let response = TestHarness::with_session(
        session_a.clone(),
        harness.client.get(format!("/e2ee/devices/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // A can deliver an envelope to B
    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![v0::DataE2EEEnvelope {
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b.device_id.clone(),
            sequence: 1,
            ciphertext: STANDARD_NO_PAD.encode(b"group"),
        }],
    };
    let response = TestHarness::with_session(
        session_a,
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let result: v0::ResponseSendE2EEMessages = response.into_json().await.unwrap();
    assert!(matches!(
        result.receipts[0].status,
        v0::E2EEDeliveryStatus::Queued { .. }
    ));
}

#[test]
fn non_member_stranger_is_refused() {
    crate::util::test::rt().block_on(non_member_stranger_is_refused_case())
}

async fn non_member_stranger_is_refused_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    // No friendship, no shared group. (The REFERENCE driver's
    // has_mutual_connection is unimplemented, so the friend/mutual fallback
    // 500s here where MongoDB cleanly returns NotFound — both are refusals,
    // asserted as "not Ok". The friend/group positive paths are covered by
    // the other tests, which never reach the mutual fallback.)
    publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    let response = TestHarness::with_session(
        session_a,
        harness.client.get(format!("/e2ee/keys/{}", user_b.id)),
    )
    .await;
    assert_ne!(response.status(), Status::Ok);
    let _ = user_a;
}

#[test]
fn blocked_pair_in_a_group_can_deliver_but_not_fetch() {
    crate::util::test::rt().block_on(blocked_pair_in_a_group_can_deliver_but_not_fetch_case())
}

async fn blocked_pair_in_a_group_can_deliver_but_not_fetch_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_group(&harness, &user_a, &user_b).await;
    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // A blocks B
    let response = TestHarness::with_session(
        session_a.clone(),
        harness.client.put(format!("/users/{}/block", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // FETCH between the blocked pair is refused even though they share a
    // group (design §2.6) — the blocked member surfaces as Blocked
    let response = TestHarness::with_session(
        session_b.clone(),
        harness.client.get(format!("/e2ee/keys/{}", user_a.id)),
    )
    .await;
    assert_ne!(response.status(), Status::Ok);

    // DELIVERY still works (E2EE must not be weaker OR stronger than
    // plaintext group behaviour — blocked co-members see plaintext today)
    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_b.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![v0::DataE2EEEnvelope {
            recipient_user_id: user_a.id.clone(),
            recipient_device_id: device_a.device_id.clone(),
            sequence: 1,
            ciphertext: STANDARD_NO_PAD.encode(b"still-delivers"),
        }],
    };
    let response = TestHarness::with_session(
        session_b,
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let result: v0::ResponseSendE2EEMessages = response.into_json().await.unwrap();
    assert!(matches!(
        result.receipts[0].status,
        v0::E2EEDeliveryStatus::Queued { .. }
    ));
}

#[test]
fn send_stamps_sender_and_reports_per_device_status() {
    crate::util::test::rt().block_on(send_stamps_sender_and_reports_per_device_status_case())
}

async fn send_stamps_sender_and_reports_per_device_status_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![
            v0::DataE2EEEnvelope {
                recipient_user_id: user_b.id.clone(),
                recipient_device_id: device_b.device_id.clone(),
                sequence: 1,
                ciphertext: STANDARD_NO_PAD.encode(b"hello"),
            },
            // Unknown device: sender must be told to tear down the session
            v0::DataE2EEEnvelope {
                recipient_user_id: user_b.id.clone(),
                recipient_device_id: "00000000000000000000000000000000".to_string(),
                sequence: 1,
                ciphertext: STANDARD_NO_PAD.encode(b"hello"),
            },
        ],
    };

    let response = TestHarness::with_session(
        session_a.clone(),
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let result: v0::ResponseSendE2EEMessages = response.into_json().await.unwrap();
    assert_eq!(result.receipts.len(), 2);
    assert!(matches!(
        result.receipts[0].status,
        v0::E2EEDeliveryStatus::Queued { .. }
    ));
    assert!(matches!(
        result.receipts[1].status,
        v0::E2EEDeliveryStatus::UnknownDevice
    ));

    // The queued envelope's sender was stamped from the session, and the
    // ciphertext is stored verbatim (the server never interprets it)
    let queued = harness
        .db
        .fetch_e2ee_envelopes(&user_b.id, &device_b.device_id, 10)
        .await
        .unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].sender_user_id, user_a.id);
    assert_eq!(queued[0].sender_device_id, device_a.device_id);
    assert_eq!(queued[0].ciphertext, STANDARD_NO_PAD.encode(b"hello"));

    // Sending from a device that is not registered to the sender fails
    let mut forged = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_b.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![v0::DataE2EEEnvelope {
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b.device_id.clone(),
            sequence: 2,
            ciphertext: STANDARD_NO_PAD.encode(b"forged"),
        }],
    };
    forged.device_id = device_b.device_id.clone();

    let response = TestHarness::with_session(
        session_a,
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&forged).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::BadRequest);
}

#[test]
fn queue_depth_cap_reports_queue_full() {
    crate::util::test::rt().block_on(queue_depth_cap_reports_queue_full_case())
}

async fn queue_depth_cap_reports_queue_full_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // Fill the recipient device's queue to the cap directly
    let envelopes: Vec<_> = (0..super::MAX_QUEUE_DEPTH)
        .map(|i| revolt_database::E2EEEnvelope {
            id: ulid::Ulid::new().to_string(),
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b.device_id.clone(),
            sender_user_id: user_a.id.clone(),
            sender_device_id: device_a.device_id.clone(),
            protocol_version: E2EE_PROTOCOL_VERSION,
            sequence: i,
            ciphertext: "AAAA".to_string(),
            timestamp: iso8601_timestamp::Timestamp::now_utc(),
            content_type: revolt_database::E2EEContentType::Olm,
            group_id: None,
            epoch: None,
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            control: false,
            scope: None,
        })
        .collect();
    harness.db.insert_e2ee_envelopes(&envelopes).await.unwrap();

    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![v0::DataE2EEEnvelope {
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b.device_id.clone(),
            sequence: 9999,
            ciphertext: STANDARD_NO_PAD.encode(b"overflow"),
        }],
    };

    let response = TestHarness::with_session(
        session_a.clone(),
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let result: v0::ResponseSendE2EEMessages = response.into_json().await.unwrap();
    assert!(matches!(
        result.receipts[0].status,
        v0::E2EEDeliveryStatus::QueueFull
    ));

    // A dead device's full queue must not affect the user's live devices:
    // the same message to a fresh device of B still queues
    let device_b2 = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id,
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![v0::DataE2EEEnvelope {
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b2.device_id,
            sequence: 1,
            ciphertext: STANDARD_NO_PAD.encode(b"alive"),
        }],
    };

    let response = TestHarness::with_session(
        session_a,
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let result: v0::ResponseSendE2EEMessages = response.into_json().await.unwrap();
    assert!(matches!(
        result.receipts[0].status,
        v0::E2EEDeliveryStatus::Queued { .. }
    ));
}

#[test]
fn revoke_device_is_mfa_gated_and_cascades() {
    crate::util::test::rt().block_on(revoke_device_is_mfa_gated_and_cascades_case())
}

async fn revoke_device_is_mfa_gated_and_cascades_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;

    let device = publish_device(&harness, &account.id, &session.token, 2).await;

    // Without MFA: rejected
    let response = TestHarness::with_session(
        session.clone(),
        harness
            .client
            .delete(format!("/e2ee/keys/{}", device.device_id)),
    )
    .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // With MFA: identity, prekeys and queue are gone
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .delete(format!("/e2ee/keys/{}", device.device_id))
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .dispatch()
        .await;
    // 200 with `remaining_devices` (multi-device D7), formerly an empty 204
    assert_eq!(response.status(), Status::Ok);

    assert!(harness
        .db
        .fetch_e2ee_identity(&user.id, &device.device_id)
        .await
        .is_err());
    assert_eq!(
        harness
            .db
            .count_e2ee_one_time_keys(&user.id, &device.device_id)
            .await
            .unwrap(),
        0
    );
}

#[test]
fn queue_depth_cap_holds_within_a_single_request() {
    crate::util::test::rt().block_on(queue_depth_cap_holds_within_a_single_request_case())
}

async fn queue_depth_cap_holds_within_a_single_request_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // Fill the recipient device's queue to one below the cap
    let envelopes: Vec<_> = (0..super::MAX_QUEUE_DEPTH - 1)
        .map(|i| revolt_database::E2EEEnvelope {
            id: ulid::Ulid::new().to_string(),
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b.device_id.clone(),
            sender_user_id: user_a.id.clone(),
            sender_device_id: device_a.device_id.clone(),
            protocol_version: E2EE_PROTOCOL_VERSION,
            sequence: i,
            ciphertext: "AAAA".to_string(),
            timestamp: iso8601_timestamp::Timestamp::now_utc(),
            content_type: revolt_database::E2EEContentType::Olm,
            group_id: None,
            epoch: None,
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            control: false,
            scope: None,
        })
        .collect();
    harness.db.insert_e2ee_envelopes(&envelopes).await.unwrap();

    // A burst of envelopes to the same device in ONE request must not blow
    // through the cap on the stale pre-request count: exactly one fits
    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: (0..4u64)
            .map(|i| v0::DataE2EEEnvelope {
                recipient_user_id: user_b.id.clone(),
                recipient_device_id: device_b.device_id.clone(),
                sequence: 1000 + i,
                ciphertext: STANDARD_NO_PAD.encode(b"burst"),
            })
            .collect(),
    };

    let response = TestHarness::with_session(
        session_a,
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let result: v0::ResponseSendE2EEMessages = response.into_json().await.unwrap();

    let queued = result
        .receipts
        .iter()
        .filter(|receipt| matches!(receipt.status, v0::E2EEDeliveryStatus::Queued { .. }))
        .count();
    let full = result
        .receipts
        .iter()
        .filter(|receipt| matches!(receipt.status, v0::E2EEDeliveryStatus::QueueFull))
        .count();
    assert_eq!(queued, 1);
    assert_eq!(full, 3);

    assert_eq!(
        harness
            .db
            .count_e2ee_envelopes(&user_b.id, &device_b.device_id)
            .await
            .unwrap(),
        super::MAX_QUEUE_DEPTH
    );
}

#[test]
fn one_time_key_cap_counts_upserts_correctly() {
    crate::util::test::rt().block_on(one_time_key_cap_counts_upserts_correctly_case())
}

async fn one_time_key_cap_counts_upserts_correctly_case() {
    let harness = TestHarness::new().await;
    let (account, session, _user) = harness.new_user().await;

    let device = publish_device(
        &harness,
        &account.id,
        &session.token,
        super::MAX_ONE_TIME_KEYS,
    )
    .await;

    // Replenishing with the SAME key ids upserts in place: the cap must not
    // treat the batch as additive and spuriously reject it
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&device.bundle(super::MAX_ONE_TIME_KEYS)).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponsePublishE2EEKeys = response.into_json().await.unwrap();
    assert_eq!(body.one_time_key_count, super::MAX_ONE_TIME_KEYS as u64);

    // A genuinely new key id past the cap is still rejected
    let mut bundle = device.bundle(0);
    bundle.one_time_keys = vec![device.signed_key(E2EE_SIGN_CONTEXT_ONE_TIME, "fresh0")];
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&bundle).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);

    // Duplicate key ids within one request are rejected outright
    let mut bundle = device.bundle(0);
    bundle.one_time_keys = vec![
        device.signed_key(E2EE_SIGN_CONTEXT_ONE_TIME, "dup"),
        device.signed_key(E2EE_SIGN_CONTEXT_ONE_TIME, "dup"),
    ];
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&bundle).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
}

/// Design §8 / int-H3: a session that never proved possession of a device
/// identity key (a web login, or any stolen token) is refused on E2EE
/// routes that consume key material or act as a device. Own-device listing
/// and MFA-gated revocation stay reachable — that's the lost-device
/// recovery path.
#[test]
fn unbound_session_is_refused_on_e2ee_routes() {
    crate::util::test::rt().block_on(unbound_session_is_refused_on_e2ee_routes_case())
}

async fn unbound_session_is_refused_on_e2ee_routes_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 2).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 2).await;

    // A second session for account A — the "web login". It never publishes
    // or proves a device claim, so it is not device-bound.
    let web = account_a
        .create_session(&harness.db, "web".to_string())
        .await
        .unwrap();

    // Bundle fetch: refused (would consume B's one-time keys)
    let response = TestHarness::with_session(
        web.clone(),
        harness.client.get(format!("/e2ee/keys/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // Peer device listing: refused
    let response = TestHarness::with_session(
        web.clone(),
        harness.client.get(format!("/e2ee/devices/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // OWN device listing: allowed (web device management)
    let response = TestHarness::with_session(
        web.clone(),
        harness.client.get(format!("/e2ee/devices/{}", user_a.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // Sending as the account's device: refused (session not bound to it)
    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![v0::DataE2EEEnvelope {
            recipient_user_id: user_b.id.clone(),
            recipient_device_id: device_b.device_id.clone(),
            sequence: 1,
            ciphertext: STANDARD_NO_PAD.encode(b"stolen token"),
        }],
    };
    let response = TestHarness::with_session(
        web.clone(),
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // Republish (replenish / fallback rotation) for the device: refused —
    // a token thief cannot re-upload stale public keys
    let response = TestHarness::with_session(
        web.clone(),
        harness
            .client
            .put("/e2ee/keys")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&device_a.bundle(2)).unwrap()),
    )
    .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // The bound session still works for all of the above
    let response = TestHarness::with_session(
        session_a.clone(),
        harness.client.get(format!("/e2ee/keys/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // MFA-gated removal from the unbound session, of a device whose own
    // session is still alive: refused (multi-device addendum A1). A lost or
    // stolen device is removed from another device, by logging out its
    // session, or by starting fresh
    let (status, body) =
        delete_device(&harness, &account_a.id, &web.token, &device_a.device_id).await;
    assert_eq!(status, Status::Forbidden, "{body}");
    assert_eq!(body["type"], "E2EEDeviceHeldElsewhere", "{body}");
    assert!(harness
        .db
        .fetch_e2ee_identity(&user_a.id, &device_a.device_id)
        .await
        .is_ok());

    // Logging out its session takes the row with it (session revocation)
    session_a.delete(&harness.db).await.unwrap();
    assert!(harness
        .db
        .fetch_e2ee_identity(&user_a.id, &device_a.device_id)
        .await
        .is_err());
}

/// A device claim proven over the events connection (bonfire) rebinds the
/// device to the proving session: the new session gains E2EE-route access
/// and the old session loses it. (The claim verification itself is
/// signature-tested in the database crate; here we exercise the rebind's
/// effect on the route gates.)
#[test]
fn device_claim_rebind_moves_route_access_between_sessions() {
    crate::util::test::rt().block_on(device_claim_rebind_moves_route_access_between_sessions_case())
}

async fn device_claim_rebind_moves_route_access_between_sessions_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 2).await;
    publish_device(&harness, &account_b.id, &session_b.token, 2).await;

    // Fresh login on the same physical device: new session, then the client
    // proves the device claim on connect (bonfire calls this exact update)
    let relogin = account_a
        .create_session(&harness.db, "relogin".to_string())
        .await
        .unwrap();

    harness
        .db
        .update_e2ee_identity_session(
            &user_a.id,
            &device_a.device_id,
            &relogin.id,
            iso8601_timestamp::Timestamp::now_utc(),
        )
        .await
        .unwrap();

    // The new session is now the bound one...
    let response = TestHarness::with_session(
        relogin,
        harness.client.get(format!("/e2ee/keys/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);

    // ...and the original session lost its binding
    let response = TestHarness::with_session(
        session_a,
        harness.client.get(format!("/e2ee/keys/{}", user_b.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Unauthorized);
}

// ========================================================================
// Key backup & recovery (slice 5.5)
// ========================================================================

/// A minimal valid backup header bound to (user, device, generation) with
/// in-range Argon2id params. The server parses it only to range-check the
/// KDF and cross-check the generation binding; salt/nonce are opaque to it.
fn backup_header(user_id: &str, device_id: &str, generation: i64) -> String {
    format!(
        "{{\"v\":1,\"kdf\":{{\"alg\":\"argon2id\",\"m_kib\":262144,\"t\":3,\"p\":4}},\
         \"salt\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\
         \"user_id\":\"{user_id}\",\"device_id\":\"{device_id}\",\
         \"generation\":{generation},\"created_at\":0}}"
    )
}

async fn put_backup(
    harness: &TestHarness,
    session_token: &str,
    device_id: &str,
    header: String,
    generation: i64,
) -> Status {
    let body = v0::DataPutE2EEBackup {
        device_id: device_id.to_string(),
        header,
        ciphertext: "AAAAAAAAAAAAAAAA".to_string(),
        generation,
    };
    harness
        .client
        .put("/e2ee/backup")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session_token.to_string()))
        .body(serde_json::to_string(&body).unwrap())
        .dispatch()
        .await
        .status()
}

#[test]
fn backup_roundtrip_and_generation_monotonic() {
    crate::util::test::rt().block_on(backup_roundtrip_and_generation_monotonic_case())
}

async fn backup_roundtrip_and_generation_monotonic_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 2).await;

    // First upload (generation 1) from the device-bound session
    assert_eq!(
        put_backup(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 1),
            1,
        )
        .await,
        Status::Ok
    );

    // A stale-or-equal generation is a no-op that echoes the stored value
    assert_eq!(
        put_backup(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 1),
            1,
        )
        .await,
        Status::Ok
    );
    assert_eq!(
        harness
            .db
            .fetch_e2ee_backup(&user.id, &device.device_id)
            .await
            .unwrap()
            .unwrap()
            .generation,
        1
    );

    // A strictly greater generation advances the stored blob
    assert_eq!(
        put_backup(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 2),
            2,
        )
        .await,
        Status::Ok
    );

    // GET restore (MFA-gated) returns the blob
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .get("/e2ee/backup")
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: v0::ResponseFetchE2EEBackups = response.into_json().await.unwrap();
    assert_eq!(body.backups.len(), 1);
    assert_eq!(body.backups[0].generation, 2);
    assert_eq!(body.backups[0].device_id, device.device_id);
}

#[test]
fn backup_get_requires_mfa_and_binds_to_user() {
    crate::util::test::rt().block_on(backup_get_requires_mfa_and_binds_to_user_case())
}

async fn backup_get_requires_mfa_and_binds_to_user_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 1).await;
    put_backup(
        &harness,
        &session.token,
        &device.device_id,
        backup_header(&user.id, &device.device_id, 1),
        1,
    )
    .await;

    // No MFA ticket -> refused
    let response = harness
        .client
        .get("/e2ee/backup")
        .header(Header::new("x-session-token", session.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Unauthorized);

    // A ticket belonging to ANOTHER account is refused (M8)
    let (other_account, _, _) = harness.new_user().await;
    let foreign = mfa_ticket(&harness, &other_account.id).await;
    let response = harness
        .client
        .get("/e2ee/backup")
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", foreign))
        .dispatch()
        .await;
    // The guard now rejects a ticket from another account before the route's own check
    assert_eq!(response.status(), Status::Forbidden);
}

#[test]
fn backup_put_rejects_generation_and_kdf_and_binding_tampering() {
    crate::util::test::rt().block_on(backup_put_rejects_generation_and_kdf_and_binding_tampering_case())
}

async fn backup_put_rejects_generation_and_kdf_and_binding_tampering_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 1).await;

    // Body generation disagrees with the header's bound generation (M2)
    assert_eq!(
        put_backup(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 5),
            2,
        )
        .await,
        Status::BadRequest
    );

    // KDF memory cost out of range (M1 DoS guard)
    let huge = backup_header(&user.id, &device.device_id, 1)
        .replace("\"m_kib\":262144", "\"m_kib\":4294967295");
    assert_eq!(
        put_backup(&harness, &session.token, &device.device_id, huge, 1).await,
        Status::BadRequest
    );

    // A generation far beyond the previous value (here: from a floor of 0) is
    // refused, so a compromised webview cannot poison the stored generation to
    // a huge value to permanently wedge future PUTs (M2 defence-in-depth).
    assert_eq!(
        put_backup(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, i64::MAX),
            i64::MAX,
        )
        .await,
        Status::BadRequest
    );

    // Header bound to a different user than the authenticated session
    let wrong_user = backup_header("01SOMEONEELSE0000000000000", &device.device_id, 1);
    assert_eq!(
        put_backup(&harness, &session.token, &device.device_id, wrong_user, 1).await,
        Status::BadRequest
    );
}

#[test]
fn backup_put_requires_a_device_bound_session() {
    crate::util::test::rt().block_on(backup_put_requires_a_device_bound_session_case())
}

async fn backup_put_requires_a_device_bound_session_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 1).await;

    // A second session of the SAME user that never proved the device is not
    // bound -> cannot write the device's backup
    let other = account
        .create_session(&harness.db, "web".to_string())
        .await
        .unwrap();
    assert_eq!(
        put_backup(
            &harness,
            &other.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 1),
            1,
        )
        .await,
        Status::Unauthorized
    );
}

/// PUT a backup whose ciphertext is `encoded_len` base64 characters.
async fn put_backup_of_size(
    harness: &TestHarness,
    session_token: &str,
    device_id: &str,
    header: String,
    generation: i64,
    encoded_len: usize,
) -> Status {
    let body = v0::DataPutE2EEBackup {
        device_id: device_id.to_string(),
        header,
        ciphertext: "A".repeat(encoded_len),
        generation,
    };
    harness
        .client
        .put("/e2ee/backup")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session_token.to_string()))
        .body(serde_json::to_string(&body).unwrap())
        .dispatch()
        .await
        .status()
}

/// A backup between Rocket's 1 MiB JSON default and the 8 MiB cap is stored
/// (it used to be refused 413 before the route ran); one just over the cap
/// reaches the route and is refused by it; a body over the route's own
/// 12 MiB limit is refused 413 before it is parsed.
#[test]
fn backup_put_body_limit_is_the_route_cap_not_the_json_default() {
    crate::util::test::rt()
        .block_on(backup_put_body_limit_is_the_route_cap_not_the_json_default_case())
}

async fn backup_put_body_limit_is_the_route_cap_not_the_json_default_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 1).await;
    const MIB: usize = 1024 * 1024;

    // 2 MiB decoded: over the 1 MiB JSON default, well under the cap
    let two_mib = 2 * MIB / 3 * 4;
    assert_eq!(
        put_backup_of_size(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 1),
            1,
            two_mib,
        )
        .await,
        Status::Ok
    );
    let stored = harness
        .db
        .fetch_e2ee_backup(&user.id, &device.device_id)
        .await
        .unwrap()
        .expect("2 MiB backup stored");
    assert_eq!(stored.ciphertext.len(), two_mib);

    // Exactly at the cap: stored
    let at_cap = revolt_database::E2EE_MAX_BACKUP_SIZE / 3 * 4;
    assert_eq!(
        put_backup_of_size(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 2),
            2,
            at_cap,
        )
        .await,
        Status::Ok
    );

    // Just over the cap but inside the body limit: the route's own check
    // refuses it (400 FailedValidation), and nothing is stored
    assert_eq!(
        put_backup_of_size(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 3),
            3,
            at_cap + 8,
        )
        .await,
        Status::BadRequest
    );

    // Over the route's 12 MiB body limit: 413 before parsing
    assert_eq!(
        put_backup_of_size(
            &harness,
            &session.token,
            &device.device_id,
            backup_header(&user.id, &device.device_id, 3),
            3,
            13 * MIB,
        )
        .await,
        Status::PayloadTooLarge
    );

    let stored = harness
        .db
        .fetch_e2ee_backup(&user.id, &device.device_id)
        .await
        .unwrap()
        .expect("backup still stored");
    assert_eq!(stored.generation, 2);
    assert_eq!(stored.ciphertext.len(), at_cap);
}

#[test]
fn backup_survives_device_revocation_but_dies_with_account() {
    crate::util::test::rt().block_on(backup_survives_device_revocation_but_dies_with_account_case())
}

async fn backup_survives_device_revocation_but_dies_with_account_case() {
    let harness = TestHarness::new().await;
    let (account, session, mut user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 1).await;
    put_backup(
        &harness,
        &session.token,
        &device.device_id,
        backup_header(&user.id, &device.device_id, 1),
        1,
    )
    .await;

    // Revoke the device (MFA-gated) — the backup must SURVIVE (a lost device
    // keeps its recovery path)
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .delete(format!("/e2ee/keys/{}", device.device_id))
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert!(harness
        .db
        .fetch_e2ee_backup(&user.id, &device.device_id)
        .await
        .unwrap()
        .is_some());

    // Account deletion cascades the backup away
    user.delete(&harness.db).await.unwrap();
    assert!(harness
        .db
        .fetch_e2ee_backup(&user.id, &device.device_id)
        .await
        .unwrap()
        .is_none());
}

#[test]
fn backup_delete_requires_mfa_and_scopes_to_user() {
    crate::util::test::rt().block_on(backup_delete_requires_mfa_and_scopes_to_user_case())
}

async fn backup_delete_requires_mfa_and_scopes_to_user_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 1).await;
    put_backup(
        &harness,
        &session.token,
        &device.device_id,
        backup_header(&user.id, &device.device_id, 1),
        1,
    )
    .await;

    // No MFA -> refused
    let response = harness
        .client
        .delete(format!("/e2ee/backup/{}", device.device_id))
        .header(Header::new("x-session-token", session.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Unauthorized);
    assert!(harness
        .db
        .fetch_e2ee_backup(&user.id, &device.device_id)
        .await
        .unwrap()
        .is_some());

    // With a valid own ticket -> deleted
    let ticket = mfa_ticket(&harness, &account.id).await;
    let response = harness
        .client
        .delete(format!("/e2ee/backup/{}", device.device_id))
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::NoContent);
    assert!(harness
        .db
        .fetch_e2ee_backup(&user.id, &device.device_id)
        .await
        .unwrap()
        .is_none());
}

#[test]
fn replace_one_time_keys_replaces_only_with_a_nonempty_batch() {
    crate::util::test::rt().block_on(replace_one_time_keys_replaces_only_with_a_nonempty_batch_case())
}

async fn replace_one_time_keys_replaces_only_with_a_nonempty_batch_case() {
    let harness = TestHarness::new().await;
    let (account, session, _user) = harness.new_user().await;
    let device = publish_device(&harness, &account.id, &session.token, 3).await;
    assert_eq!(
        harness
            .db
            .count_e2ee_one_time_keys(&account.id, &device.device_id)
            .await
            .unwrap(),
        3
    );

    // replace_one_time_keys with an EMPTY batch must NOT strip keys (L3)
    let mut bundle = device.bundle(0);
    bundle.replace_one_time_keys = true;
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&bundle).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        harness
            .db
            .count_e2ee_one_time_keys(&account.id, &device.device_id)
            .await
            .unwrap(),
        3
    );

    // With a non-empty batch it replaces: the stored set becomes exactly the
    // new keys (restore's stale-OTK eviction, section 6.3)
    let mut bundle = device.bundle(2);
    bundle.replace_one_time_keys = true;
    let response = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&bundle).unwrap())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        harness
            .db
            .count_e2ee_one_time_keys(&account.id, &device.device_id)
            .await
            .unwrap(),
        2
    );
}

#[test]
fn second_publish_same_session_revokes_predecessor() {
    crate::util::test::rt().block_on(second_publish_same_session_revokes_predecessor_case())
}

async fn second_publish_same_session_revokes_predecessor_case() {
    // Device-lifecycle fixes §2: a first publication from a session sweeps
    // any OTHER identity row bound to the SAME session — the wipe→re-enable
    // flow's stale predecessor is provably a dead store. A fresh session
    // publishing does NOT touch other sessions' devices.
    let mut harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;

    let first = publish_device(&harness, &account.id, &session.token, 2).await;
    let second = publish_device(&harness, &account.id, &session.token, 2).await;

    // Diff-review MINOR-3: BOTH lifecycle events must fan loudly on the
    // sweep — the successor's create AND the swept predecessor's delete
    // (observers prune stale pins only if the delete actually broadcasts;
    // a silent sweep would recreate the invisible-dead-device state this
    // slice exists to kill).
    let user_topic = format!("{}!", user.id);
    harness
        .wait_for_event(&user_topic, |event| {
            matches!(
                event,
                revolt_database::events::client::EventV1::E2EEDeviceCreate { device_id, .. }
                    if device_id == &second.device_id
            )
        })
        .await;
    harness
        .wait_for_event(&user_topic, |event| {
            matches!(
                event,
                revolt_database::events::client::EventV1::E2EEDeviceDelete { device_id, .. }
                    if device_id == &first.device_id
            )
        })
        .await;

    // Predecessor bound to the same session is gone; successor remains
    assert!(
        harness
            .db
            .fetch_e2ee_identity(&user.id, &first.device_id)
            .await
            .is_err(),
        "same-session predecessor must be revoked"
    );
    assert!(harness
        .db
        .fetch_e2ee_identity(&user.id, &second.device_id)
        .await
        .is_ok());

    // A DIFFERENT session's device is untouched by a sweep: publish from a
    // second session, then re-publish a third device on the first session —
    // only the first session's predecessor (second device) is swept.
    let session_b = account
        .create_session(&harness.db, String::new())
        .await
        .expect("second session");
    let other = publish_device(&harness, &account.id, &session_b.token, 2).await;
    let third = publish_device(&harness, &account.id, &session.token, 2).await;

    assert!(harness
        .db
        .fetch_e2ee_identity(&user.id, &other.device_id)
        .await
        .is_ok(),
    );
    assert!(harness
        .db
        .fetch_e2ee_identity(&user.id, &second.device_id)
        .await
        .is_err());
    assert!(harness
        .db
        .fetch_e2ee_identity(&user.id, &third.device_id)
        .await
        .is_ok());
}

/// Pause `user`'s DMs to strangers directly, as the copy-paste detector
/// would. The route loads the caller from the session on every request, so
/// it sees the guard without a re-fetch here.
async fn pause_dms(harness: &TestHarness, user: &User) {
    let guard = revolt_database::DmGuard {
        report_id: ulid::Ulid::new().to_string(),
        flagged_at: iso8601_timestamp::Timestamp::now_utc(),
        paused: true,
        cleared_at: None,
        recipients: 3,
        fingerprint: "test".into(),
    };

    assert!(harness
        .db
        .claim_dm_guard(&user.id, &guard, iso8601_timestamp::Timestamp::now_utc())
        .await
        .expect("claim guard"));
}

/// Put both users in one server: mutual-server DM eligibility with no
/// friendship and no shared group (the stranger topology the pause targets)
async fn share_server(harness: &TestHarness, owner: &User, member: &User) {
    let (server, _channels) = harness.new_server(owner).await;
    for user in [owner, member] {
        revolt_database::Member::create(&harness.db, &server, user, None)
            .await
            .expect("member");
    }
}

fn envelope_to(user: &User, device: &TestDevice, sequence: u64) -> v0::DataE2EEEnvelope {
    v0::DataE2EEEnvelope {
        recipient_user_id: user.id.clone(),
        recipient_device_id: device.device_id.clone(),
        sequence,
        ciphertext: STANDARD_NO_PAD.encode(b"opaque"),
    }
}

/// POST /e2ee/messages as `session`; returns the status and the raw body
async fn post_envelopes(
    harness: &TestHarness,
    session: &revolt_database::Session,
    device: &TestDevice,
    envelopes: Vec<v0::DataE2EEEnvelope>,
) -> (Status, String) {
    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes,
    };
    let response = TestHarness::with_session(
        session.clone(),
        harness
            .client
            .post("/e2ee/messages")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&body).unwrap()),
    )
    .await;
    let status = response.status();
    (status, response.into_string().await.unwrap_or_default())
}

fn assert_all_queued(body: &str, expected: usize) {
    let result: v0::ResponseSendE2EEMessages = serde_json::from_str(body).expect("receipts");
    assert_eq!(result.receipts.len(), expected, "{body}");
    for receipt in &result.receipts {
        assert!(
            matches!(receipt.status, v0::E2EEDeliveryStatus::Queued { .. }),
            "{}",
            body
        );
    }
}

fn assert_dms_paused(status: Status, body: &str) {
    assert_eq!(status, Status::Forbidden, "{body}");
    let error: revolt_result::Error = serde_json::from_str(body).expect("error body");
    assert!(
        matches!(
            error.error_type,
            revolt_result::ErrorType::DirectMessagesPaused
        ),
        "unexpected error: {:?}",
        error.error_type
    );
}

/// A paused caller can no longer reach a non-friend who shares only a
/// server with them, even though that stranger is DM-eligible (proven by a
/// delivery before the pause). A batch with one refused recipient is
/// refused whole: nothing in it is queued, for the friend either.
#[test]
#[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
fn antispam_route_e2ee_paused_stranger_refused() {
    crate::util::test::rt().block_on(antispam_route_e2ee_paused_stranger_refused_case())
}

async fn antispam_route_e2ee_paused_stranger_refused_case() {
    assert!(
        revolt_config::config()
            .await
            .features
            .antispam
            .dm_dupe_enabled,
        "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
    );

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_s, session_s, stranger) = harness.new_user().await;
    let (account_f, session_f, friend) = harness.new_user().await;

    share_server(&harness, &user_a, &stranger).await;
    make_dm_eligible(&harness, &user_a, &friend).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_s = publish_device(&harness, &account_s.id, &session_s.token, 1).await;
    let device_f = publish_device(&harness, &account_f.id, &session_f.token, 1).await;

    // Before the pause the stranger is reachable (mutual server), so the
    // refusal below comes from the pause and not from eligibility
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&stranger, &device_s, 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 1);

    pause_dms(&harness, &user_a).await;

    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&stranger, &device_s, 2)],
    )
    .await;
    assert_dms_paused(status, &body);

    // One refused recipient refuses the whole request, like an ineligible
    // recipient does: the friend's envelope is not queued either
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![
            envelope_to(&friend, &device_f, 1),
            envelope_to(&stranger, &device_s, 3),
        ],
    )
    .await;
    assert_dms_paused(status, &body);

    let queued_f = harness
        .db
        .fetch_e2ee_envelopes(&friend.id, &device_f.device_id, 10)
        .await
        .unwrap();
    assert!(queued_f.is_empty(), "nothing queued from a refused batch");

    let queued_s = harness
        .db
        .fetch_e2ee_envelopes(&stranger.id, &device_s.device_id, 10)
        .await
        .unwrap();
    assert_eq!(queued_s.len(), 1, "only the pre-pause envelope");
    assert_eq!(queued_s[0].sequence, 1);
}

/// A paused caller still reaches friends, shared-group co-members (not
/// friends) and their own other devices, in one batch and alone.
#[test]
#[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
fn antispam_route_e2ee_paused_friend_and_group_allowed() {
    crate::util::test::rt().block_on(antispam_route_e2ee_paused_friend_and_group_allowed_case())
}

async fn antispam_route_e2ee_paused_friend_and_group_allowed_case() {
    assert!(
        revolt_config::config()
            .await
            .features
            .antispam
            .dm_dupe_enabled,
        "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
    );

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_f, session_f, friend) = harness.new_user().await;
    let (account_g, session_g, co_member) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &friend).await;
    // NOT friends: only a shared group
    make_group(&harness, &user_a, &co_member).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_f = publish_device(&harness, &account_f.id, &session_f.token, 1).await;
    let device_g = publish_device(&harness, &account_g.id, &session_g.token, 1).await;

    // The caller's second device, on its own session (multi-device fan-out)
    let session_a2 = account_a
        .create_session(&harness.db, String::new())
        .await
        .expect("second session");
    let device_a2 = publish_device(&harness, &account_a.id, &session_a2.token, 1).await;

    pause_dms(&harness, &user_a).await;
    assert!(harness
        .db
        .fetch_user(&user_a.id)
        .await
        .unwrap()
        .is_dm_paused());

    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![
            envelope_to(&friend, &device_f, 1),
            envelope_to(&co_member, &device_g, 1),
            envelope_to(&user_a, &device_a2, 1),
        ],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 3);

    for (recipient, device) in [
        (&friend, &device_f),
        (&co_member, &device_g),
        (&user_a, &device_a2),
    ] {
        let (status, body) = post_envelopes(
            &harness,
            &session_a,
            &device_a,
            vec![envelope_to(recipient, device, 2)],
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_all_queued(&body, 1);
    }
}

/// The kill switch: with the detector off (the shipped default and the
/// test config), an existing pause is not enforced on envelope delivery.
#[test]
fn e2ee_pause_not_enforced_while_detector_off() {
    crate::util::test::rt().block_on(e2ee_pause_not_enforced_while_detector_off_case())
}

async fn e2ee_pause_not_enforced_while_detector_off_case() {
    assert!(
        !revolt_config::config()
            .await
            .features
            .antispam
            .dm_dupe_enabled,
        "run WITHOUT REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED"
    );

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_s, session_s, stranger) = harness.new_user().await;

    share_server(&harness, &user_a, &stranger).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_s = publish_device(&harness, &account_s.id, &session_s.token, 1).await;

    pause_dms(&harness, &user_a).await;

    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&stranger, &device_s, 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 1);
}

/// The E2EE invariant for the pause: the gate is decided from the
/// recipient id alone (no envelope field, ciphertext or device id) and sits
/// before anything is queued. The copy-paste detector never sees an E2EE
/// send; the fan-out signal is called once, after the queue insert, with
/// the sender and the recipient-id set only.
///
/// Rewritten for the fan-out signal (Slim M3 S7). This pin used to assert
/// that the route never feeds any anti-spam observer ("E2EE is never
/// observed"). The route now calls `observe_e2ee_fanout` by design, so that
/// half is a positive pin on exactly what the observer is given. The pause
/// gate assertions below are unchanged.
#[test]
fn e2ee_pause_gate_reads_no_envelope_content() {
    use crate::util::test::{statement_at, without_comments, without_whitespace};

    let code = without_whitespace(&without_comments(include_str!("send_messages.rs")));

    assert!(
        !code.contains("observe_dm_message"),
        "the copy-paste detector never sees an E2EE send"
    );
    assert!(!code.contains("dm_send_allowed"), "no message-history gate");
    assert_eq!(code.matches("DirectMessagesPaused").count(), 1, "{code}");

    let enforced = statement_at(
        &code,
        "letdm_pause_enforced=antispam::dm_pause_enforced(&revolt_config::config().await.features.antispam,&user);",
    );
    let recipients_loop = code
        .find("forrecipient_idin&recipient_user_ids{")
        .expect("the recipient loop");

    let gate_start = code.find("ifdm_pause_enforced&&").expect("the gate");
    let gate_len = code[gate_start..]
        .find("returnErr(create_error!(DirectMessagesPaused));")
        .expect("the refusal");
    let gate = &code[gate_start..gate_start + gate_len];

    for forbidden in ["envelope", "ciphertext", "device", "sequence", "data."] {
        assert!(
            !gate.contains(forbidden),
            "gate reads `{}`: {}",
            forbidden,
            gate
        );
    }
    assert!(gate.contains("relationship_with(recipient_id)"), "{}", gate);
    assert!(
        gate.contains("users_share_group(db,&user.id,recipient_id)"),
        "{}",
        gate
    );

    let insert = code
        .find("db.insert_e2ee_envelopes(")
        .expect("the queue insert");
    assert!(enforced < recipients_loop, "computed once, before the loop");
    assert!(recipients_loop < gate_start, "per recipient id");
    assert!(gate_start < insert, "refused before anything is queued");

    // The fan-out signal: called exactly once, after the queue insert, for a
    // send that reached another user, with the route's own `user`, the ids
    // of the other users that got a queued envelope and whether the route
    // was the control one (never read from the body), and nothing else
    assert_eq!(code.matches("antispam::observe_").count(), 1, "{code}");
    assert_eq!(code.matches("observe_e2ee_fanout").count(), 1, "{code}");
    let delivered_set = statement_at(
        &code,
        "letdelivered_recipient_ids:HashSet<String>=accepted.iter().map(|envelope|envelope.recipient_user_id.clone()).filter(|id|id!=&user.id).collect();",
    );
    let fanout_block = code
        .find("ifreached_other_user{")
        .expect("the fan-out block");
    let user_clone = statement_at(&code, "letuser=user.clone();");
    let observe = statement_at(
        &code,
        "antispam::observe_e2ee_fanout(&db,&antispam_config,&user,&delivered_recipient_ids,control,).await;",
    );
    let config = statement_at(
        &code,
        "letantispam_config=revolt_config::config().await.features.antispam;",
    );
    // Nothing is cloned or spawned while the signal is off
    let active = code
        .find("ifantispam_config.e2ee_fanout_active(){")
        .expect("the switch check");
    statement_at(&code, "letdb=db.inner().clone();");
    assert!(insert < delivered_set, "built from the stored envelopes");
    assert!(delivered_set < fanout_block, "{code}");
    assert!(insert < fanout_block, "after the envelopes are stored");
    assert!(fanout_block < config && config < active, "{code}");
    assert!(active < user_clone && user_clone < observe, "{code}");

    // No name can be rebound on the way: each is bound exactly once, never
    // mutably, and the route has no tuple pattern that could shadow any of
    // them. The set is bound and used once; the config is bound, checked and
    // used once; so an `if let`, `match` or `for` rebinding adds a count.
    assert_eq!(code.matches("letuser").count(), 1, "{code}");
    assert_eq!(
        code.matches("letdelivered_recipient_ids").count(),
        1,
        "{code}"
    );
    assert_eq!(code.matches("delivered_recipient_ids").count(), 2, "{code}");
    assert_eq!(code.matches("antispam_config").count(), 3, "{code}");
    for rebinding in [
        "letmutuser",
        "letmutdelivered_recipient_ids",
        "letmutantispam_config",
        "let(",
        "letmut(",
    ] {
        assert!(!code.contains(rebinding), "`{rebinding}` in the route");
    }
    assert!(
        code.contains("user:User,"),
        "the route's `user` is the guard"
    );

    let spawned = &code[fanout_block..observe];
    for forbidden in [
        "envelope",
        "ciphertext",
        "accepted",
        "receipts",
        "sequence",
        "device",
        "data.",
    ] {
        assert!(
            !spawned.contains(forbidden),
            "the fan-out block reads `{}`: {}",
            forbidden,
            spawned
        );
    }

    // Its signature takes recipient ids and the route's control flag, never
    // an envelope type
    let antispam = without_whitespace(&without_comments(include_str!(
        "../../../../core/database/src/util/antispam.rs"
    )));
    assert_eq!(
        antispam
            .matches("pubasyncfnobserve_e2ee_fanout(db:&Database,cfg:&AntispamFeatures,author:&User,recipient_ids:&HashSet<String>,control:bool,){")
            .count(),
        1,
        "the observer's signature changed"
    );
}

/// Whether `key` exists in Redis
async fn redis_key_exists(key: &str) -> bool {
    let mut conn = redis_kiss::get_connection().await.expect("redis");
    redis_kiss::redis::cmd("EXISTS")
        .arg(key)
        .query_async(&mut *conn)
        .await
        .expect("EXISTS")
}

/// Whether any key of the fan-out signal exists for `user_id`
async fn any_fanout_key(user_id: &str) -> bool {
    let keys =
        revolt_database::util::antispam::e2ee_fanout_keys(user_id, revolt_database::now_ms());
    let mut conn = redis_kiss::get_connection().await.expect("redis");
    let existing: i64 = redis_kiss::redis::cmd("EXISTS")
        .arg(&keys[..])
        .query_async(&mut *conn)
        .await
        .expect("EXISTS");
    existing > 0
}

/// Run one Redis command whose reply is not needed
async fn redis_run(command: &str, args: &[&str]) {
    let mut conn = redis_kiss::get_connection().await.expect("redis");
    let _: () = redis_kiss::redis::cmd(command)
        .arg(args)
        .query_async(&mut *conn)
        .await
        .expect("redis command");
}

/// The system report filed against `user_id`, waited for (the observer runs
/// in a spawned task)
async fn wait_for_system_report(harness: &TestHarness, user_id: &str) -> revolt_database::Report {
    for _ in 0..50 {
        let reports = harness.db.fetch_reports(None).await.expect("reports");
        if let Some(report) = reports.into_iter().find(|report| {
            report.author_id == revolt_database::SYSTEM_USER_ID
                && matches!(&report.content, v0::ReportedContent::User { id, .. } if id == user_id)
        }) {
            return report;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no system report within 5 s");
}

/// Off in the shipped and the test config: an envelope to a stranger leaves
/// no fan-out key behind, on either side. Requires Redis.
#[test]
fn e2ee_fanout_off_by_default_writes_no_keys() {
    crate::util::test::rt().block_on(e2ee_fanout_off_by_default_writes_no_keys_case())
}

async fn e2ee_fanout_off_by_default_writes_no_keys_case() {
    assert!(
        !revolt_config::config()
            .await
            .features
            .antispam
            .e2ee_fanout_active(),
        "run WITHOUT REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_ENABLED"
    );

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_s, session_s, stranger) = harness.new_user().await;

    share_server(&harness, &user_a, &stranger).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_s = publish_device(&harness, &account_s.id, &session_s.token, 1).await;

    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&stranger, &device_s, 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 1);

    // Give the spawned observer time to (wrongly) write
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    assert!(!any_fanout_key(&user_a.id).await);
    assert!(!any_fanout_key(&stranger.id).await);
}

/// Through the route: a new account that writes to the new-account threshold
/// of strangers (one request each) is reported once, and the report holds
/// counts only: no message, no recipient. With `e2ee_fanout_pause` it is also
/// paused under fingerprint `e2ee-fanout`; without it no guard is taken.
/// Requires Redis.
///
/// The two route tests that assert the signal is off
/// (`e2ee_fanout_off_by_default_writes_no_keys`, and
/// `e2ee_pause_not_enforced_while_detector_off` for the detector) fail by
/// design in a run with both switches set; run this one on its own.
#[test]
#[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true and REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_ENABLED=true"]
fn antispam_route_e2ee_fanout_flags_a_new_account() {
    crate::util::test::rt().block_on(antispam_route_e2ee_fanout_flags_a_new_account_case())
}

async fn antispam_route_e2ee_fanout_flags_a_new_account_case() {
    let antispam = revolt_config::config().await.features.antispam.clone();
    assert!(
        antispam.e2ee_fanout_active(),
        "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true and \
         REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_ENABLED=true"
    );
    let threshold = antispam.e2ee_fanout_threshold_for(true);
    assert!(threshold <= 10, "keep the new-account threshold small here");

    let harness = TestHarness::new().await;
    let (account_a, session_a, sender) = harness.new_user().await;
    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;

    let mut targets = Vec::new();
    for _ in 0..threshold {
        let (account, session, stranger) = harness.new_user().await;
        share_server(&harness, &sender, &stranger).await;
        let device = publish_device(&harness, &account.id, &session.token, 1).await;
        targets.push((stranger, device));
    }

    for (stranger, device) in &targets[..threshold - 1] {
        let (status, body) = post_envelopes(
            &harness,
            &session_a,
            &device_a,
            vec![envelope_to(stranger, device, 1)],
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }

    // Give the spawned observers time to (wrongly) flag
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let reports = harness.db.fetch_reports(None).await.expect("reports");
    assert!(
        !reports.iter().any(|report| matches!(
            &report.content,
            v0::ReportedContent::User { id, .. } if id == &sender.id
        )),
        "below the threshold"
    );

    let (stranger, device) = &targets[threshold - 1];
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(stranger, device, 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let report = wait_for_system_report(&harness, &sender.id).await;
    match &report.content {
        v0::ReportedContent::User { message_id, .. } => {
            assert!(message_id.is_none(), "no message is attached")
        }
        content => panic!("expected a user report, got {:?}", content),
    }
    for (stranger, _) in &targets {
        assert!(
            !report.additional_context.contains(&stranger.id),
            "no recipient is named: {}",
            report.additional_context
        );
    }

    let guard = harness.db.fetch_user(&sender.id).await.unwrap().dm_guard;
    if antispam.e2ee_fanout_pause {
        let guard = guard.expect("a pausing flag takes the guard");
        assert_eq!(guard.report_id, report.id);
        assert_eq!(
            guard.fingerprint,
            revolt_database::util::antispam::E2EE_FANOUT_FINGERPRINT
        );
        assert_eq!(guard.recipients as usize, threshold);
        assert!(guard.paused);
    } else {
        assert!(guard.is_none(), "report only takes no guard");
    }
}

/// The fan-out signal's keys for an account die with it (account deletion
/// cascade), whatever the config says, and its id leaves the window of a
/// stranger who wrote to it; another user's reply memory is left to its own
/// expiry. Requires Redis.
#[test]
fn e2ee_fanout_keys_die_with_the_account() {
    crate::util::test::rt().block_on(e2ee_fanout_keys_die_with_the_account_case())
}

async fn e2ee_fanout_keys_die_with_the_account_case() {
    use revolt_database::util::antispam::{
        e2ee_fanout_day, e2ee_fanout_hour, e2ee_fanout_in_key, e2ee_fanout_out_key,
        e2ee_fanout_reported_key,
    };

    let harness = TestHarness::new().await;
    let (_, _, mut user) = harness.new_user().await;
    let (_, _, other) = harness.new_user().await;

    let now = revolt_database::now_ms();
    let (hour, day) = (e2ee_fanout_hour(now), e2ee_fanout_day(now));
    let out_key = e2ee_fanout_out_key(&user.id, hour);
    let in_key = e2ee_fanout_in_key(&user.id, day);
    let reported_key = e2ee_fanout_reported_key(&user.id);
    let other_in_key = e2ee_fanout_in_key(&other.id, day);
    let other_out_key = e2ee_fanout_out_key(&other.id, hour);

    // The account wrote to `other`, and `other` wrote to it and counted it
    for (key, member) in [
        (&out_key, &other.id),
        (&in_key, &other.id),
        (&other_in_key, &user.id),
        (&other_out_key, &user.id),
        (&reported_key, &user.id),
    ] {
        redis_run("SADD", &[key.as_str(), member.as_str()]).await;
        redis_run("EXPIRE", &[key.as_str(), "600"]).await;
    }
    assert!(any_fanout_key(&user.id).await);

    user.delete(&harness.db).await.expect("delete");

    assert!(!any_fanout_key(&user.id).await, "every key of the account");
    assert!(
        !redis_key_exists(&other_out_key).await,
        "its id left the window"
    );
    assert!(redis_key_exists(&other_in_key).await);
}

/// One send is minted at ONE server instant: every copy's id shares its
/// first 10 ULID chars (the millisecond), so a client's padded ack
/// (`id[..10]` + 16 "Z") covers every device's copy. Ids stay distinct, and
/// every stored queue row carries that same instant as its timestamp.
#[test]
fn one_send_shares_the_envelope_id_millisecond() {
    crate::util::test::rt().block_on(one_send_shares_the_envelope_id_millisecond_case())
}

async fn one_send_shares_the_envelope_id_millisecond_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;

    // Every extra device gets its own session: a second publish on the same
    // session revokes its predecessor
    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let session_a2 = account_a
        .create_session(&harness.db, String::new())
        .await
        .expect("second session");
    let device_a2 = publish_device(&harness, &account_a.id, &session_a2.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;
    let session_b2 = account_b
        .create_session(&harness.db, String::new())
        .await
        .expect("second session");
    let device_b2 = publish_device(&harness, &account_b.id, &session_b2.token, 1).await;

    // Both of the recipient's devices plus the sender's other device
    let targets = [
        (&user_b, &device_b),
        (&user_b, &device_b2),
        (&user_a, &device_a2),
    ];
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        targets
            .iter()
            .map(|(user, device)| envelope_to(user, device, 1))
            .collect(),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let result: v0::ResponseSendE2EEMessages = serde_json::from_str(&body).expect("receipts");
    assert_eq!(result.receipts.len(), targets.len(), "{body}");

    let ids: Vec<String> = result
        .receipts
        .iter()
        .zip(&targets)
        .map(|(receipt, (_, device))| {
            assert_eq!(receipt.recipient_device_id, device.device_id, "{body}");
            match &receipt.status {
                v0::E2EEDeliveryStatus::Queued { id } => id.clone(),
                _ => panic!("every envelope must be queued: {}", body),
            }
        })
        .collect();

    let distinct: std::collections::HashSet<&String> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len(), "ids must be distinct: {ids:?}");

    for id in &ids {
        assert_eq!(id.len(), 26, "{ids:?}");
        assert_eq!(id[..10], ids[0][..10], "one millisecond prefix: {ids:?}");
    }

    // The stored rows are the receipted ids, and each row's timestamp is
    // the instant the ids were minted from: the same millisecond as the
    // ULID AND the same instant across rows (one clock read per request,
    // not one per envelope)
    let issued_ms = ulid::Ulid::from_string(&ids[0])
        .expect("ulid")
        .timestamp_ms() as i128;
    let mut stamps = vec![];
    for ((user, device), id) in targets.iter().zip(&ids) {
        let rows = harness
            .db
            .fetch_e2ee_envelopes(&user.id, &device.device_id, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "one queued row per device");
        assert_eq!(&rows[0].id, id, "receipt id is the queued row id");

        let row_ms = rows[0]
            .timestamp
            .duration_since(iso8601_timestamp::Timestamp::UNIX_EPOCH)
            .whole_milliseconds();
        assert_eq!(row_ms, issued_ms, "row timestamp is the ULID millisecond");
        stamps.push(rows[0].timestamp);
    }
    assert!(
        stamps.iter().all(|stamp| *stamp == stamps[0]),
        "every row stamped from the one request instant: {:?}",
        stamps
    );
}

// ========================================================================
// Slice 3: control envelopes (POST /e2ee/messages/control)
// ========================================================================

/// POST a raw JSON `body` to `path` as `session`; returns the status and the
/// raw response body
async fn post_raw(
    harness: &TestHarness,
    session: &revolt_database::Session,
    path: &str,
    body: String,
) -> (Status, String) {
    let response = TestHarness::with_session(
        session.clone(),
        harness
            .client
            .post(path.to_string())
            .header(ContentType::JSON)
            .body(body),
    )
    .await;
    let status = response.status();
    (status, response.into_string().await.unwrap_or_default())
}

/// How many envelopes are queued for `user`'s `device`
async fn queue_len(harness: &TestHarness, user: &User, device: &TestDevice) -> u64 {
    harness
        .db
        .count_e2ee_envelopes(&user.id, &device.device_id)
        .await
        .unwrap()
}

/// POST /e2ee/messages/control as `session`, with the same body as
/// [`post_envelopes`]; returns the status and the raw body
async fn post_control_envelopes(
    harness: &TestHarness,
    session: &revolt_database::Session,
    device: &TestDevice,
    envelopes: Vec<v0::DataE2EEEnvelope>,
) -> (Status, String) {
    let body = v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes,
    };
    post_raw(
        harness,
        session,
        "/e2ee/messages/control",
        serde_json::to_string(&body).unwrap(),
    )
    .await
}

/// The id the server queued the single envelope of `body` under
fn queued_id(body: &str) -> String {
    let result: v0::ResponseSendE2EEMessages = serde_json::from_str(body).expect("receipts");
    assert_eq!(result.receipts.len(), 1, "{body}");
    match &result.receipts[0].status {
        v0::E2EEDeliveryStatus::Queued { id } => id.clone(),
        _ => panic!("not queued: {}", body),
    }
}

/// The queued row `id` for `user`'s `device`, as the drain reads it
async fn queued_row(
    harness: &TestHarness,
    user: &User,
    device: &TestDevice,
    id: &str,
) -> revolt_database::E2EEEnvelope {
    harness
        .db
        .fetch_e2ee_envelopes(&user.id, &device.device_id, 100)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.id == id)
        .expect("the queued row")
}

/// The live envelope event `id` on `user`'s private topic
async fn live_envelope(harness: &mut TestHarness, user: &User, id: &str) -> v0::E2EEMessage {
    use revolt_database::events::client::EventV1;

    match harness
        .wait_for_event(
            &format!("{}!", user.id),
            |event| matches!(event, EventV1::E2EEMessage(envelope) if envelope.id == id),
        )
        .await
    {
        EventV1::E2EEMessage(envelope) => envelope,
        _ => unreachable!(),
    }
}

/// How many messages a pending invitee has been credited with
async fn referral_messages(harness: &TestHarness, invitee_id: &str) -> i32 {
    harness
        .db
        .fetch_referral(invitee_id)
        .await
        .expect("referral")
        .expect("a referral")
        .message_count
}

/// A private queue on the push exchange, bound under the generic routing
/// key: it receives a copy of every "New message" push published while it
/// exists, whoever else consumes them. Requires RabbitMQ, like every
/// harness.
struct PushTap {
    channel: lapin::Channel,
    queue: lapin::types::ShortString,
    _connection: lapin::Connection,
}

impl PushTap {
    async fn open() -> PushTap {
        use lapin::{
            options::{ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions},
            types::FieldTable,
            Connection, ConnectionProperties, ExchangeKind,
        };

        let config = revolt_config::config().await;
        let connection = Connection::connect(
            &format!(
                "amqp://{}:{}@{}:{}",
                config.rabbit.username,
                config.rabbit.password,
                config.rabbit.host,
                config.rabbit.port,
            ),
            ConnectionProperties::default(),
        )
        .await
        .expect("rabbit");
        let channel = connection.create_channel().await.expect("channel");

        // Declared as pushd declares it, so a broker that never ran pushd
        // routes the pushes too
        channel
            .exchange_declare(
                config.pushd.exchange.clone().into(),
                ExchangeKind::Direct,
                ExchangeDeclareOptions {
                    durable: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .expect("exchange");
        let queue = channel
            .queue_declare(
                "".into(),
                QueueDeclareOptions {
                    exclusive: true,
                    auto_delete: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .expect("queue")
            .name()
            .clone();
        channel
            .queue_bind(
                queue.clone(),
                config.pushd.exchange.clone().into(),
                config.pushd.get_generic_routing_key().into(),
                QueueBindOptions::default(),
                FieldTable::default(),
            )
            .await
            .expect("bind");

        PushTap {
            channel,
            queue,
            _connection: connection,
        }
    }

    /// The pushes to `user_id` taken off the queue before the first push to
    /// `sentinel_id`. The route publishes every push on one channel, so all
    /// it published before the sentinel's push are queued ahead of it.
    async fn pushes_before(&self, user_id: &str, sentinel_id: &str) -> usize {
        use lapin::options::BasicGetOptions;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut pushes = 0;
        loop {
            let message = self
                .channel
                .basic_get(self.queue.clone(), BasicGetOptions { no_ack: true })
                .await
                .expect("basic_get");
            let Some(message) = message else {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no push to the sentinel within 10 s"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            };
            let payload: serde_json::Value =
                serde_json::from_slice(&message.delivery.data).expect("a JSON push");
            match payload["user"]["_id"].as_str() {
                Some(id) if id == sentinel_id => return pushes,
                Some(id) if id == user_id => pushes += 1,
                _ => {}
            }
        }
    }
}

/// Slice 3 (D2, audit A-M1): one sender, one recipient, one sentinel friend.
/// An ordinary send pushes the offline recipient, counts referral activity
/// and is stored, drained and evented without `control`, as before. The same
/// body posted to the control route pushes nobody and counts nothing, and is
/// stored, drained and evented with `control: true`. A `control` key in the
/// body of an ordinary send changes nothing: only the path sets it.
///
/// Controls: route the control path through the push or the referral, set
/// the stored flag from anything but the route, or drop the flag from the
/// v0 conversion.
#[test]
fn control_send_skips_push_and_referral_and_is_relayed_as_control() {
    crate::util::test::rt()
        .block_on(control_send_skips_push_and_referral_and_is_relayed_as_control_case())
}

async fn control_send_skips_push_and_referral_and_is_relayed_as_control_case() {
    let mut harness = TestHarness::new().await;
    let (_, _, referrer) = harness.new_user().await;
    let (account_a, session_a, mut user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    let (account_c, session_c, user_c) = harness.new_user().await;

    make_dm_eligible(&harness, &user_a, &user_b).await;
    make_dm_eligible(&harness, &user_a, &user_c).await;

    // The sender is a pending invitee, so a counted send shows
    assert!(revolt_database::Referral::create_for_invitee(
        &harness.db,
        &user_a.id,
        &referrer.id,
        revolt_database::ReferralSource::Code,
    )
    .await
    .expect("referral"));
    user_a
        .update(
            &harness.db,
            revolt_database::PartialUser {
                referral_pending: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("pending");

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;
    let device_c = publish_device(&harness, &account_c.id, &session_c.token, 1).await;

    let tap = PushTap::open().await;

    // The sentinel: an ordinary send to C, pushed after anything before it
    let mut sentinel_sequence = 0u64;
    let sentinel = |sequence: &mut u64| {
        *sequence += 1;
        vec![envelope_to(&user_c, &device_c, *sequence)]
    };

    // Regression: an ordinary send, as before
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&user_b, &device_b, 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let ordinary = queued_id(&body);
    assert_eq!(referral_messages(&harness, &user_a.id).await, 1);
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        sentinel(&mut sentinel_sequence),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        tap.pushes_before(&user_b.id, &user_c.id).await,
        1,
        "an ordinary send pushes the offline recipient"
    );
    assert!(
        !queued_row(&harness, &user_b, &device_b, &ordinary)
            .await
            .control
    );
    let event = live_envelope(&mut harness, &user_b, &ordinary).await;
    assert!(!event.control);
    let wire = serde_json::to_value(&event).unwrap();
    assert!(wire.get("control").is_none(), "{}", wire);

    // The control route: same body, no push, no referral, flagged
    let referred = referral_messages(&harness, &user_a.id).await;
    assert_eq!(referred, 2, "the sentinel counted");
    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&user_b, &device_b, 2)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let control = queued_id(&body);
    assert_eq!(
        referral_messages(&harness, &user_a.id).await,
        referred,
        "a control counts no referral activity"
    );
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        sentinel(&mut sentinel_sequence),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        tap.pushes_before(&user_b.id, &user_c.id).await,
        0,
        "a control pushes nobody"
    );

    // Stored, drained and evented with the flag
    let row = queued_row(&harness, &user_b, &device_b, &control).await;
    assert!(row.control);
    assert_eq!(row.sender_user_id, user_a.id);
    let drained: v0::E2EEMessage = row.into();
    assert!(drained.control, "the drain delivers the flag");
    let event = live_envelope(&mut harness, &user_b, &control).await;
    assert!(event.control, "the live event carries the flag");
    assert_eq!(
        serde_json::to_value(&event).unwrap()["control"],
        serde_json::json!(true)
    );

    // A `control` key in an ordinary send's body is not read
    let referred = referral_messages(&harness, &user_a.id).await;
    let mut forged = serde_json::to_value(v0::DataSendE2EEMessages {
        mark_dm: None,
        device_id: device_a.device_id.clone(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        envelopes: vec![envelope_to(&user_b, &device_b, 3)],
    })
    .unwrap();
    forged["control"] = serde_json::json!(true);
    forged["envelopes"][0]["control"] = serde_json::json!(true);
    let (status, body) = post_raw(&harness, &session_a, "/e2ee/messages", forged.to_string()).await;
    assert_eq!(status, Status::Ok, "{body}");
    let forged = queued_id(&body);
    assert!(
        !queued_row(&harness, &user_b, &device_b, &forged)
            .await
            .control
    );
    assert_eq!(referral_messages(&harness, &user_a.id).await, referred + 1);
    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        sentinel(&mut sentinel_sequence),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        tap.pushes_before(&user_b.id, &user_c.id).await,
        1,
        "the body cannot make a send a control"
    );
    assert!(!live_envelope(&mut harness, &user_b, &forged).await.control);
}

/// Slice 3 (audit A-M4): each control ciphertext is capped at
/// `MAX_CONTROL_CIPHERTEXT_LENGTH`. One over the cap refuses the whole
/// request in the house style (422 PayloadTooLarge) with nothing queued; at
/// the cap it is accepted; and the cap does not touch ordinary sends.
///
/// Control: drop the cap.
#[test]
fn oversize_control_is_refused_and_nothing_is_queued() {
    crate::util::test::rt().block_on(oversize_control_is_refused_and_nothing_is_queued_case())
}

async fn oversize_control_is_refused_and_nothing_is_queued_case() {
    use super::MAX_CONTROL_CIPHERTEXT_LENGTH;

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    make_dm_eligible(&harness, &user_a, &user_b).await;
    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_b = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    let sized = |sequence: u64, length: usize| v0::DataE2EEEnvelope {
        ciphertext: "A".repeat(length),
        ..envelope_to(&user_b, &device_b, sequence)
    };
    for envelopes in [
        vec![sized(1, MAX_CONTROL_CIPHERTEXT_LENGTH + 1)],
        // One oversize envelope refuses the request whole
        vec![sized(1, 16), sized(2, MAX_CONTROL_CIPHERTEXT_LENGTH + 1)],
    ] {
        let (status, body) =
            post_control_envelopes(&harness, &session_a, &device_a, envelopes).await;
        assert_eq!(status, Status::UnprocessableEntity, "{body}");
        let error: revolt_result::Error = serde_json::from_str(&body).expect("error body");
        assert!(
            matches!(error.error_type, revolt_result::ErrorType::PayloadTooLarge),
            "{}",
            body
        );
        assert_eq!(
            queue_len(&harness, &user_b, &device_b).await,
            0,
            "nothing stored"
        );
    }

    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![sized(3, MAX_CONTROL_CIPHERTEXT_LENGTH)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(queue_len(&harness, &user_b, &device_b).await, 1);

    let (status, body) = post_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![sized(4, MAX_CONTROL_CIPHERTEXT_LENGTH + 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "the cap is for controls only: {body}");
    assert_eq!(queue_len(&harness, &user_b, &device_b).await, 2);
}

/// Slice 3 (audit A-M3): a paused sender's controls get no exemption from
/// the pause. A stranger who only shares a server is refused with nothing
/// queued; friends and shared-group co-members, the pause rule's own
/// exemption, are reached.
///
/// Control: skip the pause gate for control sends.
#[test]
#[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
fn antispam_route_e2ee_control_paused_stranger_refused() {
    crate::util::test::rt().block_on(antispam_route_e2ee_control_paused_stranger_refused_case())
}

async fn antispam_route_e2ee_control_paused_stranger_refused_case() {
    assert!(
        revolt_config::config()
            .await
            .features
            .antispam
            .dm_dupe_enabled,
        "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
    );

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_s, session_s, stranger) = harness.new_user().await;
    let (account_f, session_f, friend) = harness.new_user().await;
    let (account_g, session_g, co_member) = harness.new_user().await;

    share_server(&harness, &user_a, &stranger).await;
    make_dm_eligible(&harness, &user_a, &friend).await;
    make_group(&harness, &user_a, &co_member).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_s = publish_device(&harness, &account_s.id, &session_s.token, 1).await;
    let device_f = publish_device(&harness, &account_f.id, &session_f.token, 1).await;
    let device_g = publish_device(&harness, &account_g.id, &session_g.token, 1).await;

    // Reachable before the pause, so the refusal below is the pause's
    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&stranger, &device_s, 1)],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 1);

    pause_dms(&harness, &user_a).await;

    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![envelope_to(&stranger, &device_s, 2)],
    )
    .await;
    assert_dms_paused(status, &body);
    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![
            envelope_to(&friend, &device_f, 1),
            envelope_to(&stranger, &device_s, 3),
        ],
    )
    .await;
    assert_dms_paused(status, &body);
    assert_eq!(
        harness
            .db
            .count_e2ee_envelopes(&stranger.id, &device_s.device_id)
            .await
            .unwrap(),
        1,
        "only the control sent before the pause"
    );
    assert_eq!(
        harness
            .db
            .count_e2ee_envelopes(&friend.id, &device_f.device_id)
            .await
            .unwrap(),
        0,
        "nothing from a refused batch"
    );

    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![
            envelope_to(&friend, &device_f, 2),
            envelope_to(&co_member, &device_g, 1),
        ],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 2);
}

/// Slice 3 (audit A-M3), through the route: a control send counts the
/// stranger it reaches in the sender's fan-out window, and not the friend in
/// the same request. Requires Redis.
///
/// Control: skip the observer for control sends.
#[test]
#[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true and REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_ENABLED=true"]
fn antispam_route_e2ee_control_counts_strangers() {
    crate::util::test::rt().block_on(antispam_route_e2ee_control_counts_strangers_case())
}

async fn antispam_route_e2ee_control_counts_strangers_case() {
    use revolt_database::util::antispam::{e2ee_fanout_hour, e2ee_fanout_out_key};

    assert!(
        revolt_config::config()
            .await
            .features
            .antispam
            .e2ee_fanout_active(),
        "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true and \
         REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_ENABLED=true"
    );

    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_s, session_s, stranger) = harness.new_user().await;
    let (account_f, session_f, friend) = harness.new_user().await;

    share_server(&harness, &user_a, &stranger).await;
    make_dm_eligible(&harness, &user_a, &friend).await;

    let device_a = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    let device_s = publish_device(&harness, &account_s.id, &session_s.token, 1).await;
    let device_f = publish_device(&harness, &account_f.id, &session_f.token, 1).await;

    let (status, body) = post_control_envelopes(
        &harness,
        &session_a,
        &device_a,
        vec![
            envelope_to(&stranger, &device_s, 1),
            envelope_to(&friend, &device_f, 1),
        ],
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_all_queued(&body, 2);

    // The observer runs in a spawned task
    let out_key = e2ee_fanout_out_key(&user_a.id, e2ee_fanout_hour(revolt_database::now_ms()));
    let mut counted: Vec<String> = vec![];
    for _ in 0..50 {
        let mut conn = redis_kiss::get_connection().await.expect("redis");
        counted = redis_kiss::redis::cmd("SMEMBERS")
            .arg(&out_key)
            .query_async(&mut *conn)
            .await
            .expect("SMEMBERS");
        if !counted.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        counted,
        vec![stranger.id.clone()],
        "the stranger, not the friend"
    );
}

// ========================================================================
// Multi-device: split, removal tombstone, own listing (plan D5-D8)
// ========================================================================

/// A split proof by `signer` over the canonical split payload. Spelled out
/// here, not taken from the model, so a drift in the server's canonical
/// string fails these tests
fn sign_split(
    signer: &SigningKey,
    old_device_id: &str,
    new_device_id: &str,
    new_ed25519: &str,
    session_id: &str,
) -> String {
    let payload = format!(
        "acutest:e2ee:device-split\nold:{old_device_id}\nnew:{new_device_id}\nnew_ed25519:{new_ed25519}\nsession:{session_id}"
    );
    STANDARD_NO_PAD.encode(signer.sign(payload.as_bytes()).to_bytes())
}

impl TestDevice {
    fn ed25519_key(&self) -> String {
        STANDARD_NO_PAD.encode(self.signing_key.verifying_key().as_bytes())
    }

    /// First publication of this device split from `old`, proven by `old`
    /// for `session_id`
    fn split_bundle(&self, old: &TestDevice, session_id: &str) -> v0::DataPublishE2EEKeys {
        let mut bundle = self.bundle(2);
        bundle.split_from = Some(old.device_id.clone());
        bundle.split_proof = Some(sign_split(
            &old.signing_key,
            &old.device_id,
            &self.device_id,
            &bundle.ed25519_key,
            session_id,
        ));
        bundle
    }
}

/// `PUT /e2ee/keys` from a session, with a fresh MFA ticket when `mfa`.
/// Returns the status and the JSON body (`Null` when there is none)
async fn put_keys(
    harness: &TestHarness,
    account_id: &str,
    session_token: &str,
    mfa: bool,
    bundle: &v0::DataPublishE2EEKeys,
) -> (Status, serde_json::Value) {
    let mut request = harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session_token.to_string()))
        .body(serde_json::to_string(bundle).unwrap());
    if mfa {
        request = request.header(Header::new(
            "X-MFA-Ticket",
            mfa_ticket(harness, account_id).await,
        ));
    }

    let response = request.dispatch().await;
    let status = response.status();
    let body = response.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&body).unwrap_or_default())
}

/// `DELETE /e2ee/keys/{device}` with a fresh MFA ticket
async fn delete_device(
    harness: &TestHarness,
    account_id: &str,
    session_token: &str,
    device_id: &str,
) -> (Status, serde_json::Value) {
    let ticket = mfa_ticket(harness, account_id).await;
    let response = harness
        .client
        .delete(format!("/e2ee/keys/{device_id}"))
        .header(Header::new("x-session-token", session_token.to_string()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .dispatch()
        .await;
    let status = response.status();
    let body = response.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&body).unwrap_or_default())
}

/// The server's split payload is byte for byte the vector e2ee-core pins
/// (`canonical.rs`, `split_payload_is_pinned`): a drift on either side
/// refuses every split
#[test]
fn split_payload_matches_the_core_vector() {
    assert_eq!(
        E2EEIdentity::split_payload(
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
            "NEWEDb64",
            "01J9Z3K4M5N6P7Q8R9S0T1V2W3",
        ),
        "acutest:e2ee:device-split\nold:0123456789abcdef0123456789abcdef\nnew:fedcba9876543210fedcba9876543210\nnew_ed25519:NEWEDb64\nsession:01J9Z3K4M5N6P7Q8R9S0T1V2W3"
    );
}

/// D5: a split with a valid proof inserts the new device, unbinds the old
/// one from this session (it is NOT swept: the twin install still uses it)
/// and says `split_from` in the create event. An ordinary first
/// publication's event carries no `split_from`
#[test]
fn split_unbinds_the_old_device_from_this_session() {
    crate::util::test::rt().block_on(split_unbinds_the_old_device_from_this_session_case())
}

async fn split_unbinds_the_old_device_from_this_session_case() {
    use revolt_database::events::client::EventV1;

    let mut harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let user_topic = format!("{}!", user.id);

    let old = publish_device(&harness, &account.id, &session.token, 2).await;
    harness
        .wait_for_event(&user_topic, |event| {
            matches!(
                event,
                EventV1::E2EEDeviceCreate { device_id, split_from: None, .. }
                    if device_id == &old.device_id
            )
        })
        .await;

    let new = TestDevice::new();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &session.token,
        true,
        &new.split_bundle(&old, &session.id),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    harness
        .wait_for_event(&user_topic, |event| {
            matches!(
                event,
                EventV1::E2EEDeviceCreate { device_id, split_from: Some(from), .. }
                    if device_id == &new.device_id && from == &old.device_id
            )
        })
        .await;

    let new_row = harness
        .db
        .fetch_e2ee_identity(&user.id, &new.device_id)
        .await
        .expect("the new device is inserted");
    assert_eq!(new_row.last_session_id, session.id);

    let old_row = harness
        .db
        .fetch_e2ee_identity(&user.id, &old.device_id)
        .await
        .expect("the old device is kept, not swept as a predecessor");
    assert_eq!(old_row.last_session_id, "", "unbound from this session");
}

/// D5: the unbind is filtered on this session, so an old device that a
/// twin install holds (bound to another session) is left exactly as it was
#[test]
fn split_leaves_an_old_device_bound_elsewhere_untouched() {
    crate::util::test::rt().block_on(split_leaves_an_old_device_bound_elsewhere_untouched_case())
}

async fn split_leaves_an_old_device_bound_elsewhere_untouched_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();

    let old = publish_device(&harness, &account.id, &twin.token, 2).await;
    let before = harness
        .db
        .fetch_e2ee_identity(&user.id, &old.device_id)
        .await
        .unwrap();
    assert_eq!(before.last_session_id, twin.id);

    let new = TestDevice::new();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &session.token,
        true,
        &new.split_bundle(&old, &session.id),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let after = harness
        .db
        .fetch_e2ee_identity(&user.id, &old.device_id)
        .await
        .expect("the twin's device is kept");
    assert_eq!(after, before, "the twin's binding is untouched");

    let new_row = harness
        .db
        .fetch_e2ee_identity(&user.id, &new.device_id)
        .await
        .expect("the new device is inserted");
    assert_eq!(new_row.last_session_id, session.id);
}

/// How one refused-split case mutates its bundle. `devices` is
/// `[old, foreign, unknown, mallory]`, `sessions` is `[this, other]`
type SplitCase = fn(&TestDevice, &mut v0::DataPublishE2EEKeys, &[&TestDevice; 4], &[&str; 2]);

/// D5: every split that is not proven by one of the caller's own devices,
/// for this new device id and key, from this session, is refused before
/// any write. The MFA requirement is unchanged
#[test]
fn split_without_a_valid_proof_is_refused_and_writes_nothing() {
    crate::util::test::rt()
        .block_on(split_without_a_valid_proof_is_refused_and_writes_nothing_case())
}

async fn split_without_a_valid_proof_is_refused_and_writes_nothing_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    let other_session = account
        .create_session(&harness.db, "other".to_string())
        .await
        .unwrap();

    let old = publish_device(&harness, &account.id, &session.token, 2).await;
    let foreign = publish_device(&harness, &account_b.id, &session_b.token, 2).await;
    let unknown = TestDevice::new();
    let mallory = TestDevice::new();

    let old_before = harness
        .db
        .fetch_e2ee_identity(&user.id, &old.device_id)
        .await
        .unwrap();
    let foreign_before = harness
        .db
        .fetch_e2ee_identity(&user_b.id, &foreign.device_id)
        .await
        .unwrap();

    let credentials = (Status::Unauthorized, "InvalidCredentials");
    let cases: [(&str, bool, (Status, &str), SplitCase); 12] = [
        (
            "signed by another key",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[3].signing_key,
                    &d[0].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "signed by the new device itself",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &new.signing_key,
                    &d[0].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "proof for another session",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[0].signing_key,
                    &d[0].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[1],
                ));
            },
        ),
        (
            "proof for another new key",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[0].signing_key,
                    &d[0].device_id,
                    &new.device_id,
                    &d[3].ed25519_key(),
                    s[0],
                ));
            },
        ),
        (
            "proof for another new device id",
            true,
            credentials,
            |_new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[0].signing_key,
                    &d[0].device_id,
                    &d[3].device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "proof naming another old device",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[0].signing_key,
                    &d[2].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "split_from is another user's device",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[1].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[1].signing_key,
                    &d[1].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "split_from is no device",
            true,
            credentials,
            |new, b, d, s| {
                b.split_from = Some(d[2].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[2].signing_key,
                    &d[2].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "proof is not base64",
            true,
            credentials,
            |_new, b, d, _s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some("!!!".to_string());
            },
        ),
        ("missing proof", true, credentials, |_new, b, d, _s| {
            b.split_from = Some(d[0].device_id.clone());
        }),
        (
            "proof without split_from",
            true,
            (Status::BadRequest, "InvalidOperation"),
            |new, b, d, s| {
                b.split_proof = Some(sign_split(
                    &d[0].signing_key,
                    &d[0].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
        (
            "valid split without MFA",
            false,
            (Status::Unauthorized, "InvalidToken"),
            |new, b, d, s| {
                b.split_from = Some(d[0].device_id.clone());
                b.split_proof = Some(sign_split(
                    &d[0].signing_key,
                    &d[0].device_id,
                    &new.device_id,
                    &b.ed25519_key,
                    s[0],
                ));
            },
        ),
    ];

    let devices = [&old, &foreign, &unknown, &mallory];
    for (name, mfa, (expected_status, expected_type), build) in cases {
        // One session per case: the e2ee rate limit is per session
        let this = account
            .create_session(&harness.db, name.to_string())
            .await
            .unwrap();
        let sessions = [this.id.as_str(), other_session.id.as_str()];

        let new = TestDevice::new();
        let mut bundle = new.bundle(2);
        build(&new, &mut bundle, &devices, &sessions);

        let (status, body) = put_keys(&harness, &account.id, &this.token, mfa, &bundle).await;
        assert_eq!(status, expected_status, "{name}: {body}");
        assert_eq!(body["type"], expected_type, "{name}: {body}");

        assert!(
            harness
                .db
                .fetch_e2ee_identity(&user.id, &new.device_id)
                .await
                .is_err(),
            "{}: the new device was written",
            name
        );
        assert_eq!(
            harness
                .db
                .count_e2ee_one_time_keys(&user.id, &new.device_id)
                .await
                .unwrap(),
            0,
            "{name}: one-time keys were written"
        );
        assert_eq!(
            harness
                .db
                .fetch_e2ee_identity(&user.id, &old.device_id)
                .await
                .unwrap(),
            old_before,
            "{name}: the old device changed"
        );
        assert_eq!(
            harness
                .db
                .fetch_e2ee_identity(&user_b.id, &foreign.device_id)
                .await
                .unwrap(),
            foreign_before,
            "{name}: the other user's device changed"
        );
    }

    assert_eq!(
        harness
            .db
            .fetch_e2ee_identities(&user.id)
            .await
            .unwrap()
            .len(),
        1,
        "only the original device remains"
    );
}

/// D5: `split_from` / `split_proof` belong to a first publication only; on
/// a republish either one is refused and nothing is written
#[test]
fn split_fields_on_a_republish_are_refused() {
    crate::util::test::rt().block_on(split_fields_on_a_republish_are_refused_case())
}

async fn split_fields_on_a_republish_are_refused_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &session.token, 2).await;
    let other = publish_device(&harness, &account.id, &twin.token, 2).await;
    let device_before = harness
        .db
        .fetch_e2ee_identity(&user.id, &device.device_id)
        .await
        .unwrap();
    let other_before = harness
        .db
        .fetch_e2ee_identity(&user.id, &other.device_id)
        .await
        .unwrap();

    let proof = sign_split(
        &other.signing_key,
        &other.device_id,
        &device.device_id,
        &device.ed25519_key(),
        &session.id,
    );
    for (name, split_from, split_proof) in [
        ("both", Some(other.device_id.clone()), Some(proof.clone())),
        ("split_from only", Some(other.device_id.clone()), None),
        ("split_proof only", None, Some(proof.clone())),
    ] {
        let mut bundle = device.bundle(1);
        bundle.split_from = split_from;
        bundle.split_proof = split_proof;

        let (status, body) = put_keys(&harness, &account.id, &session.token, true, &bundle).await;
        assert_eq!(status, Status::BadRequest, "{name}: {body}");
        assert_eq!(body["type"], "InvalidOperation", "{name}: {body}");

        assert_eq!(
            harness
                .db
                .fetch_e2ee_identity(&user.id, &device.device_id)
                .await
                .unwrap(),
            device_before,
            "{name}: the device was rewritten"
        );
        assert_eq!(
            harness
                .db
                .count_e2ee_one_time_keys(&user.id, &device.device_id)
                .await
                .unwrap(),
            2,
            "{name}: one-time keys were added"
        );
        assert_eq!(
            harness
                .db
                .fetch_e2ee_identity(&user.id, &other.device_id)
                .await
                .unwrap(),
            other_before,
            "{name}: the named device changed"
        );
    }
}

/// D8: a device removed with `DELETE /e2ee/keys/{device}` cannot be
/// published again, from any session
#[test]
fn removed_device_cannot_be_published_again() {
    crate::util::test::rt().block_on(removed_device_cannot_be_published_again_case())
}

async fn removed_device_cannot_be_published_again_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &session.token, 2).await;
    let (status, body) =
        delete_device(&harness, &account.id, &session.token, &device.device_id).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(harness
        .db
        .is_e2ee_device_removed(&user.id, &device.device_id)
        .await
        .unwrap());

    for token in [&session.token, &twin.token] {
        let (status, body) = put_keys(&harness, &account.id, token, true, &device.bundle(2)).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "E2EEDeviceRemoved", "{body}");

        assert!(harness
            .db
            .fetch_e2ee_identity(&user.id, &device.device_id)
            .await
            .is_err());
        assert_eq!(
            harness
                .db
                .count_e2ee_one_time_keys(&user.id, &device.device_id)
                .await
                .unwrap(),
            0
        );
    }
}

/// D8 / §6.4: revocation by session delete (logout) does NOT tombstone, so
/// the same install logs in again and re-enrolls the same device id
#[test]
fn session_revocation_does_not_tombstone_the_device() {
    crate::util::test::rt().block_on(session_revocation_does_not_tombstone_the_device_case())
}

async fn session_revocation_does_not_tombstone_the_device_case() {
    let harness = TestHarness::new().await;
    let (account, _session, user) = harness.new_user().await;
    let laptop = account
        .create_session(&harness.db, "laptop".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &laptop.token, 2).await;
    laptop.delete(&harness.db).await.unwrap();
    assert!(
        harness
            .db
            .fetch_e2ee_identity(&user.id, &device.device_id)
            .await
            .is_err(),
        "the device died with its session"
    );
    assert!(!harness
        .db
        .is_e2ee_device_removed(&user.id, &device.device_id)
        .await
        .unwrap());

    let relogin = account
        .create_session(&harness.db, "laptop".to_string())
        .await
        .unwrap();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &relogin.token,
        true,
        &device.bundle(2),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let row = harness
        .db
        .fetch_e2ee_identity(&user.id, &device.device_id)
        .await
        .expect("re-enrolled");
    assert_eq!(row.last_session_id, relogin.id);
}

/// D7: the removal route reports the caller's devices left after its own
/// delete; another user's devices never count
#[test]
fn revoke_reports_the_devices_left() {
    crate::util::test::rt().block_on(revoke_reports_the_devices_left_case())
}

async fn revoke_reports_the_devices_left_case() {
    let harness = TestHarness::new().await;
    let (account, session, _user) = harness.new_user().await;
    let (account_b, session_b, _user_b) = harness.new_user().await;
    publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    // Each removed by the session it is bound to (addendum A1)
    let mut devices = vec![(
        session.token.clone(),
        publish_device(&harness, &account.id, &session.token, 1).await,
    )];
    for name in ["two", "three"] {
        let other = account
            .create_session(&harness.db, name.to_string())
            .await
            .unwrap();
        let device = publish_device(&harness, &account.id, &other.token, 1).await;
        devices.push((other.token, device));
    }

    for ((token, device), left) in devices.iter().zip([2u32, 1, 0]) {
        let (status, body) = delete_device(&harness, &account.id, token, &device.device_id).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body, serde_json::json!({ "remaining_devices": left }));
    }

    // Already gone: NotFound, as before
    let (status, _) =
        delete_device(&harness, &account.id, &session.token, &devices[2].1.device_id).await;
    assert_eq!(status, Status::NotFound);
}

/// D6: the OWN listing carries each device's current and previous fallback
/// key and its bound session's name (none when the row is bound to "" or to
/// a session that is not the user's); a peer's listing carries none of it
#[test]
fn own_listing_has_fallback_keys_and_session_name_peer_listing_does_not() {
    crate::util::test::rt()
        .block_on(own_listing_has_fallback_keys_and_session_name_peer_listing_does_not_case())
}

async fn own_listing_has_fallback_keys_and_session_name_peer_listing_does_not_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    make_dm_eligible(&harness, &user_a, &user_b).await;
    publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    let desktop = account_a
        .create_session(&harness.db, "Desktop".to_string())
        .await
        .unwrap();
    let device = publish_device(&harness, &account_a.id, &desktop.token, 1).await;

    // Rotate the fallback key, so the row has a previous one
    let mut bundle = device.bundle(0);
    bundle.fallback_key = device.signed_key(E2EE_SIGN_CONTEXT_FALLBACK, "fallback1");
    let (status, body) = put_keys(&harness, &account_a.id, &desktop.token, false, &bundle).await;
    assert_eq!(status, Status::Ok, "{body}");

    // Bound to "" (left by a split)
    let unbound = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    assert!(E2EEIdentity::unbind_session_if(
        &harness.db,
        &user_a.id,
        &unbound.device_id,
        &session_a.id
    )
    .await
    .unwrap());

    // Bound to a session id that is not one of A's
    let misbound = publish_device(&harness, &account_a.id, &session_a.token, 1).await;
    harness
        .db
        .update_e2ee_identity_session(
            &user_a.id,
            &misbound.device_id,
            &session_b.id,
            iso8601_timestamp::Timestamp::now_utc(),
        )
        .await
        .unwrap();

    let response = TestHarness::with_session(
        desktop.clone(),
        harness.client.get(format!("/e2ee/devices/{}", user_a.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let own: Vec<v0::E2EEDeviceInfo> = response.into_json().await.unwrap();
    assert_eq!(own.len(), 3);

    for entry in &own {
        let stored = harness
            .db
            .fetch_e2ee_identity(&user_a.id, &entry.device_id)
            .await
            .unwrap();
        let expected: v0::E2EESignedKey = stored.fallback_key.into();
        let expected_previous: Option<v0::E2EESignedKey> =
            stored.previous_fallback_key.map(Into::into);
        assert_eq!(
            entry.fallback_key.as_ref(),
            Some(&expected),
            "{}",
            entry.device_id
        );
        assert_eq!(
            entry.previous_fallback_key, expected_previous,
            "{}",
            entry.device_id
        );

        if entry.device_id == device.device_id {
            assert_eq!(entry.session_name.as_deref(), Some("Desktop"));
            assert_eq!(
                entry.fallback_key.as_ref().map(|key| key.key_id.as_str()),
                Some("fallback1")
            );
            assert_eq!(
                entry
                    .previous_fallback_key
                    .as_ref()
                    .map(|key| key.key_id.as_str()),
                Some("fallback0")
            );
        } else {
            assert_eq!(entry.session_name, None, "{}", entry.device_id);
        }
    }

    // The peer's view of A: identity fields only, nothing own-only
    let response = TestHarness::with_session(
        session_b.clone(),
        harness.client.get(format!("/e2ee/devices/{}", user_a.id)),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    let peer: serde_json::Value =
        serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
    let peer = peer.as_array().expect("an array");
    assert_eq!(peer.len(), 3);
    let identity_only: std::collections::BTreeSet<&str> = [
        "curve25519_key",
        "device_id",
        "ed25519_key",
        "protocol_version",
        "signature",
    ]
    .iter()
    .copied()
    .collect();
    for entry in peer {
        let keys: std::collections::BTreeSet<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, identity_only, "{entry}");
    }
}

// ========================================================================
// Device features
// ========================================================================

/// The features signature by `signer`, over values the caller picks.
/// Spelled out here, not taken from the model, so a drift in the server's
/// canonical string fails these tests
fn sign_features(
    signer: &SigningKey,
    protocol_version: i32,
    device_id: &str,
    ed25519_key: &str,
    features: u32,
) -> String {
    let payload = format!(
        "sloga:e2ee:features:v1\n{protocol_version}\n{device_id}\n{ed25519_key}\n{features}"
    );
    STANDARD_NO_PAD.encode(signer.sign(payload.as_bytes()).to_bytes())
}

impl TestDevice {
    /// A bundle advertising `features`, correctly signed
    fn features_bundle(&self, one_time_keys: usize, features: u32) -> v0::DataPublishE2EEKeys {
        let mut bundle = self.bundle(one_time_keys);
        bundle.features = features;
        bundle.features_signature = Some(sign_features(
            &self.signing_key,
            E2EE_PROTOCOL_VERSION,
            &self.device_id,
            &bundle.ed25519_key,
            features,
        ));
        bundle
    }
}

/// `PUT /e2ee/keys` with any JSON body (no MFA ticket): the status
async fn put_keys_raw(
    harness: &TestHarness,
    session_token: &str,
    body: &serde_json::Value,
) -> Status {
    harness
        .client
        .put("/e2ee/keys")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session_token.to_string()))
        .body(body.to_string())
        .dispatch()
        .await
        .status()
}

/// Bind the device to a new session of the account, as a device claim does.
/// The publish route allows 10 requests per window per session, so a test
/// that needs more moves on to a new one
async fn rebind(
    harness: &TestHarness,
    account: &revolt_database::Account,
    user: &User,
    device: &TestDevice,
) -> revolt_database::Session {
    let session = account
        .create_session(&harness.db, "rebind".to_string())
        .await
        .unwrap();
    harness
        .db
        .update_e2ee_identity_session(
            &user.id,
            &device.device_id,
            &session.id,
            iso8601_timestamp::Timestamp::now_utc(),
        )
        .await
        .unwrap();
    session
}

/// The one device entry of `user` as `session` gets it in the key bundle
/// and in the device listing, raw
async fn fetched_device(
    harness: &TestHarness,
    session: &revolt_database::Session,
    user: &User,
) -> Vec<serde_json::Value> {
    let mut entries = vec![];
    for (path, list) in [("keys", "/devices"), ("devices", "")] {
        let response = TestHarness::with_session(
            session.clone(),
            harness.client.get(format!("/e2ee/{path}/{}", user.id)),
        )
        .await;
        assert_eq!(response.status(), Status::Ok, "{path}");
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
        let devices = body.pointer(list).unwrap().as_array().unwrap();
        assert_eq!(devices.len(), 1, "{path}: {body}");
        entries.push(devices[0].clone());
    }
    entries
}

/// Features are stored as published (unknown bits included) and returned to
/// the owner and to peers, by both routes. A republish replaces them, and a
/// publish without the fields resets them, first or not
#[test]
fn features_round_trip_and_reset() {
    crate::util::test::rt().block_on(features_round_trip_and_reset_case())
}

async fn features_round_trip_and_reset_case() {
    let harness = TestHarness::new().await;
    let (account_a, session_a, user_a) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    make_dm_eligible(&harness, &user_a, &user_b).await;
    publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    let device = TestDevice::new();
    let mut first = true;
    // 2^31 and above do not fit an i32
    for features in [1, 3, 2, 0x8000_0000, u32::MAX] {
        let bundle = device.features_bundle(1, features);
        let (status, body) =
            put_keys(&harness, &account_a.id, &session_a.token, first, &bundle).await;
        assert_eq!(status, Status::Ok, "{features}: {body}");
        first = false;

        let stored = harness
            .db
            .fetch_e2ee_identity(&user_a.id, &device.device_id)
            .await
            .unwrap();
        assert_eq!(stored.features, features);
        assert_eq!(stored.features_signature, bundle.features_signature);
        stored.verify().expect("the stored row verifies");

        for session in [&session_a, &session_b] {
            for entry in fetched_device(&harness, session, &user_a).await {
                assert_eq!(entry["features"], serde_json::json!(features), "{entry}");
                assert_eq!(
                    entry["features_signature"].as_str(),
                    bundle.features_signature.as_deref(),
                    "{entry}"
                );
            }
        }
    }

    // Ways to publish none: the body of a client that has never heard of the
    // fields, an explicit 0, and 0 with a signature (valid or not)
    let mut without = serde_json::to_value(device.bundle(1)).unwrap();
    without.as_object_mut().unwrap().remove("features");
    assert!(without.get("features_signature").is_none());
    let zero = serde_json::to_value(device.bundle(1)).unwrap();
    assert_eq!(zero["features"], 0);
    let signed_zero = serde_json::to_value(device.features_bundle(1, 0)).unwrap();
    assert!(signed_zero["features_signature"].is_string());
    let mut garbage_zero = signed_zero.clone();
    garbage_zero["features_signature"] = "x".repeat(4096).into();

    let session_a = rebind(&harness, &account_a, &user_a, &device).await;
    for body in [without, zero, signed_zero, garbage_zero] {
        let (status, _) = put_keys(
            &harness,
            &account_a.id,
            &session_a.token,
            false,
            &device.features_bundle(1, 3),
        )
        .await;
        assert_eq!(status, Status::Ok);
        let set = harness
            .db
            .fetch_e2ee_identity(&user_a.id, &device.device_id)
            .await
            .unwrap();
        assert_eq!(set.features, 3);

        assert_eq!(
            put_keys_raw(&harness, &session_a.token, &body).await,
            Status::Ok,
            "{body}"
        );
        let reset = harness
            .db
            .fetch_e2ee_identity(&user_a.id, &device.device_id)
            .await
            .unwrap();
        assert_eq!(reset.features, 0, "{body}");
        assert_eq!(reset.features_signature, None, "{body}");

        for entry in fetched_device(&harness, &session_b, &user_a).await {
            assert!(entry.get("features").is_none(), "{}", entry);
            assert!(entry.get("features_signature").is_none(), "{}", entry);
        }
    }

    // The same device revoked, then published again without the fields
    let session_a = rebind(&harness, &account_a, &user_a, &device).await;
    let (status, _) = put_keys(
        &harness,
        &account_a.id,
        &session_a.token,
        false,
        &device.features_bundle(1, 3),
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(
        E2EEIdentity::revoke_device(&harness.db, &user_a.id, &device.device_id)
            .await
            .unwrap()
    );
    let (status, body) = put_keys(
        &harness,
        &account_a.id,
        &session_a.token,
        true,
        &device.bundle(1),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let stored = harness
        .db
        .fetch_e2ee_identity(&user_a.id, &device.device_id)
        .await
        .unwrap();
    assert_eq!(stored.features, 0);
    assert_eq!(stored.features_signature, None);
}

/// Every way a non-zero value (1) can come without proof by this device
fn unproven_features(device: &TestDevice) -> Vec<(&'static str, Option<String>)> {
    let other = TestDevice::new();
    let key = &device.signing_key;
    let id = device.device_id.as_str();
    let ed25519 = device.ed25519_key();
    let sign = |signer: &SigningKey, version: i32, id: &str, ed25519: &str, features: u32| {
        Some(sign_features(signer, version, id, ed25519, features))
    };
    let sign_raw =
        |payload: String| Some(STANDARD_NO_PAD.encode(key.sign(payload.as_bytes()).to_bytes()));
    let valid = sign_features(key, 1, id, &ed25519, 1);
    let valid_bytes = STANDARD_NO_PAD.decode(&valid).unwrap();

    vec![
        ("missing", None),
        ("empty", Some(String::new())),
        ("random", Some(STANDARD_NO_PAD.encode(random_bytes::<64>()))),
        ("not base64", Some("*".repeat(86))),
        ("padded", Some(format!("{valid}=="))),
        ("short", Some(STANDARD_NO_PAD.encode(&valid_bytes[..63]))),
        (
            "too long",
            Some("A".repeat(super::MAX_SIGNATURE_LENGTH + 1)),
        ),
        (
            "another signer",
            sign(&other.signing_key, 1, id, &ed25519, 1),
        ),
        (
            "another device id",
            sign(key, 1, &other.device_id, &ed25519, 1),
        ),
        ("another key", sign(key, 1, id, &other.ed25519_key(), 1)),
        ("another version", sign(key, 2, id, &ed25519, 1)),
        ("a smaller value", sign(key, 1, id, &ed25519, 0)),
        ("a larger value", sign(key, 1, id, &ed25519, 3)),
        ("a longer value", sign(key, 1, id, &ed25519, 11)),
        ("the identity signature", Some(device.bundle(0).signature)),
        ("no context", sign_raw(format!("1\n{id}\n{ed25519}\n1"))),
        (
            "a trailing newline",
            sign_raw(format!("sloga:e2ee:features:v1\n1\n{id}\n{ed25519}\n1\n")),
        ),
    ]
}

/// A first publication with any unproven value is refused: no row, no
/// one-time keys. The proven one is then accepted
#[test]
fn unproven_features_on_a_first_publication_store_nothing() {
    crate::util::test::rt().block_on(unproven_features_on_a_first_publication_store_nothing_case())
}

async fn unproven_features_on_a_first_publication_store_nothing_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = TestDevice::new();
    let id = device.device_id.as_str();

    // The publish route allows 10 requests per window per session
    for cases in unproven_features(&device).chunks(8) {
        let session = account
            .create_session(&harness.db, "features".to_string())
            .await
            .unwrap();
        for (name, signature) in cases {
            let mut bundle = device.bundle(2);
            bundle.features = 1;
            bundle.features_signature = signature.clone();
            let (status, body) =
                put_keys(&harness, &account.id, &session.token, true, &bundle).await;
            assert_eq!(status, Status::BadRequest, "{name}: {body}");
            assert_eq!(body["type"], "FailedValidation", "{name}: {body}");
            assert!(
                harness.db.fetch_e2ee_identity(&user.id, id).await.is_err(),
                "{}: a row was stored",
                name
            );
            let one_time_keys = harness.db.count_e2ee_one_time_keys(&user.id, id).await;
            assert_eq!(one_time_keys.unwrap(), 0, "{name}");
        }
    }

    let bundle = device.features_bundle(2, 1);
    let (status, body) = put_keys(&harness, &account.id, &session.token, true, &bundle).await;
    assert_eq!(status, Status::Ok, "{body}");
    let stored = harness.db.fetch_e2ee_identity(&user.id, id).await.unwrap();
    assert_eq!(stored.features, 1);
}

/// A republish with any unproven value is refused: the row (fallback key,
/// features and signature) and the one-time keys stay exactly as they were
#[test]
fn unproven_features_on_a_republish_change_nothing() {
    crate::util::test::rt().block_on(unproven_features_on_a_republish_change_nothing_case())
}

async fn unproven_features_on_a_republish_change_nothing_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = TestDevice::new();
    let id = device.device_id.as_str();
    let bundle = device.features_bundle(2, 1);
    let (status, body) = put_keys(&harness, &account.id, &session.token, true, &bundle).await;
    assert_eq!(status, Status::Ok, "{body}");

    for cases in unproven_features(&device).chunks(8) {
        let session = rebind(&harness, &account, &user, &device).await;
        let before = harness.db.fetch_e2ee_identity(&user.id, id).await.unwrap();
        assert_eq!(before.features, 1);

        for (name, signature) in cases {
            let mut bundle = device.bundle(0);
            bundle.fallback_key = device.signed_key(E2EE_SIGN_CONTEXT_FALLBACK, "fallback1");
            bundle.one_time_keys = vec![device.signed_key(E2EE_SIGN_CONTEXT_ONE_TIME, "late")];
            bundle.replace_one_time_keys = true;
            bundle.features = 1;
            bundle.features_signature = signature.clone();
            let (status, body) =
                put_keys(&harness, &account.id, &session.token, false, &bundle).await;
            assert_eq!(status, Status::BadRequest, "{name}: {body}");
            assert_eq!(body["type"], "FailedValidation", "{name}: {body}");
            let after = harness.db.fetch_e2ee_identity(&user.id, id).await.unwrap();
            assert_eq!(after, before, "{name}");
            let one_time_keys = harness.db.count_e2ee_one_time_keys(&user.id, id).await;
            assert_eq!(one_time_keys.unwrap(), 2, "{name}");
        }
    }
}

/// A validly signed features value changes nothing about who may republish:
/// an unbound session is refused, and so is another identity key under the
/// same device id. Neither stores anything
#[test]
fn features_need_the_bound_session_and_the_bound_key() {
    crate::util::test::rt().block_on(features_need_the_bound_session_and_the_bound_key_case())
}

async fn features_need_the_bound_session_and_the_bound_key_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let device = TestDevice::new();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &session.token,
        true,
        &device.features_bundle(2, 1),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let before = harness
        .db
        .fetch_e2ee_identity(&user.id, &device.device_id)
        .await
        .unwrap();

    let web = account
        .create_session(&harness.db, "web".to_string())
        .await
        .unwrap();
    for bundle in [device.features_bundle(1, 3), device.bundle(1)] {
        let (status, body) = put_keys(&harness, &account.id, &web.token, true, &bundle).await;
        assert_eq!(status, Status::Unauthorized, "{body}");
    }

    let mut impostor = TestDevice::new();
    impostor.device_id = device.device_id.clone();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &session.token,
        true,
        &impostor.features_bundle(1, 3),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");

    let after = harness
        .db
        .fetch_e2ee_identity(&user.id, &device.device_id)
        .await
        .unwrap();
    assert_eq!(after, before);
}

/// D5: `GET /` advertises split support, so a client offers the split only
/// to a server that unbinds instead of sweeping the shared device
#[test]
fn root_advertises_split_support() {
    crate::util::test::rt().block_on(root_advertises_split_support_case())
}

async fn root_advertises_split_support_case() {
    let harness = TestHarness::new().await;
    let response = harness.client.get("/").dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value =
        serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
    // `features.e2ee.only` has its own test in `root.rs`
    assert_eq!(body["features"]["e2ee"]["split_from"], serde_json::json!(true));
}

/// D4 + D5 (audit MAJOR-1): the split publication deletes the old device's
/// live-claim lock when THIS session holds it, so the splitting session's
/// acknowledgement gate falls back to the old row's binding, `""`, and is
/// refused. A lock another session holds is left alone. Over the Redis the
/// harness uses; the gate is the one bonfire applies
/// (`e2ee_claim_lock::session_may_act`)
#[test]
fn split_releases_the_old_devices_claim_lock() {
    crate::util::test::rt().block_on(split_releases_the_old_devices_claim_lock_case())
}

async fn split_releases_the_old_devices_claim_lock_case() {
    use revolt_database::e2ee_claim_lock::{
        acquire, holder, lock_key, lock_value, session_may_act, Acquire,
    };

    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();
    let third = account
        .create_session(&harness.db, "third".to_string())
        .await
        .unwrap();
    let ttl = std::time::Duration::from_secs(60);

    let old = publish_device(&harness, &account.id, &session.token, 2).await;
    let theirs = publish_device(&harness, &account.id, &twin.token, 2).await;
    let old_key = lock_key(&user.id, &old.device_id);
    let their_key = lock_key(&user.id, &theirs.device_id);
    for (key, session_id) in [(&old_key, &session.id), (&their_key, &twin.id)] {
        assert_eq!(
            acquire(key, &lock_value(session_id, "c1"), session_id, ttl)
                .await
                .expect("redis"),
            Acquire::Acquired
        );
    }

    let binding = |device_id: String| {
        let db = harness.db.clone();
        let user_id = user.id.clone();
        async move {
            db.fetch_e2ee_identity(&user_id, &device_id)
                .await
                .ok()
                .map(|row| row.last_session_id)
        }
    };
    assert!(
        session_may_act(holder(&old_key).await, &session.id, binding(old.device_id.clone())).await,
        "the claiming session may ack before the split"
    );

    let new = TestDevice::new();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &session.token,
        true,
        &new.split_bundle(&old, &session.id),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    assert_eq!(
        holder(&old_key).await.expect("redis"),
        None,
        "the split left the old device's lock"
    );
    assert_eq!(binding(old.device_id.clone()).await.as_deref(), Some(""));
    assert!(
        !session_may_act(holder(&old_key).await, &session.id, binding(old.device_id.clone())).await,
        "the splitting session may still ack for the old device"
    );

    // A split by another session from a device the twin holds: the twin's
    // lock and binding stay
    let other_new = TestDevice::new();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &third.token,
        true,
        &other_new.split_bundle(&theirs, &third.id),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        holder(&their_key).await.expect("redis"),
        Some(lock_value(&twin.id, "c1"))
    );
    assert_eq!(
        binding(theirs.device_id.clone()).await.as_deref(),
        Some(twin.id.as_str())
    );
}

/// D5 (audit MINOR-5): `split_from` reaches the account's own devices only;
/// a DM peer gets the same device-added event without it
#[test]
fn split_from_reaches_the_private_topic_only() {
    crate::util::test::rt().block_on(split_from_reaches_the_private_topic_only_case())
}

async fn split_from_reaches_the_private_topic_only_case() {
    use revolt_database::{events::client::EventV1, Channel};

    let mut harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let (_, _, peer) = harness.new_user().await;
    let dm_id = ulid::Ulid::new().to_string();
    harness
        .db
        .insert_channel(&Channel::DirectMessage {
            id: dm_id.clone(),
            active: true,
            recipients: vec![user.id.clone(), peer.id.clone()],
            last_message_id: None,
        })
        .await
        .unwrap();

    let old = publish_device(&harness, &account.id, &session.token, 2).await;
    let new = TestDevice::new();
    let (status, body) = put_keys(
        &harness,
        &account.id,
        &session.token,
        true,
        &new.split_bundle(&old, &session.id),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let is_new = |event: &EventV1| {
        matches!(
            event,
            EventV1::E2EEDeviceCreate { device_id, .. } if device_id == &new.device_id
        )
    };
    for (topic, expected) in [
        (format!("{}!", user.id), Some(old.device_id.clone())),
        (dm_id.clone(), None),
    ] {
        match harness.wait_for_event(&topic, is_new).await {
            EventV1::E2EEDeviceCreate {
                user_id,
                split_from,
                ..
            } => {
                assert_eq!(user_id, user.id, "{topic}");
                assert_eq!(split_from, expected, "{topic}");
            }
            other => panic!("{}: {:?}", topic, other),
        }
    }
}

/// D5 (audit MINOR-1): a split publication runs proof, tombstone check,
/// unbind (+ lock release), insert, broadcast, sweep, in that order, and
/// the sweep spares `split_from` explicitly
#[test]
fn split_publication_runs_in_the_pinned_order() {
    use crate::util::test::{statement_at, without_comments, without_whitespace};

    let code = without_whitespace(&without_comments(include_str!("publish_keys.rs")));
    let at = |needle: &str| {
        assert_eq!(code.matches(needle).count(), 1, "`{}` must appear once", needle);
        code.find(needle).unwrap()
    };

    let order = [
        at("old.verify_split_proof("),
        at(".is_e2ee_device_removed(&user.id,&identity.device_id)"),
        statement_at(
            &code,
            "E2EEIdentity::unbind_session_if(db,&user.id,old_device_id,&session.id).await?;",
        ),
        at("e2ee_claim_lock::release_held_by_session(&key,&session.id)"),
        statement_at(&code, "db.insert_e2ee_identity(&identity).await?;"),
        at("E2EEIdentity::broadcast_device_change("),
        at("E2EEIdentity::revoke_same_session_predecessors(db,&user.id,&session.id,&identity.device_id,split_from.as_deref(),)"),
    ];
    for pair in order.windows(2) {
        assert!(pair[0] < pair[1], "out of order: {:?}", order);
    }
}

/// D8 (audit MINOR-3) + addendum A1: the removal route checks the device
/// is one of the caller's, then decides who may remove it (a refusal
/// returns before any write but the flag), then writes the tombstone BEFORE
/// it deletes anything, and fails on a failed write
#[test]
fn removal_writes_the_tombstone_before_the_delete() {
    use crate::util::test::{statement_at, without_comments, without_whitespace};

    let code = without_whitespace(&without_comments(include_str!("revoke_device.rs")));
    let helper = code.find("asyncfnmay_revoke(").expect("the decision helper");
    let reassert = code
        .find("asyncfnreassert_e2ee_enabled(")
        .expect("the flag helper");
    assert!(helper < reassert, "the decision helper comes before the flag helper");

    // Every call in a helper whose name starts with a write verb
    let writes = |body: &str| -> Vec<String> {
        const VERBS: [&str; 12] = [
            "upsert", "insert", "update", "delete", "revoke", "save", "set", "remove", "release",
            "acquire", "unbind", "replace",
        ];
        body.match_indices('(')
            .filter_map(|(at, _)| {
                let start = body[..at]
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map_or(0, |end| end + 1);
                let name = &body[start..at];
                VERBS
                    .iter()
                    .any(|verb| name == *verb || name.starts_with(&format!("{verb}_")))
                    .then(|| name.to_string())
            })
            .collect()
    };

    // The decision reads only (the extraction does see its reads)
    let decide = &code[helper..reassert];
    for read in ["read_for_revoke(", "fetch_e2ee_identities(", "fetch_session(", "decide_revoke("] {
        assert!(decide.contains(read), "the decision helper lost `{}`", read);
    }
    assert_eq!(writes(decide), Vec::<String>::new(), "the decision helper writes");

    // The refusal's flag helper writes exactly one thing: the user's flag
    let flag = &code[reassert..];
    assert_eq!(writes(flag), vec!["update".to_string()], "the flag helper's writes");
    assert_eq!(flag.matches("user.update(db,partial,vec![]).await").count(), 1);

    // The route body only, not the helpers after it
    let code = code[..helper].to_string();
    let exists = code
        .find("lettarget=db.fetch_e2ee_identity(&user.id,&device_id).await?;")
        .expect("existence is checked");
    let decision = code
        .find("if!may_revoke(db,&user.id,&session.id,&target).await?{")
        .expect("the decision");
    let refusal = statement_at(&code, "returnErr(create_error!(E2EEDeviceHeldElsewhere));");
    let refusal_body = &code[decision..refusal];
    for write in ["upsert_", "revoke_device(", "delete_", "insert_"] {
        assert!(
            !refusal_body.contains(write),
            "the refusal path writes `{}`: {}",
            write, refusal_body
        );
    }
    assert!(refusal_body.contains("reassert_e2ee_enabled(db,&mutuser).await;"));
    let tombstone = code
        .find("db.upsert_e2ee_removed_device(")
        .expect("the tombstone");
    let written = code[tombstone..]
        .find(".await?;")
        .map(|end| tombstone + end)
        .expect("a failed tombstone write fails the route");
    let delete = code
        .find("E2EEIdentity::revoke_device(db,&user.id,&device_id).await?")
        .expect("the delete");

    assert_eq!(code.matches("E2EEIdentity::revoke_device(").count(), 1, "{}", code);
    assert_eq!(code.matches("may_revoke(").count(), 1, "{}", code);
    assert!(exists < decision, "existence is checked first");
    assert!(decision < refusal, "the decision comes before the refusal");
    assert!(refusal < tombstone, "the decision comes before the tombstone");
    assert!(written < delete, "the tombstone is written before the delete");
}

/// D8: removing an id that is none of the caller's devices is NotFound and
/// leaves no tombstone behind
#[test]
fn removal_of_an_unknown_device_writes_no_tombstone() {
    crate::util::test::rt().block_on(removal_of_an_unknown_device_writes_no_tombstone_case())
}

async fn removal_of_an_unknown_device_writes_no_tombstone_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let (account_b, session_b, user_b) = harness.new_user().await;
    publish_device(&harness, &account.id, &session.token, 1).await;
    let foreign = publish_device(&harness, &account_b.id, &session_b.token, 1).await;

    for device_id in [TestDevice::new().device_id, foreign.device_id.clone()] {
        let (status, body) =
            delete_device(&harness, &account.id, &session.token, &device_id).await;
        assert_eq!(status, Status::NotFound, "{body}");
        assert!(!harness
            .db
            .is_e2ee_device_removed(&user.id, &device_id)
            .await
            .unwrap());
    }
    assert!(!harness
        .db
        .is_e2ee_device_removed(&user_b.id, &foreign.device_id)
        .await
        .unwrap());
    assert!(harness
        .db
        .fetch_e2ee_identity(&user_b.id, &foreign.device_id)
        .await
        .is_ok());
}

// ========================================================================
// Who may remove a device (multi-device addendum A1). Locks are taken in
// the Redis the harness uses, as bonfire takes them on an accepted claim
// ========================================================================

/// Take `device_id`'s live-claim lock for `session_id`
async fn hold_claim_lock(user_id: &str, device_id: &str, session_id: &str) {
    use revolt_database::e2ee_claim_lock::{acquire, lock_key, lock_value, Acquire};

    assert_eq!(
        acquire(
            &lock_key(user_id, device_id),
            &lock_value(session_id, "c1"),
            session_id,
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("redis"),
        Acquire::Acquired
    );
}

/// Set the device row's `last_session_id`, as a proven claim does
async fn bind_device(harness: &TestHarness, user_id: &str, device_id: &str, session_id: &str) {
    harness
        .db
        .update_e2ee_identity_session(
            user_id,
            device_id,
            session_id,
            revolt_database::iso8601_timestamp::Timestamp::now_utc(),
        )
        .await
        .expect("bind");
}

/// The removal was refused as `E2EEDeviceHeldElsewhere` and removed nothing
async fn assert_removal_refused(
    harness: &TestHarness,
    user_id: &str,
    device_id: &str,
    (status, body): (Status, serde_json::Value),
    case: &str,
) {
    assert_eq!(status, Status::Forbidden, "{case}: {body}");
    assert_eq!(body["type"], "E2EEDeviceHeldElsewhere", "{case}: {body}");
    assert!(
        harness.db.fetch_e2ee_identity(user_id, device_id).await.is_ok(),
        "{}: the identity row was removed",
        case
    );
    assert_eq!(
        harness
            .db
            .count_e2ee_one_time_keys(user_id, device_id)
            .await
            .unwrap(),
        1,
        "{case}: one-time keys were removed"
    );
    assert!(
        !harness
            .db
            .is_e2ee_device_removed(user_id, device_id)
            .await
            .unwrap(),
        "{}: a refused removal left a tombstone",
        case
    );
}

/// The removal went through: row gone, tombstone written
async fn assert_removal_allowed(
    harness: &TestHarness,
    user_id: &str,
    device_id: &str,
    (status, body): (Status, serde_json::Value),
    case: &str,
) {
    assert_eq!(status, Status::Ok, "{case}: {body}");
    assert!(
        harness.db.fetch_e2ee_identity(user_id, device_id).await.is_err(),
        "{}: the identity row is still there",
        case
    );
    assert!(
        harness
            .db
            .is_e2ee_device_removed(user_id, device_id)
            .await
            .unwrap(),
        "{}: no tombstone",
        case
    );
}

/// A1 rule 1 + 4: a session other than the lock's holder, wiped or not, and
/// whatever the row says, is refused while another session holds the lock.
/// Nothing is removed and the account flag the caller cleared just before
/// is set again
#[test]
fn removal_by_a_twin_while_the_lock_is_held_elsewhere_is_refused() {
    crate::util::test::rt()
        .block_on(removal_by_a_twin_while_the_lock_is_held_elsewhere_is_refused_case())
}

async fn removal_by_a_twin_while_the_lock_is_held_elsewhere_is_refused_case() {
    let harness = TestHarness::new().await;
    let (account, holder, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &holder.token, 1).await;
    hold_claim_lock(&user.id, &device.device_id, &holder.id).await;

    // The twin cleared the account flag just before its removal call
    harness
        .db
        .update_user(
            &user.id,
            &revolt_database::PartialUser {
                e2ee_enabled: Some(false),
                ..Default::default()
            },
            vec![],
        )
        .await
        .unwrap();
    assert!(!harness.db.fetch_user(&user.id).await.unwrap().e2ee_enabled);

    let refused = delete_device(&harness, &account.id, &twin.token, &device.device_id).await;
    assert_removal_refused(&harness, &user.id, &device.device_id, refused, "unbound twin").await;
    assert!(
        harness.db.fetch_user(&user.id).await.unwrap().e2ee_enabled,
        "the refusal did not re-assert e2ee_enabled"
    );

    // The lock decides over the row: still refused with the row naming the twin
    bind_device(&harness, &user.id, &device.device_id, &twin.id).await;
    let refused = delete_device(&harness, &account.id, &twin.token, &device.device_id).await;
    assert_removal_refused(&harness, &user.id, &device.device_id, refused, "bound twin").await;
}

/// A1 rule 1(b): a twin retrying after the holder's lock lapsed (lock
/// absent) is refused while the row is bound to the holder's live session
#[test]
fn removal_by_a_twin_after_the_lock_lapsed_is_refused() {
    crate::util::test::rt().block_on(removal_by_a_twin_after_the_lock_lapsed_is_refused_case())
}

async fn removal_by_a_twin_after_the_lock_lapsed_is_refused_case() {
    let harness = TestHarness::new().await;
    let (account, holder, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &holder.token, 1).await;
    let refused = delete_device(&harness, &account.id, &twin.token, &device.device_id).await;
    assert_removal_refused(&harness, &user.id, &device.device_id, refused, "lapsed").await;
    assert_eq!(
        harness
            .db
            .fetch_e2ee_identity(&user.id, &device.device_id)
            .await
            .unwrap()
            .last_session_id,
        holder.id
    );
}

/// A1 rule 1(a): a row bound to the caller (an orphan split row, an
/// unswept predecessor) is no proof of another device; only a live lock
/// on one is
#[test]
fn removal_by_a_session_with_only_an_orphan_row_is_refused() {
    crate::util::test::rt().block_on(removal_by_a_session_with_only_an_orphan_row_is_refused_case())
}

async fn removal_by_a_session_with_only_an_orphan_row_is_refused_case() {
    let harness = TestHarness::new().await;
    let (account, holder, user) = harness.new_user().await;
    let twin = account
        .create_session(&harness.db, "twin".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &holder.token, 1).await;
    let orphan = publish_device(&harness, &account.id, &twin.token, 1).await;
    assert_eq!(
        harness
            .db
            .fetch_e2ee_identity(&user.id, &orphan.device_id)
            .await
            .unwrap()
            .last_session_id,
        twin.id
    );

    let refused = delete_device(&harness, &account.id, &twin.token, &device.device_id).await;
    assert_removal_refused(&harness, &user.id, &device.device_id, refused, "lock absent").await;

    hold_claim_lock(&user.id, &device.device_id, &holder.id).await;
    let refused = delete_device(&harness, &account.id, &twin.token, &device.device_id).await;
    assert_removal_refused(&harness, &user.id, &device.device_id, refused, "lock held").await;
}

/// A1 rule 1: the lock's holder removes its own device, whatever the row
/// names
#[test]
fn removal_by_the_lock_holder_is_allowed() {
    crate::util::test::rt().block_on(removal_by_the_lock_holder_is_allowed_case())
}

async fn removal_by_the_lock_holder_is_allowed_case() {
    let harness = TestHarness::new().await;
    let (account, holder, user) = harness.new_user().await;
    let other = account
        .create_session(&harness.db, "other".to_string())
        .await
        .unwrap();

    let device = publish_device(&harness, &account.id, &holder.token, 1).await;
    hold_claim_lock(&user.id, &device.device_id, &holder.id).await;
    bind_device(&harness, &user.id, &device.device_id, &other.id).await;

    let allowed = delete_device(&harness, &account.id, &holder.token, &device.device_id).await;
    assert_removal_allowed(&harness, &user.id, &device.device_id, allowed, "holder").await;
}

/// A1 rule 1(a), plan D7: a session live on another of the account's
/// devices removes a device another session holds, or one with no lock
#[test]
fn removal_from_another_live_device_is_allowed() {
    crate::util::test::rt().block_on(removal_from_another_live_device_is_allowed_case())
}

async fn removal_from_another_live_device_is_allowed_case() {
    let harness = TestHarness::new().await;
    let (account, phone, user) = harness.new_user().await;
    let laptop = account
        .create_session(&harness.db, "laptop".to_string())
        .await
        .unwrap();

    let ours = publish_device(&harness, &account.id, &laptop.token, 1).await;
    hold_claim_lock(&user.id, &ours.device_id, &laptop.id).await;

    let held = publish_device(&harness, &account.id, &phone.token, 1).await;
    hold_claim_lock(&user.id, &held.device_id, &phone.id).await;
    let allowed = delete_device(&harness, &account.id, &laptop.token, &held.device_id).await;
    assert_removal_allowed(&harness, &user.id, &held.device_id, allowed, "held").await;

    let offline = publish_device(&harness, &account.id, &phone.token, 1).await;
    let allowed = delete_device(&harness, &account.id, &laptop.token, &offline.device_id).await;
    assert_removal_allowed(&harness, &user.id, &offline.device_id, allowed, "offline").await;

    // Once its own device is removed, the lock left on it proves nothing
    let remote = publish_device(&harness, &account.id, &phone.token, 1).await;
    let allowed = delete_device(&harness, &account.id, &laptop.token, &ours.device_id).await;
    assert_removal_allowed(&harness, &user.id, &ours.device_id, allowed, "own").await;
    let refused = delete_device(&harness, &account.id, &laptop.token, &remote.device_id).await;
    assert_removal_refused(&harness, &user.id, &remote.device_id, refused, "stale lock").await;
}

/// A1 rule 1(b): an offline device (no lock) is removed by the session it
/// is bound to, or by anyone once its binding is dead
#[test]
fn removal_of_an_offline_device_bound_to_the_caller_or_dead_is_allowed() {
    crate::util::test::rt()
        .block_on(removal_of_an_offline_device_bound_to_the_caller_or_dead_is_allowed_case())
}

async fn removal_of_an_offline_device_bound_to_the_caller_or_dead_is_allowed_case() {
    let harness = TestHarness::new().await;
    let (account, session, user) = harness.new_user().await;
    let other = account
        .create_session(&harness.db, "other".to_string())
        .await
        .unwrap();

    let own = publish_device(&harness, &account.id, &session.token, 1).await;
    let allowed = delete_device(&harness, &account.id, &session.token, &own.device_id).await;
    assert_removal_allowed(&harness, &user.id, &own.device_id, allowed, "bound").await;

    for (case, binding) in [
        ("unbound", String::new()),
        ("gone", ulid::Ulid::new().to_string()),
    ] {
        let device = publish_device(&harness, &account.id, &other.token, 1).await;
        bind_device(&harness, &user.id, &device.device_id, &binding).await;
        let allowed =
            delete_device(&harness, &account.id, &session.token, &device.device_id).await;
        assert_removal_allowed(&harness, &user.id, &device.device_id, allowed, case).await;
    }
}

/// Encrypted-only chats, `PUT /e2ee/only`. A case that changes a config
/// switch is its own `#[test]`: `overwrite_config` runs once per process
/// (nextest)
mod e2ee_only_tests {
    use std::future::Future;
    use std::path::Path;

    use revolt_database::{
        events::client::EventV1, Bot, E2EEIdentity, MFATicket, PartialUser, Session, User,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::{json, Value};

    use super::mfa_ticket;
    use crate::routes::e2ee_only_scan_tests::{is_test_only, without_test_modules};
    use crate::util::test::{rt, without_comments, without_whitespace, EncryptedUser, TestHarness};

    /// Run `case` with the setting available on this node
    fn with_only_available(case: impl Future<Output = ()>) {
        rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee.only_available = true;
            })
            .await;
            Box::pin(case).await
        })
    }

    /// The test node's own switches: E2EE on, the setting not available
    async fn assert_node_defaults() {
        let config = revolt_config::config().await;
        assert!(config.features.e2ee_enabled, "the test node has E2EE on");
        assert!(
            !config.features.e2ee.only_available,
            "run without [features.e2ee] only_available = true"
        );
    }

    /// `PUT /e2ee/only` from `session`, with `ticket` as the MFA ticket when
    /// there is one. The status and the JSON body (`Null` when there is none)
    async fn put_only(
        harness: &TestHarness,
        session: &Session,
        ticket: Option<String>,
        enabled: bool,
    ) -> (Status, Value) {
        let mut request = harness
            .client
            .put("/e2ee/only")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.clone()))
            .body(json!({ "enabled": enabled }).to_string());
        if let Some(ticket) = ticket {
            request = request.header(Header::new("X-MFA-Ticket", ticket));
        }

        let response = request.dispatch().await;
        let status = response.status();
        let body = response
            .into_string()
            .await
            .and_then(|body| serde_json::from_str(&body).ok())
            .unwrap_or(Value::Null);
        (status, body)
    }

    /// [`put_only`] with a fresh validated ticket of `account_id`
    async fn put_only_ticketed(
        harness: &TestHarness,
        account_id: &str,
        session: &Session,
        enabled: bool,
    ) -> (Status, Value) {
        let ticket = mfa_ticket(harness, account_id).await;
        put_only(harness, session, Some(ticket), enabled).await
    }

    async fn stored_flag(harness: &TestHarness, user_id: &str) -> bool {
        harness
            .db
            .fetch_user(user_id)
            .await
            .expect("`User`")
            .e2ee_only
    }

    /// Set the flag directly, the way a test of another route does
    async fn mark_encrypted_only(harness: &TestHarness, user: &mut User) {
        user.update(
            &harness.db,
            PartialUser {
                e2ee_only: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the account is Encrypted-only");
    }

    #[track_caller]
    fn assert_set(answer: &(Status, Value), enabled: bool, case: &str) {
        assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
        assert_eq!(answer.1, json!({ "e2ee_only": enabled }), "{}", case);
    }

    #[track_caller]
    fn assert_refused(answer: &(Status, Value), status: Status, error: &str, case: &str) {
        assert_eq!(answer.0, status, "{}: {}", case, answer.1);
        assert_eq!(answer.1["type"], error, "{}: {}", case, answer.1);
    }

    /// The UserUpdate about `user_id` that carries `e2ee_only: value`,
    /// serialized as the account's contacts receive it
    async fn only_update(harness: &mut TestHarness, user_id: &str, value: bool) -> Value {
        let event = harness
            .wait_for_event(user_id, |event| match event {
                EventV1::UserUpdate { id, data, .. } => {
                    id == user_id && data.e2ee_only == Some(value)
                }
                _ => false,
            })
            .await;
        serde_json::to_value(&event).expect("the event serializes")
    }

    #[test]
    fn encrypted_user_fixture_is_device_bound_and_flagged() {
        rt().block_on(encrypted_user_fixture_is_device_bound_and_flagged_case())
    }

    /// The shared fixture: encryption on, one device bound to the session,
    /// and the flag only when asked for
    async fn encrypted_user_fixture_is_device_bound_and_flagged_case() {
        let harness = TestHarness::new().await;
        for e2ee_only in [false, true] {
            let fixture = harness.new_encrypted_user(e2ee_only).await;
            let stored = harness
                .db
                .fetch_user(&fixture.user.id)
                .await
                .expect("`User`");
            assert!(stored.e2ee_enabled, "e2ee_only {}", e2ee_only);
            assert_eq!(stored.e2ee_only, e2ee_only);
            assert_eq!(fixture.user.e2ee_only, e2ee_only);
            assert_eq!(fixture.account.id, fixture.user.id);
            assert_eq!(fixture.device.user_id, fixture.user.id);

            E2EEIdentity::require_device_bound_session(
                &harness.db,
                &fixture.user.id,
                &fixture.session.id,
            )
            .await
            .expect("a device-bound session");
            let devices = harness
                .db
                .fetch_e2ee_identities(&fixture.user.id)
                .await
                .expect("the account's devices");
            assert_eq!(devices.len(), 1, "e2ee_only {}", e2ee_only);
        }
    }

    #[test]
    fn only_turns_on_and_off_and_repeats_are_harmless() {
        with_only_available(only_turns_on_and_off_and_repeats_are_harmless_case())
    }

    /// On from the device's session, on again, off, off again: each answers
    /// and stores the asked value and consumes its ticket. Each change
    /// reaches the account's topic with an explicit `true` or `false`
    async fn only_turns_on_and_off_and_repeats_are_harmless_case() {
        let mut harness = TestHarness::new().await;
        let EncryptedUser {
            account,
            session,
            user,
            ..
        } = harness.new_encrypted_user(false).await;
        assert!(!user.e2ee_only);

        for (enabled, case) in [
            (true, "on"),
            (true, "on again"),
            (false, "off"),
            (false, "off again"),
        ] {
            let ticket = mfa_ticket(&harness, &account.id).await;
            let answer = put_only(&harness, &session, Some(ticket.clone()), enabled).await;
            assert_set(&answer, enabled, case);
            assert_eq!(stored_flag(&harness, &user.id).await, enabled, "{}", case);
            assert!(
                harness.db.fetch_ticket_by_token(&ticket).await.is_err(),
                "{}: the ticket was not consumed",
                case
            );
        }

        let on = only_update(&mut harness, &user.id, true).await;
        assert_eq!(on["type"], "UserUpdate", "{}", on);
        assert_eq!(on["data"]["e2ee_only"], json!(true), "{}", on);
        let off = only_update(&mut harness, &user.id, false).await;
        assert_eq!(off["data"]["e2ee_only"], json!(false), "{}", off);
    }

    #[test]
    fn only_on_is_refused_while_unavailable() {
        rt().block_on(only_on_is_refused_while_unavailable_case())
    }

    /// The node default: an account that is otherwise ready cannot turn it
    /// on. The guard consumed the ticket before the route ran
    async fn only_on_is_refused_while_unavailable_case() {
        assert_node_defaults().await;
        let harness = TestHarness::new().await;
        let fixture = harness.new_encrypted_user(false).await;

        let ticket = mfa_ticket(&harness, &fixture.account.id).await;
        let answer = put_only(&harness, &fixture.session, Some(ticket.clone()), true).await;
        assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "unavailable");
        assert_eq!(answer.1["feature"], "e2ee_only", "{}", answer.1);
        assert!(!stored_flag(&harness, &fixture.user.id).await);
        assert!(harness.db.fetch_ticket_by_token(&ticket).await.is_err());
    }

    #[test]
    fn only_with_e2ee_off_refuses_on_and_allows_off() {
        rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
                settings.features.e2ee.only_available = true;
            })
            .await;
            Box::pin(only_with_e2ee_off_refuses_on_and_allows_off_case()).await
        })
    }

    /// With E2EE off on the node, turning it on is refused even with the
    /// setting available, and turning it off still works
    async fn only_with_e2ee_off_refuses_on_and_allows_off_case() {
        let harness = TestHarness::new().await;

        let plain = harness.new_encrypted_user(false).await;
        let answer = put_only_ticketed(&harness, &plain.account.id, &plain.session, true).await;
        assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "on");
        assert_eq!(answer.1["feature"], "e2ee", "{}", answer.1);
        assert!(!stored_flag(&harness, &plain.user.id).await);

        let flagged = harness.new_encrypted_user(true).await;
        let answer =
            put_only_ticketed(&harness, &flagged.account.id, &flagged.session, false).await;
        assert_set(&answer, false, "off");
        assert!(!stored_flag(&harness, &flagged.user.id).await);
    }

    #[test]
    fn only_on_needs_a_device_bound_session() {
        with_only_available(only_on_needs_a_device_bound_session_case())
    }

    /// Turning it on is refused from a session no published device is bound
    /// to (another session of the same account, or an account with no device
    /// at all) with `EncryptionRequired` naming the sender, as group creation
    /// does, never with a status a client reads as a dead session. Allowed
    /// from the device's own session
    async fn only_on_needs_a_device_bound_session_case() {
        let harness = TestHarness::new().await;
        let fixture = harness.new_encrypted_user(false).await;
        let deviceless = fixture
            .account
            .create_session(&harness.db, String::new())
            .await
            .expect("a second `Session`");
        let (bare_account, bare_session, bare_user) = harness.new_user().await;

        for (account_id, session, user_id, case) in [
            (
                &fixture.account.id,
                &deviceless,
                &fixture.user.id,
                "another session",
            ),
            (&bare_account.id, &bare_session, &bare_user.id, "no device"),
        ] {
            let answer = put_only_ticketed(&harness, account_id, session, true).await;
            assert_refused(&answer, Status::Forbidden, "EncryptionRequired", case);
            assert_eq!(answer.1["side"], "sender", "{}: {}", case, answer.1);
            assert!(!stored_flag(&harness, user_id).await, "{}", case);

            // The session itself still works
            let (status, _) = put_only_ticketed(&harness, account_id, session, false).await;
            assert_eq!(status, Status::Ok, "{}: turning off", case);
        }

        let answer =
            put_only_ticketed(&harness, &fixture.account.id, &fixture.session, true).await;
        assert_set(&answer, true, "the device's session");
        assert!(stored_flag(&harness, &fixture.user.id).await);
    }

    #[test]
    fn only_off_works_from_any_session_while_unavailable() {
        rt().block_on(only_off_works_from_any_session_while_unavailable_case())
    }

    /// Turning it off needs the ticket only: from a session with no device,
    /// and on an account with no device at all, while the setting is not
    /// available. The account's topic gets an explicit `false`, which a
    /// missing key could not stand for
    async fn only_off_works_from_any_session_while_unavailable_case() {
        assert_node_defaults().await;
        let mut harness = TestHarness::new().await;

        let fixture = harness.new_encrypted_user(true).await;
        let deviceless = fixture
            .account
            .create_session(&harness.db, String::new())
            .await
            .expect("a second `Session`");
        let answer = put_only_ticketed(&harness, &fixture.account.id, &deviceless, false).await;
        assert_set(&answer, false, "another session");
        assert!(!stored_flag(&harness, &fixture.user.id).await);

        let event = only_update(&mut harness, &fixture.user.id, false).await;
        assert_eq!(event["type"], "UserUpdate", "{}", event);
        assert_eq!(event["data"]["e2ee_only"], json!(false), "{}", event);

        let (account, session, mut user) = harness.new_user().await;
        mark_encrypted_only(&harness, &mut user).await;
        assert!(stored_flag(&harness, &user.id).await);
        let answer = put_only_ticketed(&harness, &account.id, &session, false).await;
        assert_set(&answer, false, "no device");
        assert!(!stored_flag(&harness, &user.id).await);
    }

    #[test]
    fn only_needs_a_validated_ticket() {
        rt().block_on(only_needs_a_validated_ticket_case())
    }

    /// Turning it off needs nothing but the ticket, so it is the case that
    /// shows the ticket is required: none, or a login (unvalidated) one, and
    /// the setting stays on
    async fn only_needs_a_validated_ticket_case() {
        let harness = TestHarness::new().await;
        let fixture = harness.new_encrypted_user(true).await;

        let (status, _) = put_only(&harness, &fixture.session, None, false).await;
        assert_eq!(status, Status::Unauthorized, "no ticket");

        let login = MFATicket::new(fixture.account.id.clone(), false);
        login.save(&harness.db).await.expect("`MFATicket`");
        let (status, _) =
            put_only(&harness, &fixture.session, Some(login.token.clone()), false).await;
        assert_eq!(status, Status::Forbidden, "an unvalidated ticket");

        assert!(stored_flag(&harness, &fixture.user.id).await);
    }

    #[test]
    fn only_refuses_bots() {
        with_only_available(only_refuses_bots_case())
    }

    /// A bot cannot set it: with its own token (no session for a ticket to
    /// bind to), or with its token next to its owner's session and ticket
    /// (the ticket guard refuses a bot token and keeps the ticket)
    async fn only_refuses_bots_case() {
        let harness = TestHarness::new().await;
        let owner = harness.new_encrypted_user(false).await;
        let (bot, bot_user) =
            Bot::create(&harness.db, TestHarness::rand_string(), &owner.user, None)
                .await
                .expect("`Bot`");

        let bot_ticket = mfa_ticket(&harness, &bot.id).await;
        let status = harness
            .client
            .put("/e2ee/only")
            .header(ContentType::JSON)
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(Header::new("X-MFA-Ticket", bot_ticket))
            .body(json!({ "enabled": true }).to_string())
            .dispatch()
            .await
            .status();
        assert!((400..500).contains(&status.code), "the bot alone: {}", status);

        let owner_ticket = mfa_ticket(&harness, &owner.account.id).await;
        let status = harness
            .client
            .put("/e2ee/only")
            .header(ContentType::JSON)
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(Header::new("x-session-token", owner.session.token.clone()))
            .header(Header::new("X-MFA-Ticket", owner_ticket.clone()))
            .body(json!({ "enabled": true }).to_string())
            .dispatch()
            .await
            .status();
        assert_eq!(status, Status::Forbidden, "the bot with its owner's session");
        assert!(
            harness.db.fetch_ticket_by_token(&owner_ticket).await.is_ok(),
            "the owner's ticket was consumed by a refused request"
        );

        assert!(!stored_flag(&harness, &bot_user.id).await, "the bot");
        assert!(!stored_flag(&harness, &owner.user.id).await, "the owner");
    }

    #[test]
    fn user_edit_cannot_set_e2ee_only() {
        rt().block_on(user_edit_cannot_set_e2ee_only_case())
    }

    /// `e2ee_only` is not a user edit field: a body carrying it, alone or next
    /// to a real change, leaves the setting as it was, on or off
    async fn user_edit_cannot_set_e2ee_only_case() {
        let harness = TestHarness::new().await;
        let (_, plain_session, plain) = harness.new_user().await;
        let (_, flagged_session, mut flagged) = harness.new_user().await;
        mark_encrypted_only(&harness, &mut flagged).await;

        for (session, body, expected, case) in [
            (
                &plain_session,
                json!({ "display_name": "No Badge", "e2ee_only": true }),
                false,
                "turn on",
            ),
            (
                &flagged_session,
                json!({ "e2ee_only": false }),
                true,
                "turn off",
            ),
        ] {
            let response = TestHarness::with_session(
                session.clone(),
                harness
                    .client
                    .patch("/users/@me")
                    .header(ContentType::JSON)
                    .body(body.to_string()),
            )
            .await;

            assert_eq!(response.status(), Status::Ok, "{}", case);
            let edited = response.into_json::<v0::User>().await.expect("`User`");
            assert_eq!(edited.e2ee_only, expected, "{}", case);
        }

        assert!(!stored_flag(&harness, &plain.id).await, "turn on: stored");
        assert!(stored_flag(&harness, &flagged.id).await, "turn off: stored");
        let renamed = harness.db.fetch_user(&plain.id).await.expect("`User`");
        assert_eq!(renamed.display_name, Some("No Badge".to_string()));
    }

    /// No other code in this crate writes the account flag: a staff route,
    /// a user edit or any other path would need `e2ee_only: Some(..)` on a
    /// `PartialUser`. Test code is left out (tests set the flag directly)
    #[test]
    fn only_the_ticketed_route_writes_the_account_flag() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
        let mut writers = Vec::new();
        let mut pending = vec![root.to_path_buf()];

        while let Some(dir) = pending.pop() {
            let entries = std::fs::read_dir(&dir)
                .unwrap_or_else(|error| panic!("read {}: {}", dir.display(), error));
            for entry in entries {
                let path = entry.expect("a directory entry").path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
                    continue;
                }

                let relative = path
                    .strip_prefix(root)
                    .expect("under the source directory")
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_test_only(&relative) {
                    continue;
                }

                let source = std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
                if !source.contains("e2ee_only") {
                    continue;
                }
                let code = without_test_modules(&without_whitespace(&without_comments(&source)));
                if code.contains("e2ee_only:Some(") {
                    writers.push(relative);
                }
            }
        }

        writers.sort();
        assert_eq!(
            writers,
            ["routes/e2ee/set_only.rs"],
            "only `PUT /e2ee/only` may write the account's Encrypted-only flag"
        );
    }
}
