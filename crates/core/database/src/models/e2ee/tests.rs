use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime};

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use iso8601_timestamp::Timestamp;
use rand::RngCore;
use revolt_result::ErrorType;
use ulid::Ulid;

use crate::{
    events::client::EventV1, Channel, ChannelEntitlement, ChannelEntitlementSource,
    ChannelEntitlementState, Database, E2EEBlob, E2EEBlobRecipient, E2EEEnvelope, E2EEIdentity,
    E2EEMailbox, E2EEOneTimeKey, E2EESignedKey, EnvelopeScope, Member, MemberCompositeKey,
    MlsGroup, MlsGroupKind, MlsKeyPackage, MlsMemberDevice, MlsSignerLostCause, SeatListBody,
    SeatListHistory, SeatListPreHistory, SeatListSubmission, SeatListV2Lines, Server,
    E2EE_LARGE_BLOB_SIZE, E2EE_PROTOCOL_VERSION,
};
use crate::{
    E2eeDayCounter, E2eeDayScope, E2eeServedCharge, E2EE_ONE_SHOT_SWEEP_MAX, E2EE_SERVED_FACTOR,
};

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

fn random_device_id() -> String {
    random_bytes::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Build a fully-signed test identity the way the native layer will
pub(crate) struct TestDevice {
    pub signing_key: SigningKey,
    pub identity: E2EEIdentity,
}

pub(crate) fn make_device(user_id: &str) -> TestDevice {
    let signing_key = SigningKey::from_bytes(&random_bytes::<32>());
    let device_id = random_device_id();

    let ed25519_key = STANDARD_NO_PAD.encode(signing_key.verifying_key().as_bytes());
    let curve25519_key = STANDARD_NO_PAD.encode(random_bytes::<32>());

    let payload = E2EEIdentity::signed_payload(
        E2EE_PROTOCOL_VERSION,
        &device_id,
        &ed25519_key,
        &curve25519_key,
    );
    let signature = STANDARD_NO_PAD.encode(signing_key.sign(payload.as_bytes()).to_bytes());

    let fallback_key = make_signed_key(
        &signing_key,
        super::model::E2EE_SIGN_CONTEXT_FALLBACK,
        &device_id,
        "fallback0",
    );

    TestDevice {
        identity: E2EEIdentity {
            id: E2EEIdentity::composite_id(user_id, &device_id),
            user_id: user_id.to_string(),
            device_id,
            protocol_version: E2EE_PROTOCOL_VERSION,
            ed25519_key,
            curve25519_key,
            signature,
            fallback_key,
            previous_fallback_key: None,
            created_at: Timestamp::now_utc(),
            last_seen_at: Timestamp::now_utc(),
            last_session_id: "session0".to_string(),
            features: 0,
            features_signature: None,
        },
        signing_key,
    }
}

pub(crate) fn make_signed_key(
    signing_key: &SigningKey,
    context: &str,
    device_id: &str,
    key_id: &str,
) -> E2EESignedKey {
    let key = STANDARD_NO_PAD.encode(random_bytes::<32>());
    let payload = format!(
        "{context}\nprotocol_version:{E2EE_PROTOCOL_VERSION}\ndevice_id:{device_id}\nkey_id:{key_id}\nkey:{key}"
    );

    E2EESignedKey {
        key_id: key_id.to_string(),
        key,
        signature: STANDARD_NO_PAD.encode(signing_key.sign(payload.as_bytes()).to_bytes()),
    }
}

pub(crate) fn make_one_time_key(device: &TestDevice, key_id: &str) -> E2EEOneTimeKey {
    let signed = make_signed_key(
        &device.signing_key,
        super::model::E2EE_SIGN_CONTEXT_ONE_TIME,
        &device.identity.device_id,
        key_id,
    );

    E2EEOneTimeKey {
        id: E2EEOneTimeKey::composite_id(
            &device.identity.user_id,
            &device.identity.device_id,
            key_id,
        ),
        user_id: device.identity.user_id.clone(),
        device_id: device.identity.device_id.clone(),
        key_id: signed.key_id,
        key: signed.key,
        signature: signed.signature,
    }
}

fn make_envelope(recipient_user: &str, recipient_device: &str) -> E2EEEnvelope {
    E2EEEnvelope {
        id: Ulid::new().to_string(),
        recipient_user_id: recipient_user.to_string(),
        recipient_device_id: recipient_device.to_string(),
        sender_user_id: "sender".to_string(),
        sender_device_id: random_device_id(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        sequence: 0,
        ciphertext: STANDARD_NO_PAD.encode(b"ciphertext"),
        timestamp: Timestamp::now_utc(),
        content_type: crate::E2EEContentType::Olm,
        group_id: None,
        epoch: None,
        committer: None,
        added: vec![],
        removed: vec![],
        rejoin_intents: vec![],
        removed_reasons: vec![],
        control: false,
        scope: None,
    }
}

#[test]
fn signature_verification_fails_closed() {
    let device = make_device("user");

    // A correctly-signed bundle verifies
    device.identity.verify().expect("valid identity");

    // Substituted Curve25519 identity key: signature no longer covers it
    let mut tampered = device.identity.clone();
    tampered.curve25519_key = STANDARD_NO_PAD.encode(random_bytes::<32>());
    assert!(tampered.verify().is_err());

    // Stripped protocol version (downgrade attempt): inside signed payload
    let mut tampered = device.identity.clone();
    tampered.protocol_version = 0;
    assert!(tampered.verify().is_err());

    // Stripped or garbage signature
    let mut tampered = device.identity.clone();
    tampered.signature = String::new();
    assert!(tampered.verify().is_err());

    // Tampered fallback key
    let mut tampered = device.identity.clone();
    tampered.fallback_key.key = STANDARD_NO_PAD.encode(random_bytes::<32>());
    assert!(tampered.verify().is_err());

    // A fallback key cannot be replayed as a one-time key (domain
    // separation): re-labelling the fallback as an OTK must fail
    let fallback = device.identity.fallback_key.clone();
    let cross_context = E2EEOneTimeKey {
        id: "user:device:fallback0".to_string(),
        user_id: "user".to_string(),
        device_id: device.identity.device_id.clone(),
        key_id: fallback.key_id,
        key: fallback.key,
        signature: fallback.signature,
    };
    assert!(cross_context.verify(&device.identity).is_err());

    // Valid one-time key verifies; tampered fails
    let otk = make_one_time_key(&device, "otk0");
    otk.verify(&device.identity).expect("valid one-time key");

    let mut tampered = otk.clone();
    tampered.key = STANDARD_NO_PAD.encode(random_bytes::<32>());
    assert!(tampered.verify(&device.identity).is_err());
}

/// The canonical features payload, byte for byte (the native core pins the
/// same string): a drift on either side refuses every features value
#[test]
fn features_payload_is_pinned() {
    assert_eq!(
        crate::E2EE_SIGN_CONTEXT_FEATURES.as_bytes(),
        b"sloga:e2ee:features:v1"
    );
    assert_eq!(
        E2EEIdentity::features_payload(1, "0123456789abcdef0123456789abcdef", "EDb64", 3)
            .as_bytes(),
        b"sloga:e2ee:features:v1\n1\n0123456789abcdef0123456789abcdef\nEDb64\n3"
    );
    assert_eq!(
        E2EEIdentity::features_payload(-1, "d", "e", u32::MAX).as_bytes(),
        b"sloga:e2ee:features:v1\n-1\nd\ne\n4294967295"
    );
}

/// Sign `features` with the device's key and set both on its identity
fn set_features(device: &mut TestDevice, features: u32) {
    let payload = E2EEIdentity::features_payload(
        device.identity.protocol_version,
        &device.identity.device_id,
        &device.identity.ed25519_key,
        features,
    );
    device.identity.features = features;
    device.identity.features_signature =
        Some(STANDARD_NO_PAD.encode(device.signing_key.sign(payload.as_bytes()).to_bytes()));
}

#[test]
fn features_verification_fails_closed() {
    let mut device = make_device("user");
    set_features(&mut device, 3);
    device.identity.verify().expect("signed features verify");

    // Signed by another device (over its own id and key)
    let mut other = make_device("user");
    set_features(&mut other, 3);

    for (name, features, signature) in [
        (
            "another value",
            1,
            device.identity.features_signature.clone(),
        ),
        (
            "another device",
            3,
            other.identity.features_signature.clone(),
        ),
        ("missing", 3, None),
        ("empty", 3, Some(String::new())),
        (
            "random",
            3,
            Some(STANDARD_NO_PAD.encode(random_bytes::<64>())),
        ),
    ] {
        let mut tampered = device.identity.clone();
        tampered.features = features;
        tampered.features_signature = signature;
        assert!(tampered.verify().is_err(), "{name}");
    }

    // Nothing advertised, nothing to prove
    let mut none = device.identity.clone();
    none.features = 0;
    none.features_signature = None;
    none.verify().expect("no features verify");
}

/// Both drivers: features are stored and read back, kept by the writes that
/// only touch the session bookkeeping (device claim, split), and reset by a
/// replace without them
#[tokio::test]
async fn features_round_trip_keep_and_reset() {
    database_test!(|db| async move {
        for features in [1, 3, 0x8000_0000, u32::MAX] {
            let mut device = make_device("user_features");
            set_features(&mut device, features);
            let identity = &device.identity;
            let device_id = identity.device_id.as_str();
            db.insert_e2ee_identity(identity).await.unwrap();

            for step in ["insert", "claim", "unbind"] {
                match step {
                    "claim" => db
                        .update_e2ee_identity_session(
                            "user_features",
                            device_id,
                            "session_new",
                            Timestamp::now_utc(),
                        )
                        .await
                        .unwrap(),
                    "unbind" => assert!(E2EEIdentity::unbind_session_if(
                        &db,
                        "user_features",
                        device_id,
                        "session_new"
                    )
                    .await
                    .unwrap()),
                    _ => {}
                }

                let row = db
                    .fetch_e2ee_identity("user_features", device_id)
                    .await
                    .unwrap();
                let listed = db.fetch_e2ee_identities("user_features").await.unwrap();
                let listed = listed
                    .into_iter()
                    .find(|row| row.device_id == device_id)
                    .expect("listed");
                for row in [row, listed] {
                    assert_eq!(row.features, features, "{step}");
                    assert_eq!(
                        row.features_signature, identity.features_signature,
                        "{step}"
                    );
                    row.verify().expect("the row verifies");
                }
            }

            // A republish with another value, then one without
            let mut changed = identity.clone();
            changed.features = 2;
            changed.features_signature = Some("c2ln".to_string());
            db.replace_e2ee_identity(&changed).await.unwrap();
            let row = db
                .fetch_e2ee_identity("user_features", device_id)
                .await
                .unwrap();
            assert_eq!(row.features, 2);
            assert_eq!(row.features_signature.as_deref(), Some("c2ln"));

            changed.features = 0;
            changed.features_signature = None;
            db.replace_e2ee_identity(&changed).await.unwrap();
            let row = db
                .fetch_e2ee_identity("user_features", device_id)
                .await
                .unwrap();
            assert_eq!(row.features, 0);
            assert_eq!(row.features_signature, None);

            #[cfg(feature = "mongodb")]
            if let Database::MongoDb(mongo) = &db {
                let raw = mongo
                    .col::<bson::Document>("e2ee_identity")
                    .find_one(bson::doc! { "_id": &changed.id })
                    .await
                    .unwrap()
                    .unwrap();
                assert!(!raw.contains_key("features"), "{raw}");
                assert!(!raw.contains_key("features_signature"), "{raw}");
            }
        }
    });
}

/// A row written before the fields existed reads as no features and still
/// verifies; a row without features is written without the keys
#[tokio::test]
async fn features_absent_from_an_old_row() {
    let identity = make_device("user_old").identity;
    let json = serde_json::to_value(&identity).unwrap();
    for key in ["features", "features_signature"] {
        assert!(json.get(key).is_none(), "{key}: {json}");
    }
    let parsed: E2EEIdentity = serde_json::from_value(json).expect("an old row parses");
    assert_eq!(parsed.features, 0);
    assert_eq!(parsed.features_signature, None);
    parsed.verify().expect("an old row verifies");

    database_test!(|db| async move {
        let identity = make_device("user_old").identity;
        match &db {
            Database::Reference(_) => db.insert_e2ee_identity(&identity).await.unwrap(),
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                // The document as the previous build wrote it
                let mut row = bson::to_document(&identity).unwrap();
                row.remove("features");
                row.remove("features_signature");
                mongo
                    .col::<bson::Document>("e2ee_identity")
                    .insert_one(row)
                    .await
                    .unwrap();
            }
        }

        let row = db
            .fetch_e2ee_identity("user_old", &identity.device_id)
            .await
            .unwrap();
        assert_eq!(row.features, 0);
        assert_eq!(row.features_signature, None);

        // The next publish of the same device sets them in place
        let mut upgraded = row.clone();
        upgraded.features = 3;
        upgraded.features_signature = Some("c2ln".to_string());
        db.replace_e2ee_identity(&upgraded).await.unwrap();
        let row = db
            .fetch_e2ee_identity("user_old", &identity.device_id)
            .await
            .unwrap();
        assert_eq!(row.features, 3);
        assert_eq!(row.features_signature.as_deref(), Some("c2ln"));
    });
}

#[test]
fn device_claim_verification() {
    let device = make_device("user");
    let nonce = STANDARD_NO_PAD.encode(random_bytes::<32>());

    let payload = E2EEIdentity::claim_payload(&device.identity.device_id, "session1", &nonce);
    let signature = STANDARD_NO_PAD.encode(device.signing_key.sign(payload.as_bytes()).to_bytes());

    // Valid proof accepted
    assert!(device.identity.verify_claim(&nonce, "session1", &signature));

    // Proof bound to another session rejected (no cross-connection replay)
    assert!(!device.identity.verify_claim(&nonce, "session2", &signature));

    // Wrong nonce rejected
    let other_nonce = STANDARD_NO_PAD.encode(random_bytes::<32>());
    assert!(!device.identity.verify_claim(&other_nonce, "session1", &signature));

    // Signature by a different key rejected
    let mallory = SigningKey::from_bytes(&random_bytes::<32>());
    let forged = STANDARD_NO_PAD.encode(mallory.sign(payload.as_bytes()).to_bytes());
    assert!(!device.identity.verify_claim(&nonce, "session1", &forged));
}

#[tokio::test]
async fn identity_unique_and_crud() {
    database_test!(|db| async move {
        let device = make_device("user_a");

        db.insert_e2ee_identity(&device.identity).await.unwrap();

        // Duplicate insert for the same (user, device) loses the race —
        // uniqueness is index-enforced
        assert!(matches!(
            db.insert_e2ee_identity(&device.identity)
                .await
                .unwrap_err()
                .error_type,
            ErrorType::InvalidOperation | ErrorType::DatabaseError { .. }
        ));

        // Compare everything except timestamps (BSON truncates to millis)
        let fetched = db
            .fetch_e2ee_identity("user_a", &device.identity.device_id)
            .await
            .unwrap();
        assert_eq!(fetched.id, device.identity.id);
        assert_eq!(fetched.ed25519_key, device.identity.ed25519_key);
        assert_eq!(fetched.curve25519_key, device.identity.curve25519_key);
        assert_eq!(fetched.signature, device.identity.signature);
        assert_eq!(fetched.fallback_key, device.identity.fallback_key);
        assert_eq!(fetched.protocol_version, device.identity.protocol_version);

        // Fetch-all only returns this user's devices
        let other = make_device("user_b");
        db.insert_e2ee_identity(&other.identity).await.unwrap();
        let list = db.fetch_e2ee_identities("user_a").await.unwrap();
        assert_eq!(list.len(), 1);

        // Session bookkeeping update
        db.update_e2ee_identity_session(
            "user_a",
            &device.identity.device_id,
            "session_new",
            Timestamp::now_utc(),
        )
        .await
        .unwrap();

        let fetched = db
            .fetch_e2ee_identity("user_a", &device.identity.device_id)
            .await
            .unwrap();
        assert_eq!(fetched.last_session_id, "session_new");
    });
}

#[tokio::test]
async fn atomic_one_time_key_consume() {
    database_test!(|db| async move {
        let device = make_device("user_consume");
        db.insert_e2ee_identity(&device.identity).await.unwrap();

        let keys: Vec<_> = (0..20)
            .map(|i| make_one_time_key(&device, &format!("otk{i}")))
            .collect();
        db.insert_e2ee_one_time_keys(&keys).await.unwrap();

        assert_eq!(
            db.count_e2ee_one_time_keys("user_consume", &device.identity.device_id)
                .await
                .unwrap(),
            20
        );

        // 40 concurrent consumers race for 20 keys: exactly 20 succeed and
        // no key is handed out twice
        let mut handles = vec![];
        for _ in 0..40 {
            let db = db.clone();
            let device_id = device.identity.device_id.clone();
            handles.push(tokio::spawn(async move {
                db.consume_e2ee_one_time_key("user_consume", &device_id)
                    .await
                    .unwrap()
            }));
        }

        let mut consumed = vec![];
        for handle in handles {
            if let Some(key) = handle.await.unwrap() {
                consumed.push(key.key_id);
            }
        }

        consumed.sort();
        let unique: std::collections::HashSet<_> = consumed.iter().collect();
        assert_eq!(consumed.len(), 20, "exactly the stored keys are consumed");
        assert_eq!(unique.len(), 20, "no key was consumed twice");

        // Exhaustion: consume returns None, never an error
        assert!(db
            .consume_e2ee_one_time_key("user_consume", &device.identity.device_id)
            .await
            .unwrap()
            .is_none());
    });
}

#[tokio::test]
async fn envelope_queue_ordering_ack_scoping_and_ttl() {
    database_test!(|db| async move {
        let recipient = ("user_r", "deviceaaaaaaaaaaaaaaaaaaaaaaaaaa");

        let envelopes: Vec<_> = (0..5).map(|_| make_envelope(recipient.0, recipient.1)).collect();
        db.insert_e2ee_envelopes(&envelopes).await.unwrap();

        // Also queue mail for someone else: never visible to this recipient
        let stranger = make_envelope("user_s", "devicebbbbbbbbbbbbbbbbbbbbbbbbbb");
        db.insert_e2ee_envelopes(std::slice::from_ref(&stranger))
            .await
            .unwrap();

        assert_eq!(
            db.count_e2ee_envelopes(recipient.0, recipient.1).await.unwrap(),
            5
        );

        // Drain order is strictly ULID-ascending
        let fetched = db
            .fetch_e2ee_envelopes(recipient.0, recipient.1, 100)
            .await
            .unwrap();
        assert_eq!(fetched.len(), 5);
        let mut sorted = fetched.clone();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(fetched, sorted);

        // Cross-user ack rejected: deleting someone else's envelope is a
        // silent no-op, not a deletion
        assert!(!db
            .delete_e2ee_envelope(&stranger.id, recipient.0, recipient.1)
            .await
            .unwrap());
        assert_eq!(db.count_e2ee_envelopes("user_s", stranger.recipient_device_id.as_str()).await.unwrap(), 1);

        // Own ack deletes; repeat ack is idempotent
        assert!(db
            .delete_e2ee_envelope(&fetched[0].id, recipient.0, recipient.1)
            .await
            .unwrap());
        assert!(!db
            .delete_e2ee_envelope(&fetched[0].id, recipient.0, recipient.1)
            .await
            .unwrap());
        assert_eq!(
            db.count_e2ee_envelopes(recipient.0, recipient.1).await.unwrap(),
            4
        );

        // TTL sweep: everything older than the threshold goes, newer stays
        let future_threshold =
            Ulid::from_datetime(SystemTime::now() + Duration::from_secs(60)).to_string();
        let swept = db
            .delete_e2ee_envelopes_before(&future_threshold)
            .await
            .unwrap();
        assert_eq!(swept, 5); // 4 remaining + the stranger's

        assert_eq!(
            db.count_e2ee_envelopes(recipient.0, recipient.1).await.unwrap(),
            0
        );
    });
}

/// Slice 3: an envelope posted through the control route keeps its flag in
/// the queue and comes back with it on the drain; an ordinary one stores no
/// flag at all, and on MongoDB a row written before the flag existed drains
/// as an ordinary envelope. Nothing else about the queue changes: the two
/// drain in id order and ack the same way.
///
/// Control: drop the flag from `E2EEEnvelope` (or its `default`).
#[tokio::test]
async fn control_flag_is_stored_and_drained() {
    database_test!(|db| async move {
        let recipient = ("user_c", "devicecccccccccccccccccccccccccc");

        let ordinary = make_envelope(recipient.0, recipient.1);
        let control = E2EEEnvelope {
            id: Ulid::new().to_string(),
            control: true,
            ..make_envelope(recipient.0, recipient.1)
        };
        db.insert_e2ee_envelopes(&[ordinary.clone(), control.clone()])
            .await
            .unwrap();

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            // The stored shape: the flag is written only when set
            for (envelope, stored) in [(&ordinary, None), (&control, Some(true))] {
                let document = mongo
                    .col::<bson::Document>("e2ee_queue")
                    .find_one(bson::doc! { "_id": &envelope.id })
                    .await
                    .unwrap()
                    .expect("the queued row");
                assert_eq!(document.get_bool("control").ok(), stored, "{document}");
            }

            // A row queued before the flag existed
            let old = make_envelope(recipient.0, recipient.1);
            let mut document = bson::to_document(&old).unwrap();
            assert!(document.remove("control").is_none());
            mongo
                .col::<bson::Document>("e2ee_queue")
                .insert_one(document)
                .await
                .unwrap();
        }

        let drained = db
            .fetch_e2ee_envelopes(recipient.0, recipient.1, 100)
            .await
            .unwrap();
        let flags: HashMap<&str, bool> = drained
            .iter()
            .map(|envelope| (envelope.id.as_str(), envelope.control))
            .collect();
        assert_eq!(flags.get(ordinary.id.as_str()), Some(&false));
        assert_eq!(flags.get(control.id.as_str()), Some(&true));
        assert_eq!(
            drained.iter().filter(|envelope| envelope.control).count(),
            1,
            "only the control row carries the flag"
        );
        let mut sorted = drained.clone();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(drained, sorted, "one queue, one order");

        // Acknowledged like any other envelope
        assert!(db
            .delete_e2ee_envelope(&control.id, recipient.0, recipient.1)
            .await
            .unwrap());
        assert_eq!(
            db.count_e2ee_envelopes(recipient.0, recipient.1)
                .await
                .unwrap() as usize,
            drained.len() - 1
        );
    });
}

/// Each mailbox counts its own rows, in envelopes and in bytes: a text row
/// never counts as ordinary, and a row stored before `scope` existed or with
/// a scope this build does not know never counts as text.
///
/// Controls: a filter that ignores `scope`; `scope` absent instead of "not
/// text" for the ordinary mailbox (the unknown scope drops out of it).
#[tokio::test]
async fn each_mailbox_counts_its_own_rows() {
    database_test!(|db| async move {
        let recipient = ("user_m", "devicemmmmmmmmmmmmmmmmmmmmmmmmmm");
        let with = |scope: Option<EnvelopeScope>, ciphertext: &str| E2EEEnvelope {
            scope,
            ciphertext: ciphertext.to_string(),
            ..make_envelope(recipient.0, recipient.1)
        };
        db.insert_e2ee_envelopes(&[
            with(None, "a"),
            with(None, "aa"),
            with(Some(EnvelopeScope::Text), "aaaa"),
            with(Some(EnvelopeScope::Text), "aaaaaaaa"),
            // Another device's text row counts for neither
            E2EEEnvelope {
                scope: Some(EnvelopeScope::Text),
                ..make_envelope(recipient.0, "devicennnnnnnnnnnnnnnnnnnnnnnnnn")
            },
        ])
        .await
        .unwrap();

        let unknown = with(Some(EnvelopeScope::Unknown), "aaaaaaaaaaaaaaaa");
        match &db {
            Database::Reference(_) => db
                .insert_e2ee_envelopes(std::slice::from_ref(&unknown))
                .await
                .unwrap(),
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                // A scope a later build wrote
                let mut document = bson::to_document(&unknown).unwrap();
                document.insert("scope", "later");
                mongo
                    .col::<bson::Document>("e2ee_queue")
                    .insert_one(document)
                    .await
                    .unwrap();

                // The two rows without a scope hold no such field
                let bare = mongo
                    .col::<bson::Document>("e2ee_queue")
                    .count_documents(bson::doc! {
                        "recipient_device_id": recipient.1,
                        "scope": { "$exists": false }
                    })
                    .await
                    .unwrap();
                assert_eq!(bare, 2);
            }
        }

        for (mailbox, count, bytes) in [
            (E2EEMailbox::Ordinary, 3, 1 + 2 + 16),
            (E2EEMailbox::Text, 2, 4 + 8),
        ] {
            assert_eq!(
                db.count_e2ee_envelopes_in(recipient.0, recipient.1, mailbox)
                    .await
                    .unwrap(),
                count,
                "{mailbox:?}"
            );
            assert_eq!(
                db.sum_e2ee_envelope_bytes_in(recipient.0, recipient.1, mailbox)
                    .await
                    .unwrap(),
                bytes,
                "{mailbox:?}"
            );
            // An empty queue
            assert_eq!(
                db.sum_e2ee_envelope_bytes_in("user_nobody", recipient.1, mailbox)
                    .await
                    .unwrap(),
                0
            );
        }

        // The totals still cover both
        assert_eq!(
            db.count_e2ee_envelopes(recipient.0, recipient.1)
                .await
                .unwrap(),
            5
        );
        assert_eq!(
            db.sum_e2ee_envelope_bytes(recipient.0, recipient.1)
                .await
                .unwrap(),
            31
        );

        // The rows read back into the mailbox they were counted in
        let drained = db
            .fetch_e2ee_envelopes(recipient.0, recipient.1, 100)
            .await
            .unwrap();
        assert_eq!(drained.len(), 5);
        assert_eq!(
            drained
                .iter()
                .filter(|envelope| envelope.mailbox() == E2EEMailbox::Text)
                .count(),
            2
        );
    });
}

#[tokio::test]
async fn device_deletion_cascades() {
    database_test!(|db| async move {
        let device = make_device("user_del");
        db.insert_e2ee_identity(&device.identity).await.unwrap();

        let keys: Vec<_> = (0..3)
            .map(|i| make_one_time_key(&device, &format!("otk{i}")))
            .collect();
        db.insert_e2ee_one_time_keys(&keys).await.unwrap();

        let envelope = make_envelope("user_del", &device.identity.device_id);
        db.insert_e2ee_envelopes(std::slice::from_ref(&envelope))
            .await
            .unwrap();

        // Deleting the device removes identity, prekeys and queued envelopes
        assert!(db
            .delete_e2ee_device("user_del", &device.identity.device_id)
            .await
            .unwrap());

        assert!(db
            .fetch_e2ee_identity("user_del", &device.identity.device_id)
            .await
            .is_err());
        assert_eq!(
            db.count_e2ee_one_time_keys("user_del", &device.identity.device_id)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            db.count_e2ee_envelopes("user_del", &device.identity.device_id)
                .await
                .unwrap(),
            0
        );

        // Idempotent
        assert!(!db
            .delete_e2ee_device("user_del", &device.identity.device_id)
            .await
            .unwrap());

        // delete_all returns the removed device ids
        let device_a = make_device("user_del2");
        let device_b = make_device("user_del2");
        db.insert_e2ee_identity(&device_a.identity).await.unwrap();
        db.insert_e2ee_identity(&device_b.identity).await.unwrap();

        let mut removed = db.delete_all_e2ee_devices("user_del2").await.unwrap();
        removed.sort();
        let mut expected = vec![
            device_a.identity.device_id.clone(),
            device_b.identity.device_id.clone(),
        ];
        expected.sort();
        assert_eq!(removed, expected);
    });
}

fn make_blob(at: SystemTime, size: isize, recipients: Vec<E2EEBlobRecipient>) -> E2EEBlob {
    E2EEBlob {
        id: Ulid::from_datetime(at).to_string(),
        uploader_user_id: "alice".to_string(),
        uploader_device_id: "dev_alice".to_string(),
        size: size as i64,
        bucket_id: "bucket".to_string(),
        iv: "iv".to_string(),
        key_id: None,
        path: None,
        chunked: false,
        expires_at: None,
        recipients,
    }
}

/// A chunked blob as complete mints it: the session id as its id, the
/// session's frozen path, raw storage (empty `iv`) and an expiry
fn chunked_blob(size: i64) -> E2EEBlob {
    let id = Ulid::new().to_string();
    E2EEBlob {
        path: Some(format!("e2ee_chunked/{id}")),
        id,
        uploader_user_id: "alice".to_string(),
        uploader_device_id: "dev_alice".to_string(),
        size,
        bucket_id: "bucket".to_string(),
        iv: String::new(),
        key_id: None,
        chunked: true,
        expires_at: Some(whole_millis(Timestamp::now_utc())),
        recipients: vec![recipient("bob", "dev_b")],
    }
}

/// `at` cut to the whole milliseconds Mongo stores
fn whole_millis(at: Timestamp) -> Timestamp {
    let ms = at
        .duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64;
    Timestamp::UNIX_EPOCH
        .checked_add(iso8601_timestamp::Duration::milliseconds(ms))
        .unwrap()
}

/// A blob id threshold a minute from now: every blob minted so far sorts
/// below it (`Ulid::new()` is not monotonic inside one millisecond)
fn later_ulid() -> String {
    Ulid::from_datetime(SystemTime::now() + Duration::from_secs(60)).to_string()
}

/// Store `row` exactly as given, bypassing the typed insert: an "old row"
/// written before a field existed
async fn put_raw_blob(db: &Database, row: serde_json::Value) {
    match db {
        Database::Reference(reference) => {
            let blob: E2EEBlob = serde_json::from_value(row).expect("an old row decodes");
            reference
                .e2ee_blobs
                .lock()
                .await
                .insert(blob.id.clone(), blob);
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let document = bson::to_document(&row).unwrap();
            mongo
                .col::<bson::Document>("e2ee_blobs")
                .insert_one(document)
                .await
                .unwrap();
        }
    }
}

/// A blob row written before Phase 4 (no `path`, `chunked` or
/// `expires_at`) decodes with the defaults and keeps its legacy object path
#[tokio::test]
async fn e2ee_blob_old_row_decodes_defaults() {
    database_test!(|db| async move {
        let id = Ulid::new().to_string();
        put_raw_blob(
            &db,
            serde_json::json!({
                "_id": id,
                "uploader_user_id": "alice",
                "uploader_device_id": "dev_alice",
                "size": 1000,
                "bucket_id": "bucket",
                "iv": "iv",
                "recipients": [
                    { "user_id": "bob", "device_id": "dev_b", "fetched": false }
                ]
            }),
        )
        .await;

        let fetched = db.fetch_e2ee_blob(&id).await.unwrap();
        assert_eq!(fetched.size, 1000);
        assert_eq!(fetched.path, None);
        assert!(!fetched.chunked);
        assert_eq!(fetched.expires_at, None);
        assert_eq!(fetched.key_id, None);
        assert_eq!(fetched.object_path(), format!("e2ee_{id}"));

        // The old row still takes part in the sweep and the fetch marks
        let swept = db
            .fetch_expired_e2ee_blobs(&later_ulid(), 0, None, true)
            .await
            .unwrap();
        assert_eq!(
            swept
                .iter()
                .map(|blob| blob.id.as_str())
                .collect::<Vec<_>>(),
            vec![id.as_str()]
        );
        assert!(db
            .mark_e2ee_blob_fetched(&id, "bob", "dev_b")
            .await
            .unwrap()
            .fully_fetched());

        // A one-shot blob written now stores none of the new optional fields
        let fresh = make_blob(SystemTime::now(), 10, vec![recipient("bob", "dev_b")]);
        let value = serde_json::to_value(&fresh).unwrap();
        assert!(value.get("path").is_none());
        assert!(value.get("expires_at").is_none());
        assert_eq!(value["chunked"], false);
    });
}

/// Sizes past 4 GiB (a 5 GB tier file, the 256 GB ceiling's ciphertext)
/// round-trip exactly, and Mongo stores them as Int64
#[tokio::test]
async fn e2ee_blob_size_i64_round_trips_5gb_256gb() {
    database_test!(|db| async move {
        for size in [5_000_076_316_i64, 256_003_906_268_i64, i64::MAX] {
            let blob = chunked_blob(size);
            db.insert_e2ee_blob(&blob).await.unwrap();
            let fetched = db.fetch_e2ee_blob(&blob.id).await.unwrap();
            assert_eq!(fetched.size, size);
            assert_eq!(fetched, blob);

            #[cfg(feature = "mongodb")]
            if let Database::MongoDb(mongo) = &db {
                let stored = mongo
                    .col::<bson::Document>("e2ee_blobs")
                    .find_one(bson::doc! { "_id": &blob.id })
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(stored.get("size"), Some(&bson::Bson::Int64(size)));
            }
        }

        // The one-shot sweep's size floor still compares on the wider type
        let expired = db
            .fetch_expired_e2ee_blobs(&later_ulid(), E2EE_LARGE_BLOB_SIZE as i64, None, true)
            .await
            .unwrap();
        assert_eq!(expired.len(), 3);
    });
}

/// `object_path` is the stored path when there is one, the legacy
/// `e2ee_{id}` otherwise; a chunked blob round-trips its path, flag and
/// expiry
#[tokio::test]
async fn object_path_prefers_stored_path() {
    database_test!(|db| async move {
        let chunked = chunked_blob(100_001_525_900);
        db.insert_e2ee_blob(&chunked).await.unwrap();
        let fetched = db.fetch_e2ee_blob(&chunked.id).await.unwrap();
        assert!(fetched.chunked);
        assert_eq!(fetched.iv, "");
        assert_eq!(fetched.expires_at, chunked.expires_at);
        assert_eq!(
            fetched.object_path(),
            format!("e2ee_chunked/{}", chunked.id)
        );
        assert_ne!(fetched.object_path(), E2EEBlob::s3_path(&chunked.id));

        // A stored path wins even where it is not under the chunked prefix
        let mut elsewhere = make_blob(SystemTime::now(), 10, vec![recipient("bob", "dev_b")]);
        elsewhere.path = Some("e2ee_chunked/SOMEOTHERSESSION".to_string());
        db.insert_e2ee_blob(&elsewhere).await.unwrap();
        assert_eq!(
            db.fetch_e2ee_blob(&elsewhere.id)
                .await
                .unwrap()
                .object_path(),
            "e2ee_chunked/SOMEOTHERSESSION"
        );

        let legacy = make_blob(SystemTime::now(), 10, vec![recipient("bob", "dev_b")]);
        db.insert_e2ee_blob(&legacy).await.unwrap();
        let fetched = db.fetch_e2ee_blob(&legacy.id).await.unwrap();
        assert_eq!(fetched.object_path(), format!("e2ee_{}", legacy.id));
        assert_eq!(fetched.object_path(), E2EEBlob::s3_path(&legacy.id));
    });
}

fn recipient(user_id: &str, device_id: &str) -> E2EEBlobRecipient {
    E2EEBlobRecipient {
        user_id: user_id.to_string(),
        device_id: device_id.to_string(),
        fetched: false,
        served: 0,
    }
}

#[tokio::test]
async fn blob_fetch_tracking_and_recipient_scoped_authz() {
    database_test!(|db| async move {
        let blob = make_blob(
            SystemTime::now(),
            1000,
            vec![
                recipient("bob", "dev_b1"),
                recipient("bob", "dev_b2"),
                recipient("alice", "dev_alice2"),
            ],
        );
        db.insert_e2ee_blob(&blob).await.unwrap();

        // Fetch authz is scoped to DECLARED recipient devices only — the
        // uploading device, a stranger, and a wrong device of a legitimate
        // recipient are all refused
        let fetched = db.fetch_e2ee_blob(&blob.id).await.unwrap();
        assert!(fetched.authorizes_fetch("bob", "dev_b1"));
        assert!(!fetched.authorizes_fetch("alice", "dev_alice"));
        assert!(!fetched.authorizes_fetch("mallory", "dev_m"));
        assert!(!fetched.authorizes_fetch("bob", "dev_b3"));

        // Marking a non-recipient fetched matches nothing (atomic filter)
        assert!(db
            .mark_e2ee_blob_fetched(&blob.id, "mallory", "dev_m")
            .await
            .is_err());

        // Per-device fetch tracking: fully_fetched flips only when EVERY
        // declared device has fetched
        let after = db
            .mark_e2ee_blob_fetched(&blob.id, "bob", "dev_b1")
            .await
            .unwrap();
        assert!(!after.fully_fetched());

        let after = db
            .mark_e2ee_blob_fetched(&blob.id, "bob", "dev_b2")
            .await
            .unwrap();
        assert!(!after.fully_fetched());

        let after = db
            .mark_e2ee_blob_fetched(&blob.id, "alice", "dev_alice2")
            .await
            .unwrap();
        assert!(after.fully_fetched());

        // Deletion (post-full-fetch or by the sweep) is idempotent
        assert!(db.delete_e2ee_blob(&blob.id).await.unwrap());
        assert!(!db.delete_e2ee_blob(&blob.id).await.unwrap());
        assert!(db.fetch_e2ee_blob(&blob.id).await.is_err());
    });
}

#[tokio::test]
async fn blob_key_id_round_trips() {
    database_test!(|db| async move {
        // A blob stored under a rotated file key fetches back with its key id
        let mut rotated = make_blob(SystemTime::now(), 1000, vec![recipient("bob", "dev_b")]);
        rotated.key_id = Some("k1".to_string());
        db.insert_e2ee_blob(&rotated).await.unwrap();
        let fetched = db.fetch_e2ee_blob(&rotated.id).await.unwrap();
        assert_eq!(fetched.key_id.as_deref(), Some("k1"));

        // A legacy blob (no key id) fetches back as None
        let legacy = make_blob(SystemTime::now(), 1000, vec![recipient("bob", "dev_b")]);
        db.insert_e2ee_blob(&legacy).await.unwrap();
        let fetched = db.fetch_e2ee_blob(&legacy.id).await.unwrap();
        assert_eq!(fetched.key_id, None);
    });
}

#[tokio::test]
async fn blob_ttl_sweep_is_size_tiered() {
    database_test!(|db| async move {
        let day_old = SystemTime::now() - Duration::from_secs(25 * 60 * 60);
        let month_old = SystemTime::now() - Duration::from_secs(31 * 24 * 60 * 60);

        let large_old = make_blob(
            day_old,
            E2EE_LARGE_BLOB_SIZE + 1,
            vec![recipient("bob", "dev_b")],
        );
        let small_old = make_blob(day_old, 1000, vec![recipient("bob", "dev_b")]);
        let small_ancient = make_blob(month_old, 1000, vec![recipient("bob", "dev_b")]);
        let large_fresh = make_blob(
            SystemTime::now(),
            E2EE_LARGE_BLOB_SIZE + 1,
            vec![recipient("bob", "dev_b")],
        );

        for blob in [&large_old, &small_old, &small_ancient, &large_fresh] {
            db.insert_e2ee_blob(blob).await.unwrap();
        }

        // The 24h sweep uses the large-size floor: it must catch ONLY the
        // day-old large blob — a small day-old blob is retained (30-day
        // tier) and a fresh large blob is untouched
        let threshold_24h =
            Ulid::from_datetime(SystemTime::now() - Duration::from_secs(24 * 60 * 60))
                .to_string();
        let expired = db
            .fetch_expired_e2ee_blobs(&threshold_24h, E2EE_LARGE_BLOB_SIZE as i64, None, true)
            .await
            .unwrap();
        assert_eq!(
            expired.iter().map(|b| b.id.as_str()).collect::<Vec<_>>(),
            vec![large_old.id.as_str()]
        );

        // The 30-day sweep (no size floor) catches only the ancient blob
        // (the large day-old one is handled by the tier above)
        let threshold_30d = Ulid::from_datetime(
            SystemTime::now() - Duration::from_secs(30 * 24 * 60 * 60),
        )
        .to_string();
        let expired = db
            .fetch_expired_e2ee_blobs(&threshold_30d, 0, None, true)
            .await
            .unwrap();
        assert_eq!(
            expired.iter().map(|b| b.id.as_str()).collect::<Vec<_>>(),
            vec![small_ancient.id.as_str()]
        );
    });
}

// ---------------------------------------------------------------------------
// Phase 4 slice 3: the served counter, the day counters, the bounded sweep
// listings and the unacked sum
// ---------------------------------------------------------------------------

/// The UTC day the counter tests use; its counters expire at the end of
/// 2026-12-15, which is `DAY_EXPIRES_MS`
const DAY: i32 = 20261213;
const DAY_EXPIRES_MS: i64 = 1_797_379_200_000;

fn is_invalid_operation(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::InvalidOperation)
}

fn is_internal_error(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::InternalError)
}

/// `seconds` after 2027-01-15T08:00:00Z
fn at(seconds: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH
        .checked_add(iso8601_timestamp::Duration::seconds(
            1_800_000_000 + seconds,
        ))
        .unwrap()
}

/// What the stored day counter `id` holds: (bytes, count, half_alerted,
/// full_alerted, expires_at in unix milliseconds). On Mongo `expires_at`
/// must be a BSON date.
async fn stored_day_counter(db: &Database, id: &str) -> Option<(i64, i64, bool, bool, i64)> {
    match db {
        Database::Reference(reference) => {
            reference
                .e2ee_day_counters
                .lock()
                .await
                .get(id)
                .map(|counter| {
                    (
                        counter.bytes,
                        counter.count,
                        counter.half_alerted,
                        counter.full_alerted,
                        counter
                            .expires_at
                            .duration_since(Timestamp::UNIX_EPOCH)
                            .whole_milliseconds() as i64,
                    )
                })
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>("e2ee_day_counters")
            .find_one(bson::doc! { "_id": id })
            .await
            .unwrap()
            .map(|row| {
                (
                    row.get_i64("bytes").expect("bytes is an Int64"),
                    row.get_i64("count").unwrap_or(0),
                    row.get_bool("half_alerted").unwrap_or(false),
                    row.get_bool("full_alerted").unwrap_or(false),
                    row.get_datetime("expires_at")
                        .expect("expires_at is a BSON date")
                        .timestamp_millis(),
                )
            }),
    }
}

/// A recipient entry written before `served` existed reads as 0, on the
/// blob row and inside a session's recipient list, and the first charge on
/// such a row starts from 0
#[tokio::test]
async fn recipient_served_absent_on_old_rows() {
    database_test!(|db| async move {
        assert_eq!(E2EE_SERVED_FACTOR, 4);

        let id = Ulid::new().to_string();
        put_raw_blob(
            &db,
            serde_json::json!({
                "_id": id,
                "uploader_user_id": "alice",
                "uploader_device_id": "dev_alice",
                "size": 1000,
                "bucket_id": "bucket",
                "iv": "",
                "path": format!("e2ee_chunked/{id}"),
                "chunked": true,
                "recipients": [
                    { "user_id": "bob", "device_id": "dev_b", "fetched": false }
                ]
            }),
        )
        .await;

        let fetched = db.fetch_e2ee_blob(&id).await.unwrap();
        assert_eq!(fetched.recipients[0].served, 0);
        assert_eq!(fetched.served_by("bob", "dev_b"), Some(0));
        assert_eq!(fetched.served_by("bob", "dev_other"), None);
        assert_eq!(fetched.served_by("mallory", "dev_b"), None);
        assert_eq!(fetched.served_cap(), 4000);
        assert_eq!(chunked_blob(i64::MAX).served_cap(), i64::MAX);

        assert_eq!(
            db.charge_e2ee_blob_served(&id, "bob", "dev_b", 600, 4000)
                .await
                .unwrap(),
            E2eeServedCharge::Charged { served_before: 0 }
        );
        assert_eq!(
            db.fetch_e2ee_blob(&id)
                .await
                .unwrap()
                .served_by("bob", "dev_b"),
            Some(600)
        );

        // A recipient as a slice-2 session row embeds it
        let old: E2EEBlobRecipient = serde_json::from_value(serde_json::json!({
            "user_id": "bob", "device_id": "dev_b", "fetched": true
        }))
        .expect("an old recipient decodes");
        assert_eq!(old.served, 0);
        assert!(old.fetched);
    });
}

/// Gate 9: a device that released the blob (`fetched`) is charged nothing
/// and reads as no recipient, while another device of the same user on the
/// same blob is still served. Control: drop the `fetched: false` condition
/// of the charge, or match it on another array entry.
#[tokio::test]
async fn served_charge_refuses_released_device() {
    database_test!(|db| async move {
        let mut blob = chunked_blob(1000);
        blob.recipients = vec![
            recipient("bob", "dev_b1"),
            recipient("bob", "dev_b2"),
            recipient("carol", "dev_c"),
        ];
        db.insert_e2ee_blob(&blob).await.unwrap();
        let cap = blob.served_cap();

        db.mark_e2ee_blob_fetched(&blob.id, "bob", "dev_b1")
            .await
            .unwrap();
        let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
        assert!(row.authorizes_fetch("bob", "dev_b1"));
        assert!(!row.authorizes_chunked_fetch("bob", "dev_b1"));
        assert!(row.authorizes_chunked_fetch("bob", "dev_b2"));
        assert!(row.authorizes_chunked_fetch("carol", "dev_c"));
        assert!(!row.authorizes_chunked_fetch("bob", "dev_c"));
        assert!(!row.authorizes_chunked_fetch("mallory", "dev_m"));

        // The released device, with an unreleased device beside it
        assert_eq!(
            db.charge_e2ee_blob_served(&blob.id, "bob", "dev_b1", 100, cap)
                .await
                .unwrap(),
            E2eeServedCharge::NotRecipient
        );
        let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
        for recipient in &row.recipients {
            assert_eq!(recipient.served, 0, "{recipient:?}");
        }

        // The unreleased one is charged, and only it
        assert_eq!(
            db.charge_e2ee_blob_served(&blob.id, "bob", "dev_b2", 100, cap)
                .await
                .unwrap(),
            E2eeServedCharge::Charged { served_before: 0 }
        );
        let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
        assert_eq!(row.served_by("bob", "dev_b1"), Some(0));
        assert_eq!(row.served_by("bob", "dev_b2"), Some(100));
        assert_eq!(row.served_by("carol", "dev_c"), Some(0));
        assert!(row.recipients[0].fetched);
        assert!(!row.recipients[1].fetched);

        // A stranger, a user and device from two different entries, and an
        // unknown blob all read the same
        for (blob_id, user_id, device_id) in [
            (blob.id.as_str(), "mallory", "dev_m"),
            (blob.id.as_str(), "bob", "dev_c"),
            (blob.id.as_str(), "carol", "dev_b2"),
            ("01UNKNOWNBLOB0000000000000", "bob", "dev_b2"),
        ] {
            assert_eq!(
                db.charge_e2ee_blob_served(blob_id, user_id, device_id, 100, cap)
                    .await
                    .unwrap(),
                E2eeServedCharge::NotRecipient,
                "{user_id} {device_id}"
            );
        }

        for bytes in [0, -1] {
            let error = db
                .charge_e2ee_blob_served(&blob.id, "bob", "dev_b2", bytes, cap)
                .await
                .unwrap_err();
            assert!(is_invalid_operation(&error), "{error:?}");
        }
        let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
        assert_eq!(row.served_by("bob", "dev_b2"), Some(100));
    });
}

/// F15: a device is charged up to the cap exactly and never past it, and a
/// refusal changes nothing; one device's total is no other device's
#[tokio::test]
async fn served_charge_refuses_past_cap() {
    database_test!(|db| async move {
        let mut blob = chunked_blob(1000);
        blob.recipients = vec![recipient("bob", "dev_b"), recipient("carol", "dev_c")];
        db.insert_e2ee_blob(&blob).await.unwrap();
        let cap = blob.served_cap();
        assert_eq!(cap, 4000);

        let charge = |bytes: i64| db.charge_e2ee_blob_served(&blob.id, "bob", "dev_b", bytes, cap);
        assert_eq!(
            charge(1000).await.unwrap(),
            E2eeServedCharge::Charged { served_before: 0 }
        );
        assert_eq!(
            charge(2500).await.unwrap(),
            E2eeServedCharge::Charged {
                served_before: 1000
            }
        );
        assert_eq!(charge(501).await.unwrap(), E2eeServedCharge::OverCap);
        assert_eq!(
            db.fetch_e2ee_blob(&blob.id)
                .await
                .unwrap()
                .served_by("bob", "dev_b"),
            Some(3500)
        );
        assert_eq!(
            charge(500).await.unwrap(),
            E2eeServedCharge::Charged {
                served_before: 3500
            }
        );
        assert_eq!(charge(1).await.unwrap(), E2eeServedCharge::OverCap);

        // More than the cap in one request, on a device served nothing
        assert_eq!(
            db.charge_e2ee_blob_served(&blob.id, "carol", "dev_c", 4001, cap)
                .await
                .unwrap(),
            E2eeServedCharge::OverCap
        );
        assert_eq!(
            db.charge_e2ee_blob_served(&blob.id, "carol", "dev_c", i64::MAX, cap)
                .await
                .unwrap(),
            E2eeServedCharge::OverCap
        );
        let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
        assert_eq!(row.served_by("bob", "dev_b"), Some(4000));
        assert_eq!(row.served_by("carol", "dev_c"), Some(0));

        // Bob at the cap does not use up Carol's
        assert_eq!(
            db.charge_e2ee_blob_served(&blob.id, "carol", "dev_c", 4000, cap)
                .await
                .unwrap(),
            E2eeServedCharge::Charged { served_before: 0 }
        );

        // Past the cap and not a recipient reads as not a recipient
        assert_eq!(
            db.charge_e2ee_blob_served(&blob.id, "mallory", "dev_m", 4001, cap)
                .await
                .unwrap(),
            E2eeServedCharge::NotRecipient
        );
    });
}

/// 64 racing charges of 100 bytes against room for 40: exactly 40 are
/// charged, each from a different total, and the device ends at the cap
#[tokio::test]
async fn served_charge_is_exact_under_races() {
    database_test!(|db| async move {
        let blob = chunked_blob(1000);
        db.insert_e2ee_blob(&blob).await.unwrap();
        let cap = blob.served_cap();

        let results = futures::future::join_all(
            (0..64).map(|_| db.charge_e2ee_blob_served(&blob.id, "bob", "dev_b", 100, cap)),
        )
        .await;

        let mut charged_from = BTreeSet::new();
        let mut refused = 0;
        for result in results {
            match result.unwrap() {
                E2eeServedCharge::Charged { served_before } => {
                    assert!(charged_from.insert(served_before), "{served_before} twice");
                }
                E2eeServedCharge::OverCap => refused += 1,
                E2eeServedCharge::NotRecipient => panic!("a declared recipient"),
            }
        }
        assert_eq!(
            charged_from,
            (0..40).map(|n| n * 100).collect::<BTreeSet<i64>>()
        );
        assert_eq!(refused, 24);
        assert_eq!(
            db.fetch_e2ee_blob(&blob.id)
                .await
                .unwrap()
                .served_by("bob", "dev_b"),
            Some(4000)
        );
    });
}

/// A conditional add happens only while the total stays within the budget:
/// of 32 racing adds of 100 against a budget of 1000 exactly 10 land, and
/// a refusal changes nothing
#[tokio::test]
async fn day_counter_conditional_add_never_passes_budget() {
    database_test!(|db| async move {
        let results = futures::future::join_all((0..32).map(|_| {
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY, 100, Some(1000))
        }))
        .await;

        let mut totals = BTreeSet::new();
        let mut refused = 0;
        for result in results {
            match result.unwrap() {
                Some(total) => assert!(totals.insert(total), "{total} twice"),
                None => refused += 1,
            }
        }
        assert_eq!(totals, (1..=10).map(|n| n * 100).collect::<BTreeSet<i64>>());
        assert_eq!(refused, 22);

        let held = || db.fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY);
        assert_eq!(held().await.unwrap(), 1000);

        // At the budget: one more byte is refused, nothing is
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY, 1, Some(1000))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY, 0, Some(1000))
                .await
                .unwrap(),
            Some(1000)
        );
        // A budget below what is held, and one below zero
        for budget in [500, 0, -1] {
            assert_eq!(
                db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY, 1, Some(budget))
                    .await
                    .unwrap(),
                None,
                "budget {budget}"
            );
        }
        assert_eq!(held().await.unwrap(), 1000);

        // More than the budget into no counter at all: refused, and no
        // counter is left behind
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Recipient, Some("bob"), DAY, 1001, Some(1000))
                .await
                .unwrap(),
            None
        );
        let bob = E2eeDayCounter::key(&E2eeDayScope::Recipient, Some("bob"), DAY);
        assert_eq!(stored_day_counter(&db, &bob).await, None);
        // The whole budget in one add fits
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Recipient, Some("bob"), DAY, 1000, Some(1000))
                .await
                .unwrap(),
            Some(1000)
        );

        // A negative add, a scope with the wrong user and a day that is
        // not a date are refused before any write
        for (scope, user_id, day, bytes) in [
            (E2eeDayScope::Sender, Some("alice"), DAY, -1),
            (E2eeDayScope::Fleet, Some("alice"), DAY, 1),
            (E2eeDayScope::Sender, None, DAY, 1),
            (E2eeDayScope::Recipient, Some(""), DAY, 1),
            (E2eeDayScope::Sender, Some("alice"), 20261340, 1),
            (E2eeDayScope::Sender, Some("alice"), 0, 1),
        ] {
            let error = db
                .add_e2ee_day_bytes(scope, user_id, day, bytes, None)
                .await
                .unwrap_err();
            assert!(
                is_invalid_operation(&error),
                "{scope:?} {user_id:?} {day} {bytes}: {error:?}"
            );
        }
        assert_eq!(held().await.unwrap(), 1000);
    });
}

/// An add without a budget always lands and answers the new total, racing
/// adds on a counter that does not exist yet included; a counter not
/// stored holds 0; each day is its own counter, stored with the scope, the
/// user and an expiry two days after the day ends
#[tokio::test]
async fn day_counter_unconditional_add_returns_total() {
    database_test!(|db| async move {
        let fleet = |day: i32, bytes: i64| {
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, day, bytes, None)
        };
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY)
                .await
                .unwrap(),
            0
        );
        assert_eq!(fleet(DAY, 5).await.unwrap(), Some(5));
        assert_eq!(fleet(DAY, 7).await.unwrap(), Some(12));
        assert_eq!(fleet(DAY, 0).await.unwrap(), Some(12));
        // Far past any budget a conditional add would take
        assert_eq!(
            fleet(DAY, 5_000_000_000_000).await.unwrap(),
            Some(5_000_000_000_012)
        );
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY)
                .await
                .unwrap(),
            5_000_000_000_012
        );

        // The next day starts from nothing
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY + 1)
                .await
                .unwrap(),
            0
        );
        let results = futures::future::join_all((0..32).map(|_| fleet(DAY + 1, 10))).await;
        let totals: BTreeSet<i64> = results
            .into_iter()
            .map(|result| result.unwrap().expect("no budget, never refused"))
            .collect();
        assert_eq!(totals, (1..=32).map(|n| n * 10).collect::<BTreeSet<i64>>());

        // What is stored: the expiry of each day, across a leap day and a
        // year end
        for (day, expires_ms) in [
            (DAY, DAY_EXPIRES_MS),
            (20240228, 1_709_337_600_000),
            (20261231, 1_798_934_400_000),
        ] {
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), day, 3, None)
                .await
                .unwrap();
            let id = E2eeDayCounter::key(&E2eeDayScope::Sender, Some("alice"), day);
            assert_eq!(
                stored_day_counter(&db, &id).await,
                Some((3, 0, false, false, expires_ms)),
                "{day}"
            );
        }
        let id = E2eeDayCounter::key(&E2eeDayScope::Fleet, None, DAY);
        assert_eq!(
            stored_day_counter(&db, &id).await,
            Some((5_000_000_000_012, 0, false, false, DAY_EXPIRES_MS))
        );

        match &db {
            Database::Reference(reference) => {
                let counters = reference.e2ee_day_counters.lock().await;
                let stored = &counters["fleet:20261213"];
                assert_eq!(stored.scope, E2eeDayScope::Fleet);
                assert_eq!(stored.user_id, None);
                assert_eq!(stored.day, DAY);
                let stored = &counters["s:5:alice:20261213"];
                assert_eq!(stored.scope, E2eeDayScope::Sender);
                assert_eq!(stored.user_id.as_deref(), Some("alice"));
                assert_eq!(stored.day, DAY);
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let counters = mongo.col::<bson::Document>("e2ee_day_counters");
                let stored = counters
                    .find_one(bson::doc! { "_id": "fleet:20261213" })
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(stored.get_str("scope"), Ok("Fleet")), "{stored}");
                assert!(matches!(stored.get_i32("day"), Ok(DAY)), "{stored}");
                assert!(!stored.contains_key("user_id"), "{stored}");
                let sender = counters
                    .find_one(bson::doc! { "_id": "s:5:alice:20261213" })
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(sender.get_str("scope"), Ok("Sender")), "{sender}");
                assert!(matches!(sender.get_str("user_id"), Ok("alice")), "{sender}");
            }
        }
    });
}

/// The four scopes, users and days never share a counter: the keys are
/// pinned, differ for every (scope, user, day) even when a user id is
/// built to look like another key's tail, and each stored counter holds
/// only its own bytes
#[tokio::test]
async fn day_counter_keys_never_collide() {
    database_test!(|db| async move {
        assert_eq!(
            E2eeDayCounter::key(&E2eeDayScope::Fleet, None, DAY),
            "fleet:20261213"
        );
        assert_eq!(
            E2eeDayCounter::key(&E2eeDayScope::Sender, Some("alice"), DAY),
            "s:5:alice:20261213"
        );
        assert_eq!(
            E2eeDayCounter::key(&E2eeDayScope::Recipient, Some("alice"), DAY),
            "r:5:alice:20261213"
        );
        assert_eq!(
            E2eeDayCounter::key(&E2eeDayScope::SelfAbort, Some("alice"), DAY),
            "a:5:alice:20261213"
        );

        let users = [
            "alice",
            "alic",
            "a",
            "1:a",
            "a:20261213",
            "alice:20261213",
            "5:alice",
            "fleet",
            "leet",
            "s:5:alice",
        ];
        let days = [DAY, DAY + 1, 2026121, 3];
        let mut keys = BTreeSet::new();
        let mut expected = 0;
        for day in days {
            assert!(keys.insert(E2eeDayCounter::key(&E2eeDayScope::Fleet, None, day)));
            expected += 1;
            for scope in [
                E2eeDayScope::Sender,
                E2eeDayScope::Recipient,
                E2eeDayScope::SelfAbort,
            ] {
                for user in users {
                    let key = E2eeDayCounter::key(&scope, Some(user), day);
                    assert!(keys.insert(key.clone()), "{key} twice");
                    expected += 1;
                }
            }
        }
        assert_eq!(keys.len(), expected);

        // Stored: one amount per counter, read back from that counter only
        let counters = [
            (E2eeDayScope::Fleet, None, DAY, 1),
            (E2eeDayScope::Fleet, None, DAY + 1, 2),
            (E2eeDayScope::Sender, Some("alice"), DAY, 4),
            (E2eeDayScope::Recipient, Some("alice"), DAY, 8),
            (E2eeDayScope::SelfAbort, Some("alice"), DAY, 16),
            (E2eeDayScope::Sender, Some("bob"), DAY, 32),
            (E2eeDayScope::Sender, Some("alice"), DAY + 1, 64),
            (E2eeDayScope::Sender, Some("alice:20261213"), 20261201, 128),
            (E2eeDayScope::Sender, Some("fleet"), DAY, 256),
        ];
        for (scope, user_id, day, bytes) in counters {
            assert_eq!(
                db.add_e2ee_day_bytes(scope, user_id, day, bytes, None)
                    .await
                    .unwrap(),
                Some(bytes)
            );
        }
        for (scope, user_id, day, bytes) in counters {
            assert_eq!(
                db.fetch_e2ee_day_bytes(scope, user_id, day).await.unwrap(),
                bytes,
                "{scope:?} {user_id:?} {day}"
            );
        }
    });
}

/// MONGODB only (the Reference map is typed and cannot hold one): a stored
/// counter whose `bytes` is missing, a string, a double or negative is an
/// error on the read and on a conditional add, never 0 and never a
/// refusal, and nothing is written to it. Control: read a malformed
/// `bytes` as 0.
#[tokio::test]
async fn malformed_day_counter_fails_closed() {
    database_test!(|db| async move {
        // An integer of either width is a count
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("good"), DAY, 7, None)
                .await
                .unwrap(),
            Some(7)
        );

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let counters = mongo.col::<bson::Document>("e2ee_day_counters");
            let expires_at = bson::DateTime::from_millis(4_102_444_800_000);
            let raw = |user: &str, bytes: Option<bson::Bson>| {
                let mut row = bson::doc! {
                    "_id": E2eeDayCounter::key(&E2eeDayScope::Sender, Some(user), DAY),
                    "scope": "Sender",
                    "user_id": user,
                    "day": DAY,
                    "expires_at": expires_at
                };
                if let Some(bytes) = bytes {
                    row.insert("bytes", bytes);
                }
                row
            };

            counters
                .insert_one(raw("narrow", Some(bson::Bson::Int32(9))))
                .await
                .unwrap();
            assert_eq!(
                db.fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some("narrow"), DAY)
                    .await
                    .unwrap(),
                9
            );

            let malformed = [
                ("missing", None),
                ("string", Some(bson::Bson::String("12".to_string()))),
                ("double", Some(bson::Bson::Double(1.5))),
                ("negative", Some(bson::Bson::Int64(-5))),
                ("null", Some(bson::Bson::Null)),
            ];
            for (user, bytes) in malformed {
                let row = raw(user, bytes);
                counters.insert_one(row.clone()).await.unwrap();

                let error = db
                    .fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some(user), DAY)
                    .await
                    .expect_err(user);
                assert!(is_internal_error(&error), "{user}: {error:?}");

                // Room for the add or not, the answer is the error
                for (bytes, budget) in [(1, 1_000_000), (1_000_001, 1_000_000)] {
                    let error = db
                        .add_e2ee_day_bytes(
                            E2eeDayScope::Sender,
                            Some(user),
                            DAY,
                            bytes,
                            Some(budget),
                        )
                        .await
                        .expect_err(user);
                    assert!(is_internal_error(&error), "{user}: {error:?}");
                }

                let stored = counters
                    .find_one(bson::doc! { "_id": row.get_str("_id").unwrap() })
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(stored, row, "{user}: a failed call wrote to the counter");
            }

            // An add without a budget cannot land on a string either
            assert!(db
                .add_e2ee_day_bytes(E2eeDayScope::Sender, Some("string"), DAY, 1, None)
                .await
                .is_err());

            // A self-abort count that is not a count
            let mut row = raw("abort", Some(bson::Bson::Int64(0)));
            row.insert(
                "_id",
                E2eeDayCounter::key(&E2eeDayScope::SelfAbort, Some("abort"), DAY),
            );
            row.insert("count", "3");
            counters.insert_one(row).await.unwrap();
            assert!(db
                .charge_e2ee_self_abort("abort", DAY, 100, 1)
                .await
                .is_err());
            assert_eq!(
                db.fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some("abort"), DAY)
                    .await
                    .unwrap(),
                0
            );
        }

        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some("good"), DAY)
                .await
                .unwrap(),
            7
        );
    });
}

/// Each of the day's two fleet alerts is claimed by exactly one of any
/// number of callers, only once the counter holds the threshold, and each
/// day has its own
#[tokio::test]
async fn fleet_alert_claimed_once_per_mark() {
    database_test!(|db| async move {
        let add = |day: i32, bytes: i64| {
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, day, bytes, None)
        };
        let race = |day: i32, full: bool, threshold: i64| {
            let db = &db;
            async move {
                futures::future::join_all(
                    (0..16).map(|_| db.claim_e2ee_fleet_alert(day, full, threshold)),
                )
                .await
                .into_iter()
                .filter(|claimed| *claimed.as_ref().unwrap())
                .count()
            }
        };

        // No counter yet: nothing to claim, whatever the threshold
        assert!(!db.claim_e2ee_fleet_alert(DAY, false, 0).await.unwrap());
        assert!(!db.claim_e2ee_fleet_alert(DAY, true, 0).await.unwrap());

        add(DAY, 499).await.unwrap();
        assert_eq!(race(DAY, false, 500).await, 0);
        add(DAY, 1).await.unwrap();
        assert_eq!(race(DAY, false, 500).await, 1);
        assert_eq!(race(DAY, false, 500).await, 0);
        assert!(!db.claim_e2ee_fleet_alert(DAY, false, 0).await.unwrap());

        // The cap mark is separate and still waits for its threshold
        assert_eq!(race(DAY, true, 1000).await, 0);
        add(DAY, 500).await.unwrap();
        assert_eq!(race(DAY, true, 1000).await, 1);
        assert_eq!(race(DAY, true, 1000).await, 0);
        assert!(!db.claim_e2ee_fleet_alert(DAY, true, 0).await.unwrap());

        let id = E2eeDayCounter::key(&E2eeDayScope::Fleet, None, DAY);
        assert_eq!(
            stored_day_counter(&db, &id).await,
            Some((1000, 0, true, true, DAY_EXPIRES_MS))
        );
        // A claimed alert does not disturb the counter
        assert_eq!(add(DAY, 1).await.unwrap(), Some(1001));

        // The next day has both marks unclaimed; a refused chunked fetch
        // claims the cap mark with threshold 0
        add(DAY + 1, 1).await.unwrap();
        assert_eq!(race(DAY + 1, true, 0).await, 1);
        assert_eq!(race(DAY + 1, false, 2).await, 0);
        assert_eq!(race(DAY + 1, false, 1).await, 1);

        // Only the fleet counter carries alerts
        db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY + 2, 1000, None)
            .await
            .unwrap();
        assert!(!db.claim_e2ee_fleet_alert(DAY + 2, false, 1).await.unwrap());

        let error = db
            .claim_e2ee_fleet_alert(20261340, true, 0)
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
    });
}

/// The direct counter takes no budget and never refuses: every add lands
/// and answers the new total, racing adds on a counter that does not exist
/// yet included, also far past any mark and after both alerts were
/// claimed. It is stored like every other day counter: its scope, no user
/// and an expiry two days after the day ends (a BSON date on Mongo, read by
/// the TTL index).
#[tokio::test]
async fn direct_day_counter_adds_and_never_refuses() {
    database_test!(|db| async move {
        let direct = |day: i32, bytes: i64| {
            db.add_e2ee_day_bytes(E2eeDayScope::Direct, None, day, bytes, None)
        };
        let held = |day: i32| db.fetch_e2ee_day_bytes(E2eeDayScope::Direct, None, day);

        assert_eq!(held(DAY).await.unwrap(), 0);
        assert_eq!(direct(DAY, 5).await.unwrap(), Some(5));
        assert_eq!(direct(DAY, 7).await.unwrap(), Some(12));
        assert_eq!(direct(DAY, 0).await.unwrap(), Some(12));
        // Far past any mark an alert would use
        assert_eq!(
            direct(DAY, 5_000_000_000_000).await.unwrap(),
            Some(5_000_000_000_012)
        );
        assert_eq!(held(DAY).await.unwrap(), 5_000_000_000_012);

        // Both alerts claimed: the counter still takes every add
        assert!(db
            .claim_e2ee_day_alert(E2eeDayScope::Direct, DAY, false, 1)
            .await
            .unwrap());
        assert!(db
            .claim_e2ee_day_alert(E2eeDayScope::Direct, DAY, true, 1)
            .await
            .unwrap());
        assert_eq!(direct(DAY, 1).await.unwrap(), Some(5_000_000_000_013));

        // The next day starts from nothing, and racing adds all land
        assert_eq!(held(DAY + 1).await.unwrap(), 0);
        let results = futures::future::join_all((0..32).map(|_| direct(DAY + 1, 10))).await;
        let totals: BTreeSet<i64> = results
            .into_iter()
            .map(|result| result.unwrap().expect("no budget, never refused"))
            .collect();
        assert_eq!(totals, (1..=32).map(|n| n * 10).collect::<BTreeSet<i64>>());
        assert_eq!(held(DAY + 1).await.unwrap(), 320);

        // What is stored, the expiry across a leap day included
        assert_eq!(
            stored_day_counter(&db, "direct:20261213").await,
            Some((5_000_000_000_013, 0, true, true, DAY_EXPIRES_MS))
        );
        assert_eq!(
            stored_day_counter(&db, "direct:20261214").await,
            Some((320, 0, false, false, DAY_EXPIRES_MS + 86_400_000))
        );
        assert_eq!(direct(20240228, 3).await.unwrap(), Some(3));
        assert_eq!(
            stored_day_counter(&db, "direct:20240228").await,
            Some((3, 0, false, false, 1_709_337_600_000))
        );

        match &db {
            Database::Reference(reference) => {
                let counters = reference.e2ee_day_counters.lock().await;
                let stored = &counters["direct:20261213"];
                assert_eq!(stored.scope, E2eeDayScope::Direct);
                assert_eq!(stored.user_id, None);
                assert_eq!(stored.day, DAY);
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let stored = mongo
                    .col::<bson::Document>("e2ee_day_counters")
                    .find_one(bson::doc! { "_id": "direct:20261213" })
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(stored.get_str("scope"), Ok("Direct")), "{stored}");
                assert!(matches!(stored.get_i32("day"), Ok(DAY)), "{stored}");
                assert!(!stored.contains_key("user_id"), "{stored}");
                assert!(stored.get_datetime("expires_at").is_ok(), "{stored}");
            }
        }
    });
}

/// The direct counter is keyed `direct:{day}`, apart from the fleet key and
/// from every user-scoped key, and takes no user: a call that names one, a
/// day that is not a date and a negative add are refused before any write
#[tokio::test]
async fn direct_day_counter_key_and_user_rules() {
    database_test!(|db| async move {
        assert_eq!(
            E2eeDayCounter::key(&E2eeDayScope::Direct, None, DAY),
            "direct:20261213"
        );

        let users = [
            "direct",
            "irect",
            "d",
            "direct:20261213",
            "6:direct",
            "fleet",
            "alice",
        ];
        let mut keys = BTreeSet::new();
        let mut expected = 0;
        for day in [DAY, DAY + 1, 2026121, 3] {
            assert!(keys.insert(E2eeDayCounter::key(&E2eeDayScope::Direct, None, day)));
            assert!(keys.insert(E2eeDayCounter::key(&E2eeDayScope::Fleet, None, day)));
            expected += 2;
            for scope in [
                E2eeDayScope::Sender,
                E2eeDayScope::Recipient,
                E2eeDayScope::SelfAbort,
            ] {
                for user in users {
                    let key = E2eeDayCounter::key(&scope, Some(user), day);
                    assert!(keys.insert(key.clone()), "{key} twice");
                    expected += 1;
                }
            }
        }
        assert_eq!(keys.len(), expected);

        let refused: [(Option<&str>, i32, i64); 5] = [
            (Some("alice"), DAY, 1),
            (Some(""), DAY, 1),
            (None, 20261340, 1),
            (None, 0, 1),
            (None, DAY, -1),
        ];
        for (user_id, day, bytes) in refused {
            let error = db
                .add_e2ee_day_bytes(E2eeDayScope::Direct, user_id, day, bytes, None)
                .await
                .unwrap_err();
            assert!(
                is_invalid_operation(&error),
                "add {user_id:?} {day} {bytes}: {error:?}"
            );
        }
        for (user_id, day) in [(Some("alice"), DAY), (Some(""), DAY), (None, 20261340)] {
            let error = db
                .fetch_e2ee_day_bytes(E2eeDayScope::Direct, user_id, day)
                .await
                .unwrap_err();
            assert!(
                is_invalid_operation(&error),
                "fetch {user_id:?} {day}: {error:?}"
            );
        }
        assert_eq!(stored_day_counter(&db, "direct:20261213").await, None);

        // Without a user it is one counter, and a user named like it keeps
        // their own
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Direct, None, DAY, 1, None)
                .await
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("direct"), DAY, 64, None)
                .await
                .unwrap(),
            Some(64)
        );
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Direct, None, DAY)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some("direct"), DAY)
                .await
                .unwrap(),
            64
        );
    });
}

/// Each of the day's two direct alerts is claimed by exactly one of any
/// number of callers, only once the direct counter holds the threshold,
/// and each day has its own. Scopes that carry no alert are refused.
#[tokio::test]
async fn direct_alert_claimed_exactly_once() {
    database_test!(|db| async move {
        let add = |day: i32, bytes: i64| {
            db.add_e2ee_day_bytes(E2eeDayScope::Direct, None, day, bytes, None)
        };
        let claim = |day: i32, full: bool, threshold: i64| {
            db.claim_e2ee_day_alert(E2eeDayScope::Direct, day, full, threshold)
        };
        let race = |day: i32, full: bool, threshold: i64| {
            let db = &db;
            async move {
                futures::future::join_all((0..16).map(|_| {
                    db.claim_e2ee_day_alert(E2eeDayScope::Direct, day, full, threshold)
                }))
                .await
                .into_iter()
                .filter(|claimed| *claimed.as_ref().unwrap())
                .count()
            }
        };

        // No counter yet: nothing to claim, whatever the threshold
        assert!(!claim(DAY, false, 0).await.unwrap());
        assert!(!claim(DAY, true, 0).await.unwrap());
        assert_eq!(stored_day_counter(&db, "direct:20261213").await, None);

        add(DAY, 499).await.unwrap();
        assert_eq!(race(DAY, false, 500).await, 0);
        add(DAY, 1).await.unwrap();
        assert_eq!(race(DAY, false, 500).await, 1);
        assert_eq!(race(DAY, false, 500).await, 0);
        assert!(!claim(DAY, false, 0).await.unwrap());

        // The full mark is separate and still waits for its threshold
        assert_eq!(race(DAY, true, 1000).await, 0);
        add(DAY, 500).await.unwrap();
        assert_eq!(race(DAY, true, 1000).await, 1);
        assert_eq!(race(DAY, true, 1000).await, 0);
        assert!(!claim(DAY, true, 0).await.unwrap());

        assert_eq!(
            stored_day_counter(&db, "direct:20261213").await,
            Some((1000, 0, true, true, DAY_EXPIRES_MS))
        );
        // A claimed alert does not disturb the counter
        assert_eq!(add(DAY, 1).await.unwrap(), Some(1001));

        // The next day has both marks unclaimed
        add(DAY + 1, 1).await.unwrap();
        assert_eq!(race(DAY + 1, true, 2).await, 0);
        assert_eq!(race(DAY + 1, true, 1).await, 1);
        assert_eq!(race(DAY + 1, false, 1).await, 1);
        assert_eq!(race(DAY + 1, false, 0).await, 0);

        // A user's counter of that day is not the direct counter
        db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some("alice"), DAY + 2, 1000, None)
            .await
            .unwrap();
        assert!(!claim(DAY + 2, false, 1).await.unwrap());

        // Only the fleet and direct counters carry alerts
        for scope in [
            E2eeDayScope::Sender,
            E2eeDayScope::Recipient,
            E2eeDayScope::SelfAbort,
        ] {
            for full in [false, true] {
                let error = db
                    .claim_e2ee_day_alert(scope, DAY + 2, full, 0)
                    .await
                    .unwrap_err();
                assert!(is_invalid_operation(&error), "{scope:?}: {error:?}");
            }
        }
        let alice = E2eeDayCounter::key(&E2eeDayScope::Sender, Some("alice"), DAY + 2);
        assert_eq!(
            stored_day_counter(&db, &alice).await,
            Some((1000, 0, false, false, DAY_EXPIRES_MS + 2 * 86_400_000))
        );

        let error = claim(20261340, true, 0).await.unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
    });
}

/// The direct and fleet counters of one day are two rows: an add or a
/// claim on one neither creates nor changes the other, in both directions
#[tokio::test]
async fn direct_counter_does_not_touch_fleet() {
    database_test!(|db| async move {
        let next_expires_ms = DAY_EXPIRES_MS + 86_400_000;

        // Direct first: bytes and both alerts
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Direct, None, DAY, 1000, None)
                .await
                .unwrap(),
            Some(1000)
        );
        for full in [false, true] {
            assert!(db
                .claim_e2ee_day_alert(E2eeDayScope::Direct, DAY, full, 1000)
                .await
                .unwrap());
        }
        assert_eq!(stored_day_counter(&db, "fleet:20261213").await, None);
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY)
                .await
                .unwrap(),
            0
        );
        // No fleet counter to claim on, and a claim never creates one
        for full in [false, true] {
            assert!(!db.claim_e2ee_fleet_alert(DAY, full, 0).await.unwrap());
            assert!(!db
                .claim_e2ee_day_alert(E2eeDayScope::Fleet, DAY, full, 0)
                .await
                .unwrap());
        }
        assert_eq!(stored_day_counter(&db, "fleet:20261213").await, None);

        // A fleet add under a budget sees none of the direct bytes, and the
        // fleet row starts with its own unclaimed alerts
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, 1000, Some(1000))
                .await
                .unwrap(),
            Some(1000)
        );
        assert_eq!(
            stored_day_counter(&db, "fleet:20261213").await,
            Some((1000, 0, false, false, DAY_EXPIRES_MS))
        );
        assert_eq!(
            stored_day_counter(&db, "direct:20261213").await,
            Some((1000, 0, true, true, DAY_EXPIRES_MS))
        );

        // The reverse on the next day: fleet first
        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY + 1, 700, None)
                .await
                .unwrap(),
            Some(700)
        );
        for full in [false, true] {
            assert!(db.claim_e2ee_fleet_alert(DAY + 1, full, 700).await.unwrap());
        }
        assert_eq!(stored_day_counter(&db, "direct:20261214").await, None);
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::Direct, None, DAY + 1)
                .await
                .unwrap(),
            0
        );
        for full in [false, true] {
            assert!(!db
                .claim_e2ee_day_alert(E2eeDayScope::Direct, DAY + 1, full, 0)
                .await
                .unwrap());
        }
        assert_eq!(stored_day_counter(&db, "direct:20261214").await, None);

        assert_eq!(
            db.add_e2ee_day_bytes(E2eeDayScope::Direct, None, DAY + 1, 5, None)
                .await
                .unwrap(),
            Some(5)
        );
        assert_eq!(
            stored_day_counter(&db, "direct:20261214").await,
            Some((5, 0, false, false, next_expires_ms))
        );
        assert_eq!(
            stored_day_counter(&db, "fleet:20261214").await,
            Some((700, 0, true, true, next_expires_ms))
        );
    });
}

/// `claim_e2ee_fleet_alert` is what it was: it claims on the fleet counter
/// only, once per mark at the threshold, whatever the direct counter of
/// that day holds; `claim_e2ee_day_alert` with `Fleet` is the same claim on
/// the same flags
#[tokio::test]
async fn fleet_alert_unchanged() {
    database_test!(|db| async move {
        let add = |day: i32, bytes: i64| {
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, day, bytes, None)
        };
        let race = |day: i32, full: bool, threshold: i64| {
            let db = &db;
            async move {
                futures::future::join_all(
                    (0..16).map(|_| db.claim_e2ee_fleet_alert(day, full, threshold)),
                )
                .await
                .into_iter()
                .filter(|claimed| *claimed.as_ref().unwrap())
                .count()
            }
        };

        // A direct counter far past the threshold is not the fleet counter
        db.add_e2ee_day_bytes(E2eeDayScope::Direct, None, DAY, 1_000_000, None)
            .await
            .unwrap();
        assert!(!db.claim_e2ee_fleet_alert(DAY, false, 0).await.unwrap());
        assert!(!db.claim_e2ee_fleet_alert(DAY, true, 0).await.unwrap());

        add(DAY, 499).await.unwrap();
        assert_eq!(race(DAY, false, 500).await, 0);
        add(DAY, 1).await.unwrap();
        assert_eq!(race(DAY, false, 500).await, 1);
        assert_eq!(race(DAY, false, 500).await, 0);

        assert_eq!(race(DAY, true, 1000).await, 0);
        add(DAY, 500).await.unwrap();
        assert_eq!(race(DAY, true, 1000).await, 1);
        assert_eq!(race(DAY, true, 1000).await, 0);

        assert_eq!(
            stored_day_counter(&db, "fleet:20261213").await,
            Some((1000, 0, true, true, DAY_EXPIRES_MS))
        );
        // None of it reached the direct counter
        assert_eq!(
            stored_day_counter(&db, "direct:20261213").await,
            Some((1_000_000, 0, false, false, DAY_EXPIRES_MS))
        );

        // One flag per mark, whichever op claims it
        add(DAY + 1, 10).await.unwrap();
        assert!(db
            .claim_e2ee_day_alert(E2eeDayScope::Fleet, DAY + 1, false, 10)
            .await
            .unwrap());
        assert!(!db.claim_e2ee_fleet_alert(DAY + 1, false, 0).await.unwrap());
        assert!(!db
            .claim_e2ee_day_alert(E2eeDayScope::Fleet, DAY + 1, true, 11)
            .await
            .unwrap());
        assert!(db.claim_e2ee_fleet_alert(DAY + 1, true, 10).await.unwrap());
        assert!(!db
            .claim_e2ee_day_alert(E2eeDayScope::Fleet, DAY + 1, true, 0)
            .await
            .unwrap());
        assert_eq!(
            stored_day_counter(&db, "fleet:20261214").await,
            Some((10, 0, true, true, DAY_EXPIRES_MS + 86_400_000))
        );

        let error = db
            .claim_e2ee_fleet_alert(20261340, true, 0)
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
    });
}

/// HOLD-LOOP, DM kind: every self-abort is counted, the first `free` of a
/// UTC day are not charged and every later one is charged exactly its
/// bytes, also when they race
#[tokio::test]
async fn self_abort_charge_is_exact_under_races() {
    database_test!(|db| async move {
        let results = futures::future::join_all(
            (0..32).map(|_| db.charge_e2ee_self_abort("alice", DAY, 1000, 3)),
        )
        .await;
        let charged = results
            .into_iter()
            .filter(|charged| *charged.as_ref().unwrap())
            .count();
        assert_eq!(charged, 29);

        let alice = E2eeDayCounter::key(&E2eeDayScope::SelfAbort, Some("alice"), DAY);
        assert_eq!(
            stored_day_counter(&db, &alice).await,
            Some((29_000, 32, false, false, DAY_EXPIRES_MS))
        );
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some("alice"), DAY)
                .await
                .unwrap(),
            29_000
        );

        // One free abort: the first is free whatever its size, and its
        // counter already reads as 0 bytes; the second is charged
        let bob = || db.fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some("bob"), DAY);
        assert_eq!(bob().await.unwrap(), 0);
        assert!(!db
            .charge_e2ee_self_abort("bob", DAY, 5_000_076_316, 1)
            .await
            .unwrap());
        assert_eq!(bob().await.unwrap(), 0);
        assert!(db
            .charge_e2ee_self_abort("bob", DAY, 5_000_076_316, 1)
            .await
            .unwrap());
        assert_eq!(bob().await.unwrap(), 5_000_076_316);
        assert!(db.charge_e2ee_self_abort("bob", DAY, 100, 1).await.unwrap());
        assert_eq!(bob().await.unwrap(), 5_000_076_416);

        // The next UTC day starts with its free abort again
        assert!(!db
            .charge_e2ee_self_abort("bob", DAY + 1, 100, 1)
            .await
            .unwrap());
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some("bob"), DAY + 1)
                .await
                .unwrap(),
            0
        );

        // No free abort at all charges the first one
        assert!(db.charge_e2ee_self_abort("carol", DAY, 7, 0).await.unwrap());
        assert_eq!(
            db.fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some("carol"), DAY)
                .await
                .unwrap(),
            7
        );

        // The self-abort counter is not the user's sender or recipient one
        for scope in [E2eeDayScope::Sender, E2eeDayScope::Recipient] {
            assert_eq!(
                db.fetch_e2ee_day_bytes(scope, Some("alice"), DAY)
                    .await
                    .unwrap(),
                0
            );
        }
        assert_eq!(
            stored_day_counter(&db, &alice).await,
            Some((29_000, 32, false, false, DAY_EXPIRES_MS))
        );

        let error = db
            .charge_e2ee_self_abort("alice", DAY, -1, 3)
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        let error = db.charge_e2ee_self_abort("", DAY, 1, 3).await.unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
    });
}

fn ids(blobs: &[E2EEBlob]) -> Vec<&str> {
    blobs.iter().map(|blob| blob.id.as_str()).collect()
}

/// F5: the one-shot large sweep is a bounded size range that never lists a
/// chunked blob, whatever its size; a row written before `chunked` existed
/// is a one-shot blob; the backstop call still lists everything
#[tokio::test]
async fn expired_range_is_bounded_and_skips_chunked() {
    database_test!(|db| async move {
        assert_eq!(E2EE_ONE_SHOT_SWEEP_MAX, 91_000_000);
        let large = E2EE_LARGE_BLOB_SIZE as i64;
        let one_shot = |size: i64| {
            make_blob(
                SystemTime::now(),
                size as isize,
                vec![recipient("bob", "dev_b")],
            )
        };

        let small = one_shot(1000);
        let at_floor = one_shot(large);
        let over_floor = one_shot(large + 1);
        let at_max = one_shot(E2EE_ONE_SHOT_SWEEP_MAX);
        let over_max = one_shot(E2EE_ONE_SHOT_SWEEP_MAX + 1);
        let chunked_in_range = chunked_blob(50_000_000);
        let chunked_5gb = chunked_blob(5_000_076_316);
        for blob in [
            &small,
            &at_floor,
            &over_floor,
            &at_max,
            &over_max,
            &chunked_in_range,
            &chunked_5gb,
        ] {
            db.insert_e2ee_blob(blob).await.unwrap();
        }
        let old_row = Ulid::new().to_string();
        put_raw_blob(
            &db,
            serde_json::json!({
                "_id": old_row,
                "uploader_user_id": "alice",
                "uploader_device_id": "dev_alice",
                "size": large + 2,
                "bucket_id": "bucket",
                "iv": "iv",
                "recipients": [
                    { "user_id": "bob", "device_id": "dev_b", "fetched": false }
                ]
            }),
        )
        .await;

        let threshold = later_ulid();
        let listed = |min_size: i64, max_size: Option<i64>, include_chunked: bool| {
            let db = &db;
            let threshold = &threshold;
            async move {
                let blobs = db
                    .fetch_expired_e2ee_blobs(threshold, min_size, max_size, include_chunked)
                    .await
                    .unwrap();
                let listed: Vec<String> = blobs.into_iter().map(|blob| blob.id).collect();
                let mut ordered = listed.clone();
                ordered.sort_unstable();
                assert_eq!(listed, ordered, "ordered by id");
                listed
            }
        };
        let expect = |blobs: &[&String]| -> Vec<String> {
            let mut ids: Vec<String> = blobs.iter().map(|id| id.to_string()).collect();
            ids.sort_unstable();
            ids
        };

        // The large pass as crond runs it
        assert_eq!(
            listed(large, Some(E2EE_ONE_SHOT_SWEEP_MAX), false).await,
            expect(&[&over_floor.id, &at_max.id, &old_row])
        );
        // Without the upper bound, still no chunked blob
        assert_eq!(
            listed(large, None, false).await,
            expect(&[&over_floor.id, &at_max.id, &over_max.id, &old_row])
        );
        // The bound alone does not keep a chunked blob of one-shot size out
        assert_eq!(
            listed(large, Some(E2EE_ONE_SHOT_SWEEP_MAX), true).await,
            expect(&[&over_floor.id, &at_max.id, &old_row, &chunked_in_range.id])
        );
        // The backstop call lists every row
        assert_eq!(listed(0, None, true).await.len(), 8);
        assert_eq!(
            listed(0, None, false).await,
            expect(&[
                &small.id,
                &at_floor.id,
                &over_floor.id,
                &at_max.id,
                &over_max.id,
                &old_row
            ])
        );

        // Nothing is older than a threshold an hour back
        let hour_ago =
            Ulid::from_datetime(SystemTime::now() - Duration::from_secs(60 * 60)).to_string();
        assert!(db
            .fetch_expired_e2ee_blobs(&hour_ago, 0, None, true)
            .await
            .unwrap()
            .is_empty());
    });
}

/// The chunked sweep lists by the stored `expires_at`, strictly before
/// `now`, oldest expiry first with the id breaking a tie and the limit
/// cutting the tail. The id's age plays no part: a month-old id with a
/// later expiry is not listed, a fresh id with a past expiry is. One-shot
/// blobs and a chunked row without an expiry are never listed.
#[tokio::test]
async fn expired_chunked_listing_follows_expires_at() {
    database_test!(|db| async move {
        let chunked_until = |expires_at: Option<Timestamp>| {
            let mut blob = chunked_blob(1000);
            blob.expires_at = expires_at;
            blob
        };
        let first = chunked_until(Some(at(5)));
        let second = chunked_until(Some(at(10)));
        let third = chunked_until(Some(at(20)));
        let tie_a = chunked_until(Some(at(30)));
        let tie_b = chunked_until(Some(at(30)));
        let no_expiry = chunked_until(None);
        let mut one_shot = make_blob(SystemTime::now(), 1000, vec![recipient("bob", "dev_b")]);
        one_shot.expires_at = Some(at(1));
        let mut old_id = chunked_until(Some(at(1000)));
        old_id.id = Ulid::from_datetime(SystemTime::now() - Duration::from_secs(31 * 24 * 60 * 60))
            .to_string();
        for blob in [
            &third, &tie_b, &first, &no_expiry, &one_shot, &tie_a, &old_id, &second,
        ] {
            db.insert_e2ee_blob(blob).await.unwrap();
        }
        let (tie_low, tie_high) = if tie_a.id < tie_b.id {
            (&tie_a, &tie_b)
        } else {
            (&tie_b, &tie_a)
        };

        let listed = |now: Timestamp, limit: i64| {
            let db = &db;
            async move {
                db.fetch_expired_chunked_e2ee_blobs(now, limit)
                    .await
                    .unwrap()
            }
        };

        assert!(listed(at(5), 500).await.is_empty());
        assert_eq!(ids(&listed(at(6), 500).await), vec![first.id.as_str()]);
        // Strictly before `now`
        assert_eq!(ids(&listed(at(10), 500).await), vec![first.id.as_str()]);
        assert_eq!(
            ids(&listed(at(11), 500).await),
            vec![first.id.as_str(), second.id.as_str()]
        );
        let all = [
            first.id.as_str(),
            second.id.as_str(),
            third.id.as_str(),
            tie_low.id.as_str(),
            tie_high.id.as_str(),
        ];
        assert_eq!(ids(&listed(at(100), 500).await), all);
        // The row comes back whole
        assert_eq!(listed(at(6), 500).await, vec![first.clone()]);

        // The limit keeps the head of the order
        assert_eq!(ids(&listed(at(100), 2).await), all[..2]);
        assert_eq!(ids(&listed(at(100), 4).await), all[..4]);
        assert_eq!(ids(&listed(at(100), 5).await), all);
        assert!(listed(at(100), 0).await.is_empty());
        assert!(listed(at(100), -1).await.is_empty());

        // The month-old id is listed only once its own expiry has passed
        assert!(!ids(&listed(at(1000), 500).await).contains(&old_id.id.as_str()));
        let late = listed(at(1001), 500).await;
        assert_eq!(late.len(), 6);
        assert_eq!(late[5].id, old_id.id);

        // A removed row leaves the listing
        db.delete_e2ee_blob(&first.id).await.unwrap();
        assert_eq!(ids(&listed(at(100), 500).await), all[1..]);
    });
}

/// OD4: the unacked sum is the `size` of every chunked row the user
/// uploaded, whoever has fetched it, and of nothing else: not a one-shot
/// blob, not another uploader's row, not a row that is gone
#[tokio::test]
async fn unacked_sum_counts_only_chunked_rows_of_uploader() {
    database_test!(|db| async move {
        let sum = |user: &'static str| {
            let db = &db;
            async move {
                db.sum_unacked_chunked_e2ee_blob_bytes(user, &[])
                    .await
                    .unwrap()
            }
        };
        assert_eq!(sum("alice").await, 0);

        let big = chunked_blob(5_000_076_316);
        let mut two_devices = chunked_blob(100);
        two_devices.recipients = vec![recipient("bob", "dev_b1"), recipient("bob", "dev_b2")];
        let one_shot = make_blob(SystemTime::now(), 1000, vec![recipient("bob", "dev_b")]);
        let mut bobs = chunked_blob(7);
        bobs.uploader_user_id = "bob".to_string();
        // Alice is a recipient of this one, not its uploader
        bobs.recipients = vec![recipient("alice", "dev_alice")];
        for blob in [&big, &two_devices, &one_shot, &bobs] {
            db.insert_e2ee_blob(blob).await.unwrap();
        }

        assert_eq!(sum("alice").await, 5_000_076_416);
        assert_eq!(sum("bob").await, 7);
        assert_eq!(sum("carol").await, 0);
        assert_eq!(sum("").await, 0);

        // A row counts until it is gone, however many devices acked
        db.mark_e2ee_blob_fetched(&two_devices.id, "bob", "dev_b1")
            .await
            .unwrap();
        assert_eq!(sum("alice").await, 5_000_076_416);
        // Bytes served do not change what is stored
        db.charge_e2ee_blob_served(&big.id, "bob", "dev_b", 1000, big.served_cap())
            .await
            .unwrap();
        assert_eq!(sum("alice").await, 5_000_076_416);

        db.delete_e2ee_blob(&two_devices.id).await.unwrap();
        assert_eq!(sum("alice").await, 5_000_076_316);
        db.delete_e2ee_blob(&big.id).await.unwrap();
        assert_eq!(sum("alice").await, 0);
        assert_eq!(sum("bob").await, 7);
    });
}

/// 9.1: rows named in `exclude_ids` are left out of the sum, so a session
/// that is completing and the blob minted from it (same id) count once
#[tokio::test]
async fn unacked_sum_excludes_listed_ids() {
    database_test!(|db| async move {
        let (a, b, c) = (chunked_blob(10), chunked_blob(20), chunked_blob(40));
        let mut bobs = chunked_blob(80);
        bobs.uploader_user_id = "bob".to_string();
        let one_shot = make_blob(SystemTime::now(), 1000, vec![recipient("bob", "dev_b")]);
        for blob in [&a, &b, &c, &bobs, &one_shot] {
            db.insert_e2ee_blob(blob).await.unwrap();
        }

        let sum = |user: &'static str, exclude: Vec<&E2EEBlob>| {
            let db = &db;
            let exclude: Vec<String> = exclude.into_iter().map(|blob| blob.id.clone()).collect();
            async move {
                db.sum_unacked_chunked_e2ee_blob_bytes(user, &exclude)
                    .await
                    .unwrap()
            }
        };

        assert_eq!(sum("alice", vec![]).await, 70);
        assert_eq!(sum("alice", vec![&a]).await, 60);
        assert_eq!(sum("alice", vec![&a, &c]).await, 20);
        assert_eq!(sum("alice", vec![&c, &a, &a]).await, 20);
        assert_eq!(sum("alice", vec![&a, &b, &c]).await, 0);

        // Ids that are not her chunked rows exclude nothing
        assert_eq!(sum("alice", vec![&bobs, &one_shot]).await, 70);
        assert_eq!(
            db.sum_unacked_chunked_e2ee_blob_bytes(
                "alice",
                &["01UNKNOWNBLOB0000000000000".to_string(), String::new()]
            )
            .await
            .unwrap(),
            70
        );
        // Her ids exclude nothing of Bob's
        assert_eq!(sum("bob", vec![&a, &b, &c]).await, 80);
        assert_eq!(sum("bob", vec![&bobs]).await, 0);
    });
}

// ---------------------------------------------------------------------------
// 6.3 "Device revocation" (S2-D17a, #202, #219): the pending passes around
// the delete while `formats_v2` is on, and the S1 revocation while it is off
// ---------------------------------------------------------------------------

const CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
const SERVER: &str = "01HZXSERVERSERVERSERVERSER";
const OWNER: &str = "01HZXAAAAAAAAAAAAAAAAAAAAA";
const MEMBER: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";
/// The device that signs the channel's stored list
const SIGNER_DEVICE: &str = "00112233445566778899aabbccddeeff";
const OWNER_DEVICE_2: &str = "0123456789abcdef0123456789abcdef";
const MEMBER_DEVICE: &str = "ffeeddccbbaa99887766554433221100";
const MEMBER_DEVICE_2: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";

fn member_device(user_id: &str, device_id: &str) -> MlsMemberDevice {
    MlsMemberDevice {
        user_id: user_id.to_string(),
        device_id: device_id.to_string(),
    }
}

/// A stored identity for a fixed device id (the delete only needs the row)
fn identity_of(user_id: &str, device_id: &str) -> E2EEIdentity {
    let mut identity = make_device(user_id).identity;
    identity.id = E2EEIdentity::composite_id(user_id, device_id);
    identity.device_id = device_id.to_string();
    identity
}

fn key_package(user_id: &str, device_id: &str) -> MlsKeyPackage {
    MlsKeyPackage {
        id: MlsKeyPackage::composite_id(user_id, device_id, "kp0"),
        user_id: user_id.to_string(),
        device_id: device_id.to_string(),
        key_package_ref: "kp0".to_string(),
        key_package: "b3BhcXVl".to_string(),
        mls_signature_key: "c2lna2V5".to_string(),
        binding_signature: "c2ln".to_string(),
        last_resort: false,
        expires_at: Timestamp::now_utc()
            .checked_add(iso8601_timestamp::Duration::days(30))
            .unwrap(),
        created_at: Timestamp::now_utc(),
    }
}

/// The genesis list (seats only the owner, signed on `SIGNER_DEVICE`) in
/// the format the configured `formats_v2` lets protect take (7.1, #218)
async fn genesis_list() -> SeatListSubmission {
    let formats_v2 = revolt_config::config()
        .await
        .features
        .protected_channels
        .formats_v2;
    let body = SeatListBody {
        channel_id: CHANNEL.to_string(),
        version: 1,
        device_cap: 5,
        issued_at: 1_790_812_800_000,
        signer_user_id: OWNER.to_string(),
        signer_device_id: SIGNER_DEVICE.to_string(),
        seats: vec![OWNER.to_string()],
        v2: formats_v2.then(|| SeatListV2Lines {
            authority_sha256: None,
            history: SeatListHistory::Visible,
            history_boundary: None,
            pre_history: SeatListPreHistory::Kept,
            group_salt: "a0".repeat(32),
        }),
    };
    SeatListSubmission {
        body: body.build().unwrap(),
        // The DB layer checks the encoding only; the route verifies it
        signature: format!("B{}", "A".repeat(85)),
        signer_device_id: SIGNER_DEVICE.to_string(),
        handover: None,
        authority: None,
    }
}

const GROUP_ID_BYTE: &str = "a1";

/// `CHANNEL` protected (seats: the owner) with an open Text group created
/// by `SIGNER_DEVICE` holding `members`
async fn protected_channel_with_group(db: &Database, members: Vec<MlsMemberDevice>) {
    let server: Server = serde_json::from_value(serde_json::json!({
        "_id": SERVER,
        "owner": OWNER,
        "name": "protected",
        "channels": [],
        "default_permissions": 0,
    }))
    .unwrap();
    db.insert_server(&server).await.unwrap();
    for user in [OWNER, MEMBER] {
        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: SERVER.to_string(),
                user: user.to_string(),
            },
            ..Default::default()
        })
        .await
        .unwrap();
    }
    db.insert_channel(&Channel::TextChannel {
        id: CHANNEL.to_string(),
        server: SERVER.to_string(),
        name: "protected".to_string(),
        description: None,
        icon: None,
        last_message_id: None,
        default_permissions: None,
        role_permissions: HashMap::new(),
        nsfw: false,
        spoiler: false,
        voice: None,
        slowmode: None,
        announcement: None,
        protected: false,
        protected_history: None,
        no_text: false,
    })
    .await
    .unwrap();
    db.upsert_channel_entitlement(
        &ChannelEntitlement {
            id: Ulid::new().to_string(),
            channel_id: CHANNEL.to_string(),
            server_id: SERVER.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            slot_cap: 10,
            device_cap: None,
            state: ChannelEntitlementState::Active,
            granted_by: "admin".to_string(),
            created_at: Timestamp::now_utc(),
            server_scope: false,
        },
        Timestamp::now_utc(),
    )
    .await
    .unwrap();
    db.protect_channel(CHANNEL, &genesis_list().await, Timestamp::now_utc())
        .await
        .unwrap();

    let creator = member_device(OWNER, SIGNER_DEVICE);
    let group = MlsGroup {
        id: GROUP_ID_BYTE.repeat(32),
        channel_id: CHANNEL.to_string(),
        open: true,
        created_by: creator.clone(),
        created_at: Timestamp::now_utc(),
        current_epoch: 0,
        members: vec![creator],
        closed_at: None,
        superseded_by: None,
        // Server-owned Text fields: create_text_mls_group sets them
        kind: MlsGroupKind::Call,
        generation: Some(0),
        seat_list_ad_sha256: None,
        pending_removals: vec![],
        member_added: vec![],
        pending_device_removals: vec![],
        signer_lost: None,
        rejoin_readd: vec![],
        history_visible_at_create: None,
    };
    db.create_text_mls_group(&group, None).await.unwrap();
    set_group_members(db, members).await;
}

/// Test-only roster edit of the open Text group on both drivers (the Text
/// commit path that really changes `members` belongs to the mls models)
async fn set_group_members(db: &Database, members: Vec<MlsMemberDevice>) {
    let group_id = GROUP_ID_BYTE.repeat(32);
    match db {
        Database::Reference(reference) => {
            reference
                .mls_groups
                .lock()
                .await
                .get_mut(&group_id)
                .expect("group")
                .members = members;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let members: Vec<bson::Document> = members
                .iter()
                .map(|member| doc! { "user_id": &member.user_id, "device_id": &member.device_id })
                .collect();
            let result = mongo
                .col::<bson::Document>("mls_groups")
                .update_one(
                    doc! { "_id": &group_id },
                    doc! { "$set": { "members": members } },
                )
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

async fn open_text_group(db: &Database) -> MlsGroup {
    db.fetch_seat_list_snapshot(CHANNEL)
        .await
        .unwrap()
        .text_group
        .expect("an open Text group")
}

/// The `(user, device)` pairs queued on the open Text group
async fn pending_devices(db: &Database) -> Vec<(String, String)> {
    open_text_group(db)
        .await
        .pending_device_removals
        .into_iter()
        .map(|entry| (entry.user_id, entry.device_id))
        .collect()
}

fn pending(user_id: &str, device_id: &str) -> (String, String) {
    (user_id.to_string(), device_id.to_string())
}

/// Revoke with `formats_v2` as given, recording what would be published as
/// `(topic, event JSON)`
async fn revoke_recording(
    db: &Database,
    user_id: &str,
    device_id: &str,
    formats_v2: bool,
) -> (revolt_result::Result<bool>, Vec<(String, String)>) {
    let mut sent = Vec::new();
    let result = E2EEIdentity::revoke_device_publishing(
        db,
        user_id,
        device_id,
        formats_v2,
        false,
        |topic, event: EventV1| {
            sent.push((topic, serde_json::to_string(&event).unwrap()));
            std::future::ready(())
        },
    )
    .await;
    (result, sent)
}

/// `ProtectedChannelChanged { scope: [text_group] }` for `CHANNEL` on the
/// CHANNEL topic (7.5: viewers only). The exact topic rules out the user's
/// own topics (`{user}`, `{user}!`) and the server topic (`{server}u`), and
/// the exact JSON rules out any user or device id in the payload.
fn text_group_changed() -> (String, String) {
    (
        CHANNEL.to_string(),
        format!(r#"{{"type":"ProtectedChannelChanged","id":"{CHANNEL}","scope":["text_group"]}}"#),
    )
}

async fn identity_exists(db: &Database, user_id: &str, device_id: &str) -> bool {
    db.fetch_e2ee_identity(user_id, device_id).await.is_ok()
}

/// A member device of an open Text group: queued (never `signer_lost`),
/// deleted, and the channel announced once on its own topic; a repeat
/// revocation queues and announces nothing more. Controls: publish on the
/// user topic; skip the first pass.
#[tokio::test]
async fn revoking_a_member_device_queues_it_and_announces_the_channel() {
    database_test!(|db| async move {
        protected_channel_with_group(
            &db,
            vec![
                member_device(OWNER, SIGNER_DEVICE),
                member_device(MEMBER, MEMBER_DEVICE),
            ],
        )
        .await;
        db.insert_e2ee_identity(&identity_of(MEMBER, MEMBER_DEVICE))
            .await
            .unwrap();
        db.insert_mls_key_packages(&[key_package(MEMBER, MEMBER_DEVICE)])
            .await
            .unwrap();

        let (result, sent) = revoke_recording(&db, MEMBER, MEMBER_DEVICE, true).await;
        assert!(result.unwrap(), "the device existed");
        assert_eq!(sent, vec![text_group_changed()]);
        assert_eq!(
            pending_devices(&db).await,
            vec![pending(MEMBER, MEMBER_DEVICE)]
        );
        assert_eq!(open_text_group(&db).await.signer_lost, None);
        assert!(!identity_exists(&db, MEMBER, MEMBER_DEVICE).await);
        assert_eq!(
            db.count_mls_key_packages(MEMBER, MEMBER_DEVICE)
                .await
                .unwrap(),
            0
        );

        // Idempotent: nothing left to delete, nothing new to queue or say
        let before = open_text_group(&db).await.pending_device_removals;
        let (result, sent) = revoke_recording(&db, MEMBER, MEMBER_DEVICE, true).await;
        assert!(!result.unwrap());
        assert!(sent.is_empty(), "{sent:?}");
        assert_eq!(open_text_group(&db).await.pending_device_removals, before);
    });
}

/// S2-D15: revoking the device that signed the stored list sets the open
/// group's `signer_lost` and never queues it; the channel is announced.
#[tokio::test]
async fn revoking_the_list_signer_device_sets_signer_lost_never_an_entry() {
    database_test!(|db| async move {
        protected_channel_with_group(
            &db,
            vec![
                member_device(OWNER, SIGNER_DEVICE),
                member_device(OWNER, OWNER_DEVICE_2),
            ],
        )
        .await;
        db.insert_e2ee_identity(&identity_of(OWNER, SIGNER_DEVICE))
            .await
            .unwrap();

        let (result, sent) = revoke_recording(&db, OWNER, SIGNER_DEVICE, true).await;
        assert!(result.unwrap());
        assert_eq!(sent, vec![text_group_changed()]);
        let group = open_text_group(&db).await;
        assert!(group.pending_device_removals.is_empty());
        let lost = group.signer_lost.expect("signer_lost");
        assert_eq!(
            (lost.user_id.as_str(), lost.device_id.as_str(), lost.cause),
            (OWNER, SIGNER_DEVICE, MlsSignerLostCause::DeviceRevoked)
        );
        assert!(!identity_exists(&db, OWNER, SIGNER_DEVICE).await);
    });
}

/// No Text group holds the device: the S1 result, no event
#[tokio::test]
async fn revoking_a_device_in_no_text_group_is_the_s1_revocation() {
    database_test!(|db| async move {
        db.insert_e2ee_identity(&identity_of(MEMBER, MEMBER_DEVICE))
            .await
            .unwrap();
        db.insert_mls_key_packages(&[key_package(MEMBER, MEMBER_DEVICE)])
            .await
            .unwrap();

        let (result, sent) = revoke_recording(&db, MEMBER, MEMBER_DEVICE, true).await;
        assert!(result.unwrap());
        assert!(sent.is_empty(), "{sent:?}");
        assert!(!identity_exists(&db, MEMBER, MEMBER_DEVICE).await);
        assert_eq!(
            db.count_mls_key_packages(MEMBER, MEMBER_DEVICE)
                .await
                .unwrap(),
            0
        );

        let (result, sent) = revoke_recording(&db, MEMBER, MEMBER_DEVICE, true).await;
        assert!(!result.unwrap());
        assert!(sent.is_empty(), "{sent:?}");
    });
}

/// Pass (3): a Text commit that added the device after pass (1) (nothing
/// to queue then) and before the delete is caught after the delete, and
/// its channel is collected for the announcement. With the flag off the
/// same sequence queues nothing. Control: drop the second pass.
#[tokio::test]
async fn the_second_pass_catches_a_device_added_after_the_first() {
    database_test!(|db| async move {
        protected_channel_with_group(&db, vec![member_device(OWNER, SIGNER_DEVICE)]).await;
        for device_id in [MEMBER_DEVICE, MEMBER_DEVICE_2] {
            db.insert_e2ee_identity(&identity_of(MEMBER, device_id))
                .await
                .unwrap();
        }

        let mut changed = BTreeSet::new();
        for device_id in [MEMBER_DEVICE, MEMBER_DEVICE_2] {
            E2EEIdentity::pending_device_pass(&db, MEMBER, device_id, &mut changed)
                .await
                .unwrap();
        }
        assert!(changed.is_empty(), "not members yet: {changed:?}");

        // The Adds land between the first pass and the delete
        set_group_members(
            &db,
            vec![
                member_device(OWNER, SIGNER_DEVICE),
                member_device(MEMBER, MEMBER_DEVICE),
                member_device(MEMBER, MEMBER_DEVICE_2),
            ],
        )
        .await;

        // Flag off: the S1 delete only
        assert!(E2EEIdentity::delete_revoked_device(
            &db,
            MEMBER,
            MEMBER_DEVICE_2,
            false,
            false,
            &mut changed
        )
        .await
        .unwrap());
        assert!(changed.is_empty(), "{changed:?}");
        assert!(pending_devices(&db).await.is_empty());

        // Flag on: the second pass queues it
        assert!(E2EEIdentity::delete_revoked_device(
            &db,
            MEMBER,
            MEMBER_DEVICE,
            true,
            false,
            &mut changed
        )
        .await
        .unwrap());
        assert_eq!(changed, BTreeSet::from([CHANNEL.to_string()]));
        assert_eq!(
            pending_devices(&db).await,
            vec![pending(MEMBER, MEMBER_DEVICE)]
        );
        assert!(!identity_exists(&db, MEMBER, MEMBER_DEVICE).await);
    });
}

/// #219: with `formats_v2` off a revocation is the S1 one: no entry, no
/// `signer_lost` (even for the list signer), no event; the device and its
/// KeyPackages are deleted as before. Control: drop the flag check.
#[tokio::test]
async fn with_formats_v2_off_a_revocation_writes_nothing_protected() {
    database_test!(|db| async move {
        protected_channel_with_group(
            &db,
            vec![
                member_device(OWNER, SIGNER_DEVICE),
                member_device(MEMBER, MEMBER_DEVICE),
            ],
        )
        .await;
        for (user_id, device_id) in [(MEMBER, MEMBER_DEVICE), (OWNER, SIGNER_DEVICE)] {
            db.insert_e2ee_identity(&identity_of(user_id, device_id))
                .await
                .unwrap();
            db.insert_mls_key_packages(&[key_package(user_id, device_id)])
                .await
                .unwrap();

            let (result, sent) = revoke_recording(&db, user_id, device_id, false).await;
            assert!(result.unwrap(), "{device_id}");
            assert!(sent.is_empty(), "{device_id}: {sent:?}");
            assert!(!identity_exists(&db, user_id, device_id).await);
            assert_eq!(
                db.count_mls_key_packages(user_id, device_id).await.unwrap(),
                0
            );
        }
        let group = open_text_group(&db).await;
        assert!(group.pending_device_removals.is_empty());
        assert_eq!(group.signer_lost, None);
    });
}

/// 7.1 (#219): `revoke_device` reads `formats_v2` from the config. The
/// suite runs it with the test config (off); run it once more with
/// `REVOLT__FEATURES__PROTECTED_CHANNELS__FORMATS_V2=true` for the on side.
#[tokio::test]
async fn revoke_device_reads_formats_v2_from_the_config() {
    database_test!(|db| async move {
        let formats_v2 = revolt_config::config()
            .await
            .features
            .protected_channels
            .formats_v2;
        protected_channel_with_group(
            &db,
            vec![
                member_device(OWNER, SIGNER_DEVICE),
                member_device(MEMBER, MEMBER_DEVICE),
            ],
        )
        .await;
        db.insert_e2ee_identity(&identity_of(MEMBER, MEMBER_DEVICE))
            .await
            .unwrap();

        assert!(E2EEIdentity::revoke_device(&db, MEMBER, MEMBER_DEVICE)
            .await
            .unwrap());
        let expected = if formats_v2 {
            vec![pending(MEMBER, MEMBER_DEVICE)]
        } else {
            vec![]
        };
        assert_eq!(pending_devices(&db).await, expected);
        assert!(!identity_exists(&db, MEMBER, MEMBER_DEVICE).await);
    });
}

/// A failed pending pass fails the revocation closed. Pass (1): nothing is
/// deleted and nothing announced. Pass (3) (the device is already gone):
/// the error is still returned. Only Mongo can fail the pass (a stored list
/// row whose id is not a string fails the signer read); the Reference
/// driver's pass cannot fail, so this test checks nothing there.
#[tokio::test]
async fn a_failed_pending_pass_fails_the_revocation_closed() {
    database_test!(|db| async move {
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            mongo
                .col::<bson::Document>("channel_seat_lists")
                .insert_one(doc! {
                    "_id": 7_i64,
                    "signer_user_id": MEMBER,
                    "signer_device_id": MEMBER_DEVICE,
                })
                .await
                .unwrap();
            db.insert_e2ee_identity(&identity_of(MEMBER, MEMBER_DEVICE))
                .await
                .unwrap();
            db.insert_mls_key_packages(&[key_package(MEMBER, MEMBER_DEVICE)])
                .await
                .unwrap();

            // Pass (1) fails: the device and its KeyPackages stay
            let (result, sent) = revoke_recording(&db, MEMBER, MEMBER_DEVICE, true).await;
            assert!(result.is_err());
            assert!(sent.is_empty(), "{sent:?}");
            assert!(identity_exists(&db, MEMBER, MEMBER_DEVICE).await);
            assert_eq!(
                db.count_mls_key_packages(MEMBER, MEMBER_DEVICE)
                    .await
                    .unwrap(),
                1
            );

            // Pass (3) fails after the delete: still an error
            let mut changed = BTreeSet::new();
            assert!(E2EEIdentity::delete_revoked_device(
                &db,
                MEMBER,
                MEMBER_DEVICE,
                true,
                false,
                &mut changed
            )
            .await
            .is_err());
            assert!(!identity_exists(&db, MEMBER, MEMBER_DEVICE).await);

            // With the flag off the pass never runs
            db.insert_e2ee_identity(&identity_of(MEMBER, MEMBER_DEVICE))
                .await
                .unwrap();
            let (result, _) = revoke_recording(&db, MEMBER, MEMBER_DEVICE, false).await;
            assert!(result.unwrap());
        }
    });
}

// ---------------------------------------------------------------------------
// Phase 4 slice 3: a stored `served` that is not a count
// ---------------------------------------------------------------------------

/// MONGODB only (the Reference row is typed and cannot hold one): a
/// recipient entry whose `served` is a string, a double, negative or null
/// is an error on the charge, never 0, `OverCap` or `NotRecipient`, whether
/// or not the add would fit, and the row is left exactly as stored. Another
/// device's entry on the same row is still charged. Control: read a
/// malformed `served` as 0.
#[tokio::test]
async fn served_malformed_fails_closed() {
    database_test!(|db| async move {
        // An integer that is not negative is a count
        let good = chunked_blob(1000);
        db.insert_e2ee_blob(&good).await.unwrap();
        assert_eq!(
            db.charge_e2ee_blob_served(&good.id, "bob", "dev_b", 7, 4000)
                .await
                .unwrap(),
            E2eeServedCharge::Charged { served_before: 0 }
        );

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let blobs = mongo.col::<bson::Document>("e2ee_blobs");
            let malformed = [
                ("string", bson::Bson::String("12".to_string())),
                ("double", bson::Bson::Double(1.5)),
                ("whole double", bson::Bson::Double(12.0)),
                ("negative", bson::Bson::Int64(-5)),
                ("negative narrow", bson::Bson::Int32(-5)),
                ("null", bson::Bson::Null),
            ];
            for (shape, served) in malformed {
                let id = Ulid::new().to_string();
                let row = bson::doc! {
                    "_id": id.as_str(),
                    "uploader_user_id": "alice",
                    "uploader_device_id": "dev_alice",
                    "size": 1000_i64,
                    "bucket_id": "bucket",
                    "iv": "",
                    "path": format!("e2ee_chunked/{id}"),
                    "chunked": true,
                    "recipients": [
                        {
                            "user_id": "bob",
                            "device_id": "dev_b",
                            "fetched": false,
                            "served": served.clone()
                        },
                        {
                            "user_id": "carol",
                            "device_id": "dev_c",
                            "fetched": false,
                            "served": 10_i64
                        }
                    ]
                };
                blobs.insert_one(row.clone()).await.unwrap();

                // Room for the add, exactly none, or more than the cap in
                // one request: the answer is the error
                for bytes in [1, 4000, 4001] {
                    let error = db
                        .charge_e2ee_blob_served(&id, "bob", "dev_b", bytes, 4000)
                        .await
                        .expect_err(shape);
                    assert!(is_internal_error(&error), "{shape} {bytes}: {error:?}");
                }

                let stored = blobs
                    .find_one(bson::doc! { "_id": id.as_str() })
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(stored, row, "{shape}: a failed charge wrote to the row");

                // The other device's entry is a count and is charged
                assert_eq!(
                    db.charge_e2ee_blob_served(&id, "carol", "dev_c", 5, 4000)
                        .await
                        .unwrap(),
                    E2eeServedCharge::Charged { served_before: 10 },
                    "{shape}"
                );
                let stored = blobs
                    .find_one(bson::doc! { "_id": id.as_str() })
                    .await
                    .unwrap()
                    .unwrap();
                let entries = stored.get_array("recipients").unwrap();
                assert_eq!(
                    entries[0].as_document().unwrap().get("served"),
                    Some(&served),
                    "{shape}"
                );
                assert_eq!(
                    entries[1].as_document().unwrap().get("served"),
                    Some(&bson::Bson::Int64(15)),
                    "{shape}"
                );

                // Only `served` stood in the way: as a count of either
                // width the same entry is charged from it
                let result = blobs
                    .update_one(
                        bson::doc! { "_id": id.as_str() },
                        bson::doc! { "$set": { "recipients.0.served": 7_i32 } },
                    )
                    .await
                    .unwrap();
                assert_eq!(result.matched_count, 1);
                assert_eq!(
                    db.charge_e2ee_blob_served(&id, "bob", "dev_b", 3, 4000)
                        .await
                        .unwrap(),
                    E2eeServedCharge::Charged { served_before: 7 },
                    "{shape}"
                );
            }
        }

        assert_eq!(
            db.fetch_e2ee_blob(&good.id)
                .await
                .unwrap()
                .served_by("bob", "dev_b"),
            Some(7)
        );
    });
}
