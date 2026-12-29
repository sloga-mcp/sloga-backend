//! Protected-channel data-layer tests (design section 11, the data-layer
//! obligations on `channel_entitlements`, `channel_seats`,
//! `channel_seat_lists` and the seat-list writes to `mls_groups`).
//!
//! The pure tests pin the 4.1 body and the 3.12.1 commit AD to the section 5
//! vectors. The `database_test!` tests must pass under BOTH
//! `TEST_DB=REFERENCE` and `TEST_DB=MONGODB` (never run without `TEST_DB`:
//! that is production).

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::ErrorType;
use sha2::{Digest, Sha256};

use super::ops::SeatListFlags;
use crate::{
    channel_seats_used, check_channel_launchable, check_channel_protectable,
    check_channel_wipeable, check_protect_genesis_history, check_removal_reason,
    check_seat_list_authority, check_seat_list_history_lines, check_seat_list_v2_lines,
    seat_list_history_visible, ulid_time, HistoryWipe, Message, MlsHistoryLink, PartialChannel,
    ProtectedHistory, MAX_BOUNDARY_CLOCK_SKEW_MS,
};
use crate::{
    plan_seat_list_write, prepare_text_group, resolve_signer_lost,
    retain_member_pending_device_removals, seat_list_removed_users, text_group_id_v2,
    text_group_id_v2_input, AuthorityOwnerDevice, AuthorityUserDevice, Channel, ChannelAuthority,
    ChannelAuthorityBody, ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState,
    ChannelSeat, Database, E2EEContentType, E2EEEnvelope, HandoverBody, Member, MemberCompositeKey,
    MlsGroup, MlsGroupCreateOutcome, MlsGroupKind, MlsMemberAdded, MlsMemberDevice,
    MlsPendingDeviceRemoval, MlsPendingRemoval, MlsRejoinReadd, MlsSignerLost, MlsSignerLostCause,
    SeatList, SeatListBody, SeatListHistory, SeatListPreHistory, SeatListSubmission,
    SeatListV2Lines, SeatListWriteDecision, SeatListWriteInput, SeatListWriteKind,
    SeatListWritePlan, SeatReleaseCause, Server, SignedAuthority, SignedHandover,
    SignerLostResolution, SuccessionStatement, TextGroupCreator, TextJoinPayload,
    E2EE_PROTOCOL_VERSION, MAX_COMMIT_AD_LEN, MAX_SEAT_LIST_HANDOVERS, MAX_TEXT_GROUP_GENERATION,
    MAX_TEXT_GROUP_GENERATION_V2, PROTECTED_SCOPE_SEATS, PROTECTED_SCOPE_TEXT_GROUP,
    SEAT_COOLDOWN_DAYS,
};

// Section 5.1 inputs
const CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
const USER_A: &str = "01HZXAAAAAAAAAAAAAAAAAAAAA";
const USER_B: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";
const USER_C: &str = "01HZXCCCCCCCCCCCCCCCCCCCCC";
const DEVICE_A: &str = "00112233445566778899aabbccddeeff";
const DEVICE_A2: &str = "0123456789abcdef0123456789abcdef";
const DEVICE_B: &str = "ffeeddccbbaa99887766554433221100";
const SERVER: &str = "01HZXSERVERSERVERSERVERSER";

/// The `X-Audit-Log-Reason` every seat PUT here carries unless a test is
/// about step 4d (a list that releases anyone needs one)
const SEAT_PUT_REASON: &str = "seat list test";

// Section 5.3 / 5.4 / 5.7 vectors
const VECTOR_BODY: &str = "sloga-seat-list-v1\nv:1\nchannel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3\nversion:3\ndevice_cap:5\nissued_at:1790812800000\nsigner_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA\nsigner_device_id:00112233445566778899aabbccddeeff\nseats:01HZXAAAAAAAAAAAAAAAAAAAAA,01HZXBBBBBBBBBBBBBBBBBBBBB,01HZXCCCCCCCCCCCCCCCCCCCCC";
const VECTOR_BODY_SHA256: &str = "1d4a02cc0065715b926db563902ca4a6bc7961cb6bd832a9f03544ab59bf7b48";
const VECTOR_SIGNATURE: &str =
    "HtbS6jbLvwSZxAe4i2a4lwmKhv4hM+3NkMY1EuwRaPyv9kI3x/3t1SsalteuxoxmG4YFczXUA77134HTJwLRCA";
const VECTOR_HANDOVER_BODY: &str = "sloga-owner-handover-v1\nv:1\nchannel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3\nfrom_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA\nfrom_device_id:00112233445566778899aabbccddeeff\nfrom_identity_key:A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg\nto_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA\nto_device_id:0123456789abcdef0123456789abcdef\nto_identity_key:zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o\nissued_at:1790812800000";
const VECTOR_HANDOVER_SIGNATURE: &str =
    "JKnYtaiK/i3tYSxV71XoXyz9l0XaDsWIhzoCu8s9IuTdmFmWX5BNtoEhpt+v9gSvhE+nqS2/kZEA0CX6giR6BA";
const VECTOR_COMMIT_AD_HEX: [&str; 6] = [
    "0017736c6f67612d746578742d636f6d6d69742d61642d7631",
    "011e736c6f67612d736561742d6c6973742d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a76657273696f6e3a330a6465766963655f6361703a350a6973737565645f61743a313739303831323830303030300a7369676e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a73656174733a3031485a584141414141414141414141414141414141414141412c3031485a584242424242424242424242424242424242424242422c3031485a58434343434343434343434343434343434343434343",
    "00401ed6d2ea36cbbf0499c407b88b66b897098a86fe2133edcd90c63512ec1168fcaff64237c7fdedd52b1a96d7aec68c661b86057335d403bef5df81d32702d108",
    "0001",
    "017f736c6f67612d6f776e65722d68616e646f7665722d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a66726f6d5f757365725f69643a3031485a584141414141414141414141414141414141414141410a66726f6d5f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a66726f6d5f6964656e746974795f6b65793a41364548762f504f454c3464634e3059353076416d57666b316a436270513166486479475a424a564d62670a746f5f757365725f69643a3031485a584141414141414141414141414141414141414141410a746f5f6465766963655f69643a30313233343536373839616263646566303132333435363738396162636465660a746f5f6964656e746974795f6b65793a7a52537a663556756c5447552f332b334f7a3242334d5668316870314f416c4c664434615a44376c38366f0a6973737565645f61743a31373930383132383030303030",
    "004024a9d8b5a88afe2ded612c55ef55e85f2cfd9745da0ec588873a02bbcb3d22e4dd9859965f904db68121a6dfaff604af844fa7a92dbf919100d025fa82247a04",
];
const VECTOR_COMMIT_AD_SHA256: &str =
    "9cc01bfe85923de2a68126c90f891806c0ced23191dc1b44c0d02edb0a4b0ea4";

// Section 5.2 identity keys (owner seed, new owner seed)
const OWNER_IDENTITY_KEY: &str = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
const NEW_OWNER_IDENTITY_KEY: &str = "zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Fixed, whole-millisecond base time: Mongo stores Int64 milliseconds, so
/// sub-millisecond `now_utc()` values would not round-trip
fn at(days: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH
        .checked_add(Duration::milliseconds(1_790_812_800_000))
        .and_then(|base| base.checked_add(Duration::days(days)))
        .unwrap()
}

fn numbered_user(n: u32) -> String {
    format!("01HZX{n:021}")
}

/// A canonical unpadded b64 encoding of 64 bytes (the DB layer only checks
/// the encoding; signatures are verified by the route)
fn signature(n: i64) -> String {
    let alphabet = b"BCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    format!(
        "{}{}",
        alphabet[n as usize % alphabet.len()] as char,
        "A".repeat(85)
    )
}

fn body_with(version: i64, issued_at: i64, seats: &[&str]) -> String {
    SeatListBody {
        channel_id: CHANNEL.to_string(),
        version,
        device_cap: 5,
        issued_at,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        seats: seats.iter().map(|seat| seat.to_string()).collect(),
        v2: None,
    }
    .build()
    .unwrap()
}

fn submit(version: i64, seats: &[&str]) -> SeatListSubmission {
    SeatListSubmission {
        body: body_with(version, 1_790_812_800_000, seats),
        signature: signature(version),
        signer_device_id: DEVICE_A.to_string(),
        handover: None,
        authority: None,
    }
}

fn device(user_id: &str, device_id: &str) -> MlsMemberDevice {
    MlsMemberDevice {
        user_id: user_id.to_string(),
        device_id: device_id.to_string(),
    }
}

fn text_group(id_byte: u8, creator: &MlsMemberDevice, generation: u32) -> MlsGroup {
    MlsGroup {
        id: format!("{id_byte:02x}").repeat(32),
        channel_id: CHANNEL.to_string(),
        open: true,
        created_by: creator.clone(),
        created_at: at(0),
        current_epoch: 0,
        members: vec![creator.clone()],
        closed_at: None,
        superseded_by: None,
        // Server-owned Text fields: create_text_mls_group sets them
        kind: MlsGroupKind::Call,
        generation: Some(generation),
        seat_list_ad_sha256: None,
        pending_removals: vec![],
        member_added: vec![],
        pending_device_removals: vec![],
        signer_lost: None,
        rejoin_readd: vec![],
        history_visible_at_create: None,
    }
}

fn text_channel(last_message_id: Option<String>) -> Channel {
    Channel::TextChannel {
        id: CHANNEL.to_string(),
        server: SERVER.to_string(),
        name: "protected".to_string(),
        description: None,
        icon: None,
        last_message_id,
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
    }
}

fn entitlement(slot_cap: u32) -> ChannelEntitlement {
    ChannelEntitlement {
        id: ulid::Ulid::new().to_string(),
        channel_id: CHANNEL.to_string(),
        server_id: SERVER.to_string(),
        source: ChannelEntitlementSource::AdminGrant,
        slot_cap,
        device_cap: None,
        state: ChannelEntitlementState::Active,
        granted_by: "admin".to_string(),
        created_at: at(0),
        server_scope: false,
    }
}

/// `server_scope` is left out when `false`, and a row stored before it reads
/// `false`
#[test]
fn the_entitlement_server_scope_is_additive() {
    let row = entitlement(10);
    let value = serde_json::to_value(&row).unwrap();
    assert!(value.get("server_scope").is_none());
    assert_eq!(
        serde_json::from_value::<ChannelEntitlement>(value).unwrap(),
        row
    );

    let mirrored = ChannelEntitlement {
        server_scope: true,
        ..row
    };
    let value = serde_json::to_value(&mirrored).unwrap();
    assert_eq!(value["server_scope"], true);
    assert_eq!(
        serde_json::from_value::<ChannelEntitlement>(value).unwrap(),
        mirrored
    );
}

/// A server owned by `owner` (protect claims it, decision 13 (W2))
async fn insert_server(db: &Database, server_id: &str, owner: &str) {
    let server: Server = serde_json::from_value(serde_json::json!({
        "_id": server_id,
        "owner": owner,
        "name": "protected",
        "channels": [],
        "default_permissions": 0,
    }))
    .unwrap();
    db.insert_server(&server).await.unwrap();
}

/// Memberships of `users` in `server_id` (protect and the seat PUT claim
/// the membership of every user they seat, decision 13 (W2))
async fn insert_members(db: &Database, server_id: &str, users: &[&str]) {
    for user in users {
        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: server_id.to_string(),
                user: user.to_string(),
            },
            ..Default::default()
        })
        .await
        .unwrap();
    }
}

/// `SERVER`, owned by `USER_A`, with `USER_A`, `USER_B` and `USER_C` as
/// members
async fn server_ready(db: &Database) {
    insert_server(db, SERVER, USER_A).await;
    insert_members(db, SERVER, &[USER_A, USER_B, USER_C]).await;
}

async fn setup(db: &Database, slot_cap: u32) {
    server_ready(db).await;
    db.insert_channel(&text_channel(None)).await.unwrap();
    db.upsert_channel_entitlement(&entitlement(slot_cap), at(0))
        .await
        .unwrap();
}

/// A distinct, valid channel id per race iteration
fn race_channel(n: u32) -> String {
    format!("01J9Z3K4M5N6P7Q8R9S0T{n:05}")
}

fn submit_in(channel_id: &str, version: i64, seats: &[&str]) -> SeatListSubmission {
    SeatListSubmission {
        body: SeatListBody {
            channel_id: channel_id.to_string(),
            version,
            device_cap: 5,
            issued_at: 1_790_812_800_000,
            signer_user_id: USER_A.to_string(),
            signer_device_id: DEVICE_A.to_string(),
            seats: seats.iter().map(|seat| seat.to_string()).collect(),
            v2: None,
        }
        .build()
        .unwrap(),
        signature: signature(version),
        signer_device_id: DEVICE_A.to_string(),
        handover: None,
        authority: None,
    }
}

/// Protect `channel_id` (genesis list seats only A) under a fresh
/// entitlement, in `SERVER` (call `server_ready` once first)
async fn protected_in(db: &Database, channel_id: &str, slot_cap: u32) {
    protectable_in(db, channel_id, SERVER, slot_cap).await;
    db.protect_channel(channel_id, &submit_in(channel_id, 1, &[USER_A]), at(0))
        .await
        .unwrap();
}

/// An unprotected channel `channel_id` of `server_id` with a fresh
/// entitlement
async fn protectable_in(db: &Database, channel_id: &str, server_id: &str, slot_cap: u32) {
    let mut channel = text_channel(None);
    if let Channel::TextChannel { id, server, .. } = &mut channel {
        *id = channel_id.to_string();
        *server = server_id.to_string();
    }
    db.insert_channel(&channel).await.unwrap();
    let mut grant = entitlement(slot_cap);
    grant.channel_id = channel_id.to_string();
    grant.server_id = server_id.to_string();
    db.upsert_channel_entitlement(&grant, at(0)).await.unwrap();
}

/// Test-only roster edit on both drivers (the Text commit path that really
/// changes `members` belongs to another lane)
async fn set_group_members(db: &Database, group_id: &str, members: Vec<MlsMemberDevice>) {
    match db {
        Database::Reference(reference) => {
            reference
                .mls_groups
                .lock()
                .await
                .get_mut(group_id)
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
                    doc! { "_id": group_id },
                    doc! { "$set": { "members": members } },
                )
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

fn is_failed_validation(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::FailedValidation { .. })
}

fn is_seat_cap(error: &revolt_result::Error, expected: usize) -> bool {
    matches!(error.error_type, ErrorType::SeatCapReached { max } if max == expected)
}

fn is_growth_disabled(error: &revolt_result::Error) -> bool {
    matches!(&error.error_type, ErrorType::FeatureDisabled { feature } if feature == "protected_channels")
}

fn is_invalid_operation(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::InvalidOperation)
}

/// `SeatListNamesRemovedUsers` naming exactly `expected` (C1)
fn is_removed_users(error: &revolt_result::Error, expected: &[&str]) -> bool {
    matches!(&error.error_type, ErrorType::SeatListNamesRemovedUsers { users } if users == expected)
}

/// A thread hanging off `parent`
fn thread(id: &str, parent: &str) -> Channel {
    serde_json::from_value(serde_json::json!({
        "channel_type": "Thread",
        "_id": id,
        "server": SERVER,
        "parent_channel": parent,
        "name": "thread",
        "creator": USER_B,
    }))
    .unwrap()
}

/// Server ownership transfer at the database level: `server_edit`'s
/// unconditional owner write (decision 14 (W2)), raw on Mongo
async fn transfer_owner(db: &Database, server_id: &str, owner: &str) {
    match db {
        Database::Reference(reference) => {
            reference
                .servers
                .lock()
                .await
                .get_mut(server_id)
                .expect("server")
                .owner = owner.to_string();
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<bson::Document>("servers")
                .update_one(
                    doc! { "_id": server_id },
                    doc! { "$set": { "owner": owner } },
                )
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// Mongo's `txn_serial` of every document a protect or seat PUT of
/// `CHANNEL` can write (`None`: never claimed); empty under REFERENCE,
/// which has no such counter
async fn write_counters(db: &Database, group_id: &str) -> Vec<Option<i64>> {
    match db {
        Database::Reference(_) => vec![],
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let documents = [
                ("mls_groups", doc! { "_id": group_id }),
                ("servers", doc! { "_id": SERVER }),
                (
                    "server_members",
                    doc! { "_id.server": SERVER, "_id.user": USER_A },
                ),
                (
                    "server_members",
                    doc! { "_id.server": SERVER, "_id.user": USER_B },
                ),
                ("channel_entitlements", doc! { "channel_id": CHANNEL }),
                ("channel_seat_lists", doc! { "_id": CHANNEL }),
                ("channels", doc! { "_id": CHANNEL }),
            ];
            let mut counters = Vec::new();
            for (collection, filter) in documents {
                let row = mongo
                    .col::<bson::Document>(collection)
                    .find_one(filter)
                    .await
                    .unwrap()
                    .expect("document");
                counters.push(row.get_i64("txn_serial").ok());
            }
            counters
        }
    }
}

// ---------------------------------------------------------------------------
// Pure: section 5 vectors and canonical parsing
// ---------------------------------------------------------------------------

#[test]
fn seat_list_body_matches_the_5_3_vector() {
    let built = SeatListBody {
        channel_id: CHANNEL.to_string(),
        version: 3,
        device_cap: 5,
        issued_at: 1_790_812_800_000,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        // the builder sorts (5.3 is built from `seats_unsorted`)
        seats: vec![USER_C.to_string(), USER_A.to_string(), USER_B.to_string()],
        v2: None,
    }
    .build()
    .unwrap();
    assert_eq!(built, VECTOR_BODY);
    assert_eq!(hex(&Sha256::digest(built.as_bytes())), VECTOR_BODY_SHA256);

    let parsed = SeatListBody::parse(VECTOR_BODY).unwrap();
    assert_eq!(parsed.channel_id, CHANNEL);
    assert_eq!(parsed.version, 3);
    assert_eq!(parsed.device_cap, 5);
    assert_eq!(parsed.issued_at, 1_790_812_800_000);
    assert_eq!(parsed.signer_user_id, USER_A);
    assert_eq!(parsed.signer_device_id, DEVICE_A);
    assert_eq!(parsed.seats, vec![USER_A, USER_B, USER_C]);
}

#[test]
fn seat_list_body_refuses_every_non_canonical_form() {
    let seats_line = format!("seats:{USER_A},{USER_B},{USER_C}");
    let too_many: Vec<String> = (0..100).map(numbered_user).collect();

    let corrupt = [
        format!("{VECTOR_BODY}\n"),
        VECTOR_BODY.replacen('\n', "\r\n", 1),
        VECTOR_BODY.replace("sloga-seat-list-v1", "sloga-seat-list-v2"),
        VECTOR_BODY.replace("\nv:1\n", "\nv:2\n"),
        VECTOR_BODY.replace("version:3", "version:03"),
        VECTOR_BODY.replace("version:3", "version:0"),
        VECTOR_BODY.replace("version:3", "version:+3"),
        VECTOR_BODY.replace("version:3", "version:9007199254740992"),
        VECTOR_BODY.replace("issued_at:1790812800000", "issued_at:9007199254740992"),
        VECTOR_BODY.replace("device_cap:5", "device_cap:4294967296"),
        VECTOR_BODY.replace("device_cap:5", "device_cap: 5"),
        VECTOR_BODY.replace(CHANNEL, &CHANNEL.to_lowercase()),
        VECTOR_BODY.replace(DEVICE_A, &DEVICE_A.to_uppercase()),
        VECTOR_BODY.replace(&seats_line, &format!("seats:{USER_B},{USER_A},{USER_C}")),
        VECTOR_BODY.replace(&seats_line, &format!("seats:{USER_A},{USER_A},{USER_B}")),
        VECTOR_BODY.replace(&seats_line, &format!("seats:{USER_B},{USER_C}")),
        VECTOR_BODY.replace(&seats_line, "seats:"),
        VECTOR_BODY.replace(&seats_line, &format!("seats:{USER_A},")),
        VECTOR_BODY.replace(
            &seats_line,
            &format!("seats:{},{USER_A}", too_many.join(",")),
        ),
        VECTOR_BODY.replace("signer_user_id:", "signer_user:"),
        VECTOR_BODY.replace("\nseats:", "\nseats:\n"),
    ];

    for (index, body) in corrupt.iter().enumerate() {
        assert_ne!(body, VECTOR_BODY, "corruption {index} changed nothing");
        let result = SeatListBody::parse(body);
        assert!(
            result.as_ref().is_err_and(is_failed_validation),
            "corruption {index} was accepted: {body:?}"
        );
    }

    // The bounds are inclusive
    assert!(
        SeatListBody::parse(&VECTOR_BODY.replace("version:3", "version:9007199254740991")).is_ok()
    );
    assert!(SeatListBody::parse(&VECTOR_BODY.replace("device_cap:5", "device_cap:0")).is_ok());
    let hundred: Vec<String> = (0..99).map(numbered_user).collect();
    assert!(SeatListBody::parse(&VECTOR_BODY.replace(
        &seats_line,
        &format!("seats:{},{USER_A}", hundred.join(","))
    ))
    .is_ok());
}

#[test]
fn commit_ad_matches_the_5_7_vector() {
    let row = SeatList {
        id: CHANNEL.to_string(),
        version: 3,
        body: VECTOR_BODY.to_string(),
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        signature: VECTOR_SIGNATURE.to_string(),
        handovers: vec![SignedHandover {
            body: VECTOR_HANDOVER_BODY.to_string(),
            signature: VECTOR_HANDOVER_SIGNATURE.to_string(),
        }],
        updated_at: at(0),
        authority: None,
        handover_floor: 0,
    };

    let ad = row.commit_ad().unwrap();
    assert_eq!(ad.len(), 832);
    assert_eq!(hex(&ad), VECTOR_COMMIT_AD_HEX.concat());
    assert_eq!(row.commit_ad_sha256().unwrap(), VECTOR_COMMIT_AD_SHA256);

    // Any change to the stored row changes the hash the commit path tests
    let mut without_chain = row.clone();
    without_chain.handovers.clear();
    assert_ne!(
        without_chain.commit_ad_sha256().unwrap(),
        VECTOR_COMMIT_AD_SHA256
    );
}

#[test]
fn signatures_must_be_canonical_unpadded_b64_of_64_bytes() {
    let good = VECTOR_SIGNATURE.to_string();
    assert!(crate::decode_signature_b64(&good).is_ok());

    let bad = [
        format!("{good}=="),
        good.replacen('+', "-", 1),
        good.replacen('/', "_", 1),
        format!(" {}", &good[1..]),
        // non-zero trailing bits in the last character
        format!("{}B", &good[..85]),
        good[..84].to_string(),
    ];
    for (index, signature) in bad.iter().enumerate() {
        assert!(
            crate::decode_signature_b64(signature).is_err(),
            "signature corruption {index} was accepted"
        );
    }
}

#[test]
fn handover_body_parses_the_5_4_vector() {
    let parsed = HandoverBody::parse(VECTOR_HANDOVER_BODY).unwrap();
    assert_eq!(
        parsed,
        HandoverBody {
            channel_id: CHANNEL.to_string(),
            from_user_id: USER_A.to_string(),
            from_device_id: DEVICE_A.to_string(),
            from_identity_key: OWNER_IDENTITY_KEY.to_string(),
            to_user_id: USER_A.to_string(),
            to_device_id: DEVICE_A2.to_string(),
            to_identity_key: NEW_OWNER_IDENTITY_KEY.to_string(),
            issued_at: 1_790_812_800_000,
        }
    );
}

#[test]
fn handover_body_refuses_every_single_field_corruption() {
    let issued = "issued_at:1790812800000";
    let from_device = format!("from_device_id:{DEVICE_A}");
    let to_device = format!("to_device_id:{DEVICE_A2}");
    // Last b64 char of a 32-byte key carries 2 padding bits; `g` has them 0
    let non_canonical_key = format!("{}h", &OWNER_IDENTITY_KEY[..42]);

    let corrupt = [
        // Line count: a trailing LF, an extra line, a missing line
        format!("{VECTOR_HANDOVER_BODY}\n"),
        format!("{VECTOR_HANDOVER_BODY}\nextra:1"),
        VECTOR_HANDOVER_BODY.replace("\nv:1", ""),
        // Context and format version
        VECTOR_HANDOVER_BODY.replace("sloga-owner-handover-v1", "sloga-owner-handover-v2"),
        VECTOR_HANDOVER_BODY.replace("sloga-owner-handover-v1", "sloga-seat-list-v1"),
        VECTOR_HANDOVER_BODY.replace("\nv:1\n", "\nv:2\n"),
        // issued_at: above 2^53 - 1, and non-canonical decimals
        VECTOR_HANDOVER_BODY.replace(issued, "issued_at:9007199254740992"),
        VECTOR_HANDOVER_BODY.replace(issued, "issued_at:01790812800000"),
        VECTOR_HANDOVER_BODY.replace(issued, "issued_at:+1790812800000"),
        VECTOR_HANDOVER_BODY.replace(issued, "issued_at:"),
        // CR
        VECTOR_HANDOVER_BODY.replacen('\n', "\r\n", 1),
        // Ids out of charset
        VECTOR_HANDOVER_BODY.replace(CHANNEL, &CHANNEL.to_lowercase()),
        VECTOR_HANDOVER_BODY.replace(
            &from_device,
            &format!("from_device_id:{}", DEVICE_A.to_uppercase()),
        ),
        VECTOR_HANDOVER_BODY.replace(&to_device, &format!("{to_device}0")),
        // Keys: padding, the URL-safe alphabet, non-canonical trailing bits
        VECTOR_HANDOVER_BODY.replace(OWNER_IDENTITY_KEY, &format!("{OWNER_IDENTITY_KEY}=")),
        VECTOR_HANDOVER_BODY.replace(
            NEW_OWNER_IDENTITY_KEY,
            &NEW_OWNER_IDENTITY_KEY.replace('/', "_"),
        ),
        VECTOR_HANDOVER_BODY.replace(OWNER_IDENTITY_KEY, &non_canonical_key),
        // Labels and field order
        VECTOR_HANDOVER_BODY.replace("to_user_id:", "to_user:"),
        VECTOR_HANDOVER_BODY.replace("from_user_id:", "from_user_id: "),
        VECTOR_HANDOVER_BODY
            .replace(&from_device, "SWAP")
            .replace(&to_device, &from_device)
            .replace("SWAP", &to_device),
    ];

    for (index, body) in corrupt.iter().enumerate() {
        assert_ne!(
            body, VECTOR_HANDOVER_BODY,
            "corruption {index} changed nothing"
        );
        let result = HandoverBody::parse(body);
        assert!(
            result.as_ref().is_err_and(is_failed_validation),
            "corruption {index} was accepted: {body:?}"
        );
    }

    // The bound is inclusive
    let at_bound =
        HandoverBody::parse(&VECTOR_HANDOVER_BODY.replace(issued, "issued_at:9007199254740991"))
            .unwrap();
    assert_eq!(at_bound.issued_at, 9_007_199_254_740_991);
    assert!(HandoverBody::parse(&VECTOR_HANDOVER_BODY.replace(issued, "issued_at:0")).is_ok());

    // A cross-user link is format-valid; refusing it is an S1 trust rule
    // (4.6), not a parse rule
    let cross_user = HandoverBody::parse(&VECTOR_HANDOVER_BODY.replace(
        &format!("to_user_id:{USER_A}"),
        &format!("to_user_id:{USER_B}"),
    ))
    .unwrap();
    assert_eq!(cross_user.to_user_id, USER_B);
}

// ---------------------------------------------------------------------------
// Database: both drivers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn protect_and_put_follow_the_version_rule() {
    database_test!(|db| async move {
        setup(&db, 10).await;

        // Genesis must be version 1
        let error = db
            .protect_channel(CHANNEL, &submit(2, &[USER_A]), at(0))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        let outcome = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        assert!(!outcome.unchanged);
        assert_eq!(outcome.claimed, vec![USER_A]);
        assert_eq!(outcome.list.version, 1);
        assert!(db.fetch_channel(CHANNEL).await.unwrap().is_protected());

        // Protect is one-shot: another genesis list is refused. (The
        // byte-identical retry is the N3 stored success, covered by
        // `genesis_reprotect_is_the_stored_success_and_writes_nothing`.)
        let mut other_genesis = submit(1, &[USER_A]);
        other_genesis.body = body_with(1, 1_790_812_800_001, &[USER_A]);
        let error = db
            .protect_channel(CHANNEL, &other_genesis, at(0))
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::InvalidOperation));

        // Strictly stored + 1
        for version in [3, 4, 1_000] {
            let error = db
                .put_seat_list_unchecked(
                    CHANNEL,
                    &submit(version, &[USER_A, USER_B]),
                    true,
                    at(0),
                    Some(SEAT_PUT_REASON),
                )
                .await
                .unwrap_err();
            assert!(is_failed_validation(&error), "version {version}");
        }

        // A different body at the stored version is equivocation
        let mut other_v1 = submit(1, &[USER_A]);
        other_v1.body = body_with(1, 1_790_812_800_001, &[USER_A]);
        let error = db
            .put_seat_list_unchecked(CHANNEL, &other_v1, true, at(0), Some(SEAT_PUT_REASON))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        // ... and so is the same body under a different signature
        let mut resigned_v1 = submit(1, &[USER_A]);
        resigned_v1.signature = signature(40);
        let error = db
            .put_seat_list_unchecked(CHANNEL, &resigned_v1, true, at(0), Some(SEAT_PUT_REASON))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_B]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(!outcome.unchanged);
        assert_eq!(outcome.claimed, vec![USER_B]);
        assert_eq!(outcome.list.version, 2);

        // Byte-identical re-PUT: stored success, no side effects
        let seats_before = db.fetch_channel_seats(CHANNEL).await.unwrap();
        let again = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_B]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(again.unchanged);
        assert!(again.claimed.is_empty() && again.released.is_empty());
        assert_eq!(again.list, outcome.list);
        assert_eq!(db.fetch_channel_seats(CHANNEL).await.unwrap(), seats_before);

        // A different list at version 2 is refused
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_C]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        // The route channel and the declared signer device must match the body
        let mut wrong_device = submit(3, &[USER_A]);
        wrong_device.signer_device_id = DEVICE_A2.to_string();
        let error = db
            .put_seat_list_unchecked(CHANNEL, &wrong_device, true, at(0), Some(SEAT_PUT_REASON))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));
        let error = db
            .put_seat_list_unchecked(
                "01J9Z3K4M5N6P7Q8R9S0T1V2W4",
                &submit(3, &[USER_A]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        let stored = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
        assert_eq!(stored, outcome.list);
    });
}

#[tokio::test]
async fn protect_refuses_a_channel_with_messages_or_without_an_active_entitlement() {
    database_test!(|db| async move {
        // No entitlement
        server_ready(&db).await;
        db.insert_channel(&text_channel(None)).await.unwrap();
        let error = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::InvalidOperation));
        assert!(db.fetch_seat_list(CHANNEL).await.unwrap().is_none());
        assert!(db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty());
    });

    database_test!(|db| async move {
        // Has history
        server_ready(&db).await;
        db.insert_channel(&text_channel(Some(
            "01J9Z3K4M5N6P7Q8R9S0T1V2W0".to_string(),
        )))
        .await
        .unwrap();
        db.upsert_channel_entitlement(&entitlement(10), at(0))
            .await
            .unwrap();
        let error = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::InvalidOperation));
        assert!(db.fetch_seat_list(CHANNEL).await.unwrap().is_none());
        assert!(!db.fetch_channel(CHANNEL).await.unwrap().is_protected());
    });
}

#[tokio::test]
async fn released_seats_count_against_the_cap_until_the_cooldown_ends() {
    database_test!(|db| async move {
        setup(&db, 2).await;

        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A, USER_B]),
            true,
            at(0),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        // S2 (2.3, S2-D21): B holds a device in the Text group, so its
        // releases cool; a seat whose user never received the keys frees at
        // once (`an_unused_seat_frees_its_slot_at_once_on_every_release_path`)
        let group = text_group(0xcc, &device(USER_A, DEVICE_A), 0);
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(
            &db,
            &group.id,
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;

        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);

        let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
        let seat_b = seats.iter().find(|seat| seat.user_id == USER_B).unwrap();
        assert_eq!(seat_b.released_at, Some(at(0)));
        assert_eq!(seat_b.cooldown_until, Some(at(SEAT_COOLDOWN_DAYS)));
        assert_eq!(channel_seats_used(&seats, at(1)), 2, "cooling seat counts");

        // A new user does not fit while B cools
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(4, &[USER_A, USER_C]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_seat_cap(&error, 2));

        // Re-seating the cooling user reactivates the row, no new slot
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(4, &[USER_A, USER_B]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B]);
        let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
        let seat_b = seats.iter().find(|seat| seat.user_id == USER_B).unwrap();
        assert!(seat_b.is_active());
        assert_eq!(seat_b.seated_at, at(1));
        assert_eq!(seats.len(), 2);

        // Release again at day 1: cooling until day 15
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(5, &[USER_A]),
            true,
            at(1),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();

        // Day 14 is still inside the cooldown
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(6, &[USER_A, USER_C]),
                true,
                at(14),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_seat_cap(&error, 2));

        // A removal-only list is never refused by the cap (7.1)
        // (here: the same seats, so nothing is claimed)
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(6, &[USER_A]),
            true,
            at(14),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();

        // Day 16: B's cooldown is over and its slot is free
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(7, &[USER_A, USER_C]),
                true,
                at(16),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_C]);
        let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
        assert_eq!(channel_seats_used(&seats, at(16)), 2);
    });
}

#[tokio::test]
async fn racing_seat_claims_never_exceed_the_cap() {
    database_test!(|db| async move {
        setup(&db, 3).await;
        let racers: Vec<String> = (100..108).chain(200..208).map(numbered_user).collect();
        let racers: Vec<&str> = racers.iter().map(String::as_str).collect();
        insert_members(&db, SERVER, &racers).await;

        // Racing genesis lists: exactly one protect lands
        let mut handles = Vec::new();
        for task in 0..8u32 {
            let db = db.clone();
            let mine = numbered_user(100 + task);
            handles.push(tokio::spawn(async move {
                db.protect_channel(CHANNEL, &submit(1, &[USER_A, mine.as_str()]), at(0))
                    .await
            }));
        }
        let mut protected = 0;
        for handle in handles {
            match handle.await.expect("join") {
                Ok(_) => protected += 1,
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::InvalidOperation)
                        || is_failed_validation(&error),
                    "unexpected protect error {error:?}"
                ),
            }
        }
        assert_eq!(protected, 1, "exactly one genesis list is stored");
        let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
        assert_eq!(channel_seats_used(&seats, at(0)), 2);
        let genesis = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
        assert_eq!(genesis.version, 1);
        // The genesis winner's second seat (a released seat keeps counting
        // while it cools, so each racing PUT below keeps it seated)
        let winner = SeatListBody::parse(&genesis.body)
            .unwrap()
            .seats
            .into_iter()
            .find(|seat| seat != USER_A)
            .unwrap();

        // Racing PUTs, each of which fits the cap on its own (A + winner +
        // one new = 3): one lands, the others lose the version
        // compare-and-set and claim nothing. Two landing would need 4 seats.
        let mut handles = Vec::new();
        for task in 0..8u32 {
            let db = db.clone();
            let winner = winner.clone();
            let new = numbered_user(200 + task);
            handles.push(tokio::spawn(async move {
                db.put_seat_list_unchecked(
                    CHANNEL,
                    &submit(2, &[USER_A, winner.as_str(), new.as_str()]),
                    true,
                    at(0),
                    Some(SEAT_PUT_REASON),
                )
                .await
            }));
        }
        let mut landed = Vec::new();
        for handle in handles {
            match handle.await.expect("join") {
                Ok(outcome) => landed.push(outcome),
                Err(error) => assert!(
                    is_failed_validation(&error),
                    "a racing PUT must lose on the version, got {error:?}"
                ),
            }
        }
        assert_eq!(landed.len(), 1, "exactly one racing PUT lands");
        assert_eq!(landed[0].claimed.len(), 1);
        let stored_row = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
        assert_eq!(stored_row.version, 2, "the version advances by exactly one");
        assert_eq!(stored_row, landed[0].list, "the stored row is the winner's");

        let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
        let used = channel_seats_used(&seats, at(0));
        assert!(used <= 3, "seats used {used} exceeds the cap");
        assert_eq!(used, 3);
        let active: Vec<&str> = seats
            .iter()
            .filter(|seat| seat.is_active())
            .map(|seat| seat.user_id.as_str())
            .collect();
        let stored =
            SeatListBody::parse(&db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().body).unwrap();
        let mut expected: Vec<&str> = stored.seats.iter().map(String::as_str).collect();
        expected.sort();
        let mut active_sorted = active.clone();
        active_sorted.sort();
        assert_eq!(
            active_sorted, expected,
            "active seats are exactly the stored list"
        );

        // Equivocation race the cap cannot catch: 8 DIFFERENT version-3
        // bodies (same seats, distinct issued_at, so nothing is claimed).
        // Only the version compare-and-set can keep all but one out.
        let seats_v2: Vec<String> = expected.iter().map(|seat| seat.to_string()).collect();
        let mut handles = Vec::new();
        for task in 0..8i64 {
            let db = db.clone();
            let seats_v2 = seats_v2.clone();
            handles.push(tokio::spawn(async move {
                let seats: Vec<&str> = seats_v2.iter().map(String::as_str).collect();
                let submission = SeatListSubmission {
                    body: body_with(3, 1_790_812_800_000 + task, &seats),
                    signature: signature(task),
                    signer_device_id: DEVICE_A.to_string(),
                    handover: None,
                    authority: None,
                };
                db.put_seat_list_unchecked(CHANNEL, &submission, true, at(0), Some(SEAT_PUT_REASON))
                    .await
            }));
        }
        let mut landed = Vec::new();
        for handle in handles {
            match handle.await.expect("join") {
                Ok(outcome) => landed.push(outcome),
                Err(error) => assert!(
                    is_failed_validation(&error),
                    "an equivocating PUT must lose on the version, got {error:?}"
                ),
            }
        }
        assert_eq!(landed.len(), 1, "exactly one version-3 body lands");
        assert!(!landed[0].unchanged);
        let stored_row = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
        assert_eq!(stored_row.version, 3, "the version advances by exactly one");
        assert_eq!(stored_row, landed[0].list, "the stored row is the winner's");
    });
}

#[tokio::test]
async fn seat_put_writes_the_group_hash_and_pending_removals_with_the_list() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);

        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let group = text_group(0xaa, &owner, 0);
        assert_eq!(
            db.create_text_mls_group(&group, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        );

        let snapshot = db.fetch_seat_list_snapshot(CHANNEL).await.unwrap();
        let list = snapshot.list.unwrap();
        let stored = snapshot.text_group.unwrap();
        assert_eq!(stored.kind, MlsGroupKind::Text);
        assert_eq!(stored.generation, Some(0));
        assert_eq!(
            stored.seat_list_ad_sha256,
            Some(list.commit_ad_sha256().unwrap())
        );
        assert_eq!(stored.member_added.len(), 1);
        assert_eq!(stored.member_added[0].user_id, USER_A);
        assert_eq!(stored.member_added[0].device_id, DEVICE_A);
        assert_eq!(stored.member_added[0].epoch, 0);

        set_group_members(
            &db,
            &group.id,
            vec![owner.clone(), device(USER_B, DEVICE_B)],
        )
        .await;

        // Unseat B: released, pending removal, and the new hash, together
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        assert_eq!(outcome.pending_removals_added, vec![USER_B]);

        let snapshot = db.fetch_seat_list_snapshot(CHANNEL).await.unwrap();
        let list = snapshot.list.unwrap();
        let stored = snapshot.text_group.unwrap();
        assert_eq!(list.version, 2);
        assert_eq!(
            stored.seat_list_ad_sha256,
            Some(list.commit_ad_sha256().unwrap())
        );
        assert_eq!(stored.pending_removals.len(), 1);
        assert_eq!(stored.pending_removals[0].user_id, USER_B);
        assert_eq!(stored.pending_removals[0].created_at, at(1));
        // Fields the seat PUT does not own are untouched
        assert_eq!(stored.current_epoch, 0);
        assert_eq!(stored.members.len(), 2);
        assert_eq!(stored.member_added.len(), 1);
        assert_eq!(stored.generation, Some(0));

        // An identical re-PUT adds nothing
        let again = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A]),
                true,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(again.unchanged);
        let stored = db
            .fetch_seat_list_snapshot(CHANNEL)
            .await
            .unwrap()
            .text_group
            .unwrap();
        assert_eq!(stored.pending_removals.len(), 1);

        // A later list never duplicates the pending entry, but moves the hash
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A]),
                true,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(outcome.pending_removals_added.is_empty());
        let snapshot = db.fetch_seat_list_snapshot(CHANNEL).await.unwrap();
        let stored = snapshot.text_group.unwrap();
        assert_eq!(stored.pending_removals.len(), 1);
        assert_eq!(
            stored.seat_list_ad_sha256,
            Some(snapshot.list.unwrap().commit_ad_sha256().unwrap())
        );
    });
}

#[tokio::test]
async fn byte_identical_reput_succeeds_after_the_signer_lost_its_leaf() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);

        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let group = text_group(0xbb, &owner, 0);
        db.create_text_mls_group(&group, None).await.unwrap();
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A, USER_B]),
            true,
            at(0),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();

        // The signer device's leaf is gone (rejoin case)
        set_group_members(&db, &group.id, vec![device(USER_B, DEVICE_B)]).await;

        // 5b refuses a NEW list from a signer without a leaf
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        // ... but the lost-response retry of the stored list still succeeds
        let again = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_B]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(again.unchanged);
        assert_eq!(again.list.version, 2);
    });
}

#[tokio::test]
async fn text_group_create_follows_the_signer_and_generation_rules() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);

        // No seat list yet
        let error = db
            .create_text_mls_group(&text_group(0x01, &owner, 0), None)
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();

        // Another device of the owner user is not the signer device
        let error = db
            .create_text_mls_group(&text_group(0x02, &device(USER_A, DEVICE_A2), 0), None)
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        // A first group is generation 0; a generation is required
        let error = db
            .create_text_mls_group(&text_group(0x03, &owner, 1), None)
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));
        let mut no_generation = text_group(0x04, &owner, 0);
        no_generation.generation = None;
        let error = db
            .create_text_mls_group(&no_generation, None)
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        let first = text_group(0x05, &owner, 0);
        assert_eq!(
            db.create_text_mls_group(&first, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        );

        // One open Text group per channel
        assert_eq!(
            db.create_text_mls_group(&text_group(0x06, &owner, 0), None)
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Conflict {
                open_group_id: first.id.clone(),
                channel_id: CHANNEL.to_string(),
            }
        );

        // A successor must be the superseded generation + 1
        let error = db
            .create_text_mls_group(&text_group(0x07, &owner, 2), Some(&first.id))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        let successor = text_group(0x08, &owner, 1);
        assert_eq!(
            db.create_text_mls_group(&successor, Some(&first.id))
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Created
        );
        let open = db
            .fetch_seat_list_snapshot(CHANNEL)
            .await
            .unwrap()
            .text_group
            .unwrap();
        assert_eq!(open.id, successor.id);
        assert_eq!(open.generation, Some(1));
        assert!(open.seat_list_ad_sha256.is_some());

        // The superseded group was closed with a back-pointer
        let old = db.fetch_mls_group(&first.id).await.unwrap();
        assert!(!old.open);
        assert_eq!(old.superseded_by, Some(successor.id.clone()));
    });
}

#[tokio::test]
async fn handover_chain_is_append_only_and_capped() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();

        for version in 2..(2 + MAX_SEAT_LIST_HANDOVERS as i64) {
            let mut submission = submit(version, &[USER_A]);
            submission.handover = Some(SignedHandover {
                body: format!("handover {version}"),
                signature: signature(version),
            });
            let outcome = db
                .put_seat_list_unchecked(CHANNEL, &submission, true, at(0), Some(SEAT_PUT_REASON))
                .await
                .unwrap();
            assert_eq!(outcome.list.handovers.len() as i64, version - 1);
            assert_eq!(
                outcome.list.handovers.last().unwrap().body,
                format!("handover {version}")
            );
        }

        let next = 2 + MAX_SEAT_LIST_HANDOVERS as i64;
        let mut over = submit(next, &[USER_A]);
        over.handover = Some(SignedHandover {
            body: "one too many".to_string(),
            signature: signature(next),
        });
        let error = db
            .put_seat_list_unchecked(CHANNEL, &over, true, at(0), Some(SEAT_PUT_REASON))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));

        // Without a handover the list still advances; the chain is kept
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(next, &[USER_A]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.list.handovers.len(), MAX_SEAT_LIST_HANDOVERS);
        assert_eq!(outcome.list.handovers[0].body, "handover 2");
    });
}

#[tokio::test]
async fn forced_release_releases_the_seat_and_adds_one_pending_removal() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);

        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let group = text_group(0xcc, &owner, 0);
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(
            &db,
            &group.id,
            vec![owner.clone(), device(USER_B, DEVICE_B)],
        )
        .await;
        let hash_before = db
            .fetch_seat_list_snapshot(CHANNEL)
            .await
            .unwrap()
            .text_group
            .unwrap()
            .seat_list_ad_sha256;

        // Another server's removal touches nothing here
        assert!(db
            .release_channel_seats_for_user(USER_B, Some("01HZXOTHERSERVEROTHERSERVE"), at(1))
            .await
            .unwrap()
            .is_empty());

        assert_eq!(
            db.release_channel_seats_for_user(USER_B, Some(SERVER), at(1))
                .await
                .unwrap(),
            vec![CHANNEL]
        );
        let seats = db.fetch_channel_seats_for_user(USER_B).await.unwrap();
        assert_eq!(seats.len(), 1);
        assert_eq!(seats[0].released_at, Some(at(1)));
        assert!(seats[0].is_cooling(at(2)));

        let stored = db
            .fetch_seat_list_snapshot(CHANNEL)
            .await
            .unwrap()
            .text_group
            .unwrap();
        assert_eq!(stored.pending_removals.len(), 1);
        assert_eq!(stored.pending_removals[0].user_id, USER_B);
        // The signed list did not change, so neither did the AD hash
        assert_eq!(stored.seat_list_ad_sha256, hash_before);

        // Idempotent
        assert!(db
            .release_channel_seats_for_user(USER_B, None, at(2))
            .await
            .unwrap()
            .is_empty());
        let stored = db
            .fetch_seat_list_snapshot(CHANNEL)
            .await
            .unwrap()
            .text_group
            .unwrap();
        assert_eq!(stored.pending_removals.len(), 1);

        // The owner's later unseat neither re-releases nor duplicates
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A]),
                true,
                at(3),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(outcome.released.is_empty());
        assert!(outcome.pending_removals_added.is_empty());
    });
}

/// Final audit 1 (S1 amendment 2026-12, "staff owner"):
/// `delete_unused_admin_grants` deletes the granter's `AdminGrant` rows of
/// the server whose channel is unprotected or gone, and returns their
/// channel ids; the protected channel's row, another granter's row, a `Prot`
/// row and another server's row stay, and a second call finds nothing.
/// Controls: the protected-channel skip dropped (the protected row goes);
/// the granter filter dropped (the other granter's row goes).
#[tokio::test]
async fn unused_admin_grants_of_one_granter_are_deleted() {
    database_test!(|db| async move {
        const OTHER_SERVER: &str = "01HZXOTHEROTHEROTHEROTHERX";
        server_ready(&db).await;
        insert_server(&db, OTHER_SERVER, USER_A).await;

        // `CHANNEL` protected on a grant that `USER_A` then rewrites as its own
        protected_in(&db, CHANNEL, 5).await;
        let mut regrant = entitlement(5);
        regrant.granted_by = USER_A.to_string();
        db.upsert_channel_entitlement(&regrant, at(0))
            .await
            .unwrap();

        let unused = race_channel(901);
        let other_granter = race_channel(902);
        let paid = race_channel(903);
        let elsewhere = race_channel(904);
        let gone = race_channel(905);
        for (channel_id, server_id, granted_by, source, with_channel) in [
            (
                &unused,
                SERVER,
                USER_A,
                ChannelEntitlementSource::AdminGrant,
                true,
            ),
            (
                &other_granter,
                SERVER,
                "admin",
                ChannelEntitlementSource::AdminGrant,
                true,
            ),
            (&paid, SERVER, USER_A, ChannelEntitlementSource::Prot, true),
            (
                &elsewhere,
                OTHER_SERVER,
                USER_A,
                ChannelEntitlementSource::AdminGrant,
                true,
            ),
            (
                &gone,
                SERVER,
                USER_A,
                ChannelEntitlementSource::AdminGrant,
                false,
            ),
        ] {
            if with_channel {
                let mut channel = text_channel(None);
                if let Channel::TextChannel { id, server, .. } = &mut channel {
                    *id = channel_id.clone();
                    *server = server_id.to_string();
                }
                db.insert_channel(&channel).await.unwrap();
            }
            let mut grant = entitlement(5);
            grant.channel_id = channel_id.clone();
            grant.server_id = server_id.to_string();
            grant.granted_by = granted_by.to_string();
            grant.source = source;
            db.upsert_channel_entitlement(&grant, at(0)).await.unwrap();
        }

        let mut expected = vec![unused.clone(), gone.clone()];
        expected.sort();
        assert_eq!(
            db.delete_unused_admin_grants(SERVER, USER_A).await.unwrap(),
            expected
        );
        for (channel_id, kept) in [
            (CHANNEL.to_string(), true),
            (unused, false),
            (other_granter, true),
            (paid, true),
            (elsewhere, true),
            (gone, false),
        ] {
            assert_eq!(
                db.fetch_channel_entitlement(&channel_id)
                    .await
                    .unwrap()
                    .is_some(),
                kept,
                "{channel_id}"
            );
        }
        assert!(db
            .delete_unused_admin_grants(SERVER, USER_A)
            .await
            .unwrap()
            .is_empty());
    });
}

#[tokio::test]
async fn entitlement_upsert_refuses_a_cap_below_the_seats_in_use() {
    database_test!(|db| async move {
        setup(&db, 3).await;
        let original = db
            .fetch_channel_entitlement(CHANNEL)
            .await
            .unwrap()
            .unwrap();

        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B, USER_C]), at(0))
            .await
            .unwrap();

        let error = db
            .upsert_channel_entitlement(&entitlement(2), at(0))
            .await
            .unwrap_err();
        assert!(is_seat_cap(&error, 2));

        for slot_cap in [0, 101] {
            let error = db
                .upsert_channel_entitlement(&entitlement(slot_cap), at(0))
                .await
                .unwrap_err();
            assert!(is_failed_validation(&error));
        }

        let mut update = entitlement(5);
        update.device_cap = Some(2);
        let stored = db.upsert_channel_entitlement(&update, at(0)).await.unwrap();
        assert_eq!(stored.id, original.id);
        assert_eq!(stored.created_at, original.created_at);
        assert_eq!(stored.slot_cap, 5);
        assert_eq!(stored.device_cap, Some(2));
        assert_eq!(
            db.fetch_channel_entitlement(CHANNEL).await.unwrap(),
            Some(stored)
        );
    });
}

/// Design 7.5 with C7 (W2 audit): the cascade deletes the channel's Text
/// group rows, the closed one as well as the open one, with their join
/// intents; another channel's group is untouched. Control: today's close
/// instead of the delete (the rows are still found).
#[tokio::test]
async fn delete_cascade_removes_the_protected_channel_data() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let first = text_group(0xdd, &owner, 0);
        db.create_text_mls_group(&first, None).await.unwrap();
        let successor = text_group(0xde, &owner, 1);
        db.create_text_mls_group(&successor, Some(&first.id))
            .await
            .unwrap();
        assert!(!db.fetch_mls_group(&first.id).await.unwrap().open);
        let joiner = device(USER_B, DEVICE_B);
        db.upsert_mls_join_intent(&crate::MlsJoinIntent {
            id: crate::MlsJoinIntent::composite_id(
                &successor.id,
                &joiner.user_id,
                &joiner.device_id,
            ),
            group_id: successor.id.clone(),
            user_id: joiner.user_id,
            device_id: joiner.device_id,
            key_package_ref: "cmVm".to_string(),
            signature: signature(1),
            created_at: at(0),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .await
        .unwrap();
        let bystander = call_group(&"df".repeat(32), &call_channel(400));
        db.create_mls_group(&bystander, None).await.unwrap();

        db.delete_protected_channel_data(CHANNEL).await.unwrap();

        assert!(db
            .fetch_channel_entitlement(CHANNEL)
            .await
            .unwrap()
            .is_none());
        assert!(db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty());
        let snapshot = db.fetch_seat_list_snapshot(CHANNEL).await.unwrap();
        assert!(snapshot.list.is_none());
        assert!(snapshot.text_group.is_none());
        for (case, group_id) in [("closed", &first.id), ("open", &successor.id)] {
            let result = db.fetch_mls_group(group_id).await;
            assert!(
                matches!(&result, Err(error) if matches!(error.error_type, ErrorType::NotFound)),
                "the {case} Text group row survived: {result:?}"
            );
        }
        assert!(db
            .fetch_mls_join_intents_for_group(&successor.id)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.fetch_mls_group(&bystander.id).await.unwrap().kind,
            MlsGroupKind::Call
        );
    });
}

#[tokio::test]
async fn protect_refuses_a_channel_whose_message_is_not_yet_in_last_message_id() {
    database_test!(|db| async move {
        // last_message_id is written by a batched queue, so a stored message
        // can exist while the channel still reports none
        setup(&db, 10).await;
        db.insert_message(&crate::Message {
            id: ulid::Ulid::new().to_string(),
            channel: CHANNEL.to_string(),
            author: USER_B.to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(matches!(
            db.fetch_channel(CHANNEL).await.unwrap(),
            Channel::TextChannel {
                last_message_id: None,
                ..
            }
        ));

        let error = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::InvalidOperation));
        assert!(db.fetch_seat_list(CHANNEL).await.unwrap().is_none());
        assert!(db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty());
        assert!(!db.fetch_channel(CHANNEL).await.unwrap().is_protected());
    });
}

/// Racing iterations for the write-skew tests: each one is a fresh channel
const RACE_ITERATIONS: u32 = 25;

#[tokio::test]
async fn text_group_create_never_binds_a_stale_seat_list() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let owner = device(USER_A, DEVICE_A);
        for iteration in 0..RACE_ITERATIONS {
            let channel_id = race_channel(iteration);
            protected_in(&db, &channel_id, 10).await;

            let mut group = text_group(0, &owner, 0);
            group.id = format!("{:064x}", 0x00c0_0000 + iteration);
            group.channel_id = channel_id.clone();

            // Real create racing a real seat PUT on the same channel
            let next = submit_in(&channel_id, 2, &[USER_A, USER_B]);
            let (created, put) = tokio::join!(
                db.create_text_mls_group(&group, None),
                db.put_seat_list_unchecked(&channel_id, &next, true, at(0), Some(SEAT_PUT_REASON))
            );
            assert_eq!(
                created.expect("create must not error"),
                MlsGroupCreateOutcome::Created
            );
            assert!(!put.expect("seat PUT must not error").unchanged);

            // Whatever the order, the group binds the NEWEST list
            let snapshot = db.fetch_seat_list_snapshot(&channel_id).await.unwrap();
            let list = snapshot.list.unwrap();
            assert_eq!(list.version, 2);
            assert_eq!(
                snapshot.text_group.unwrap().seat_list_ad_sha256,
                Some(list.commit_ad_sha256().unwrap()),
                "iteration {iteration}: the group is bound to a stale seat list"
            );
        }
    });
}

#[tokio::test]
async fn lowering_the_slot_cap_never_skews_against_a_seat_claim() {
    database_test!(|db| async move {
        server_ready(&db).await;
        for iteration in 0..RACE_ITERATIONS {
            let channel_id = race_channel(1_000 + iteration);
            protected_in(&db, &channel_id, 3).await;

            // Lower the cap to the 1 seat in use while a PUT claims a 2nd
            let mut lowered = entitlement(1);
            lowered.channel_id = channel_id.clone();
            let claim = submit_in(&channel_id, 2, &[USER_A, USER_B]);
            let (granted, put) = tokio::join!(
                db.upsert_channel_entitlement(&lowered, at(0)),
                db.put_seat_list_unchecked(&channel_id, &claim, true, at(0), Some(SEAT_PUT_REASON))
            );

            // Exactly one lands; the other sees it and hits the cap
            match (&granted, &put) {
                (Ok(_), Err(error)) | (Err(error), Ok(_)) => assert!(
                    is_seat_cap(error, 1),
                    "iteration {iteration}: unexpected error {error:?}"
                ),
                _ => panic!(
                    "iteration {iteration}: expected exactly one to land, got {granted:?} / {put:?}"
                ),
            }

            let cap = db
                .fetch_channel_entitlement(&channel_id)
                .await
                .unwrap()
                .unwrap()
                .slot_cap as usize;
            let seats = db.fetch_channel_seats(&channel_id).await.unwrap();
            let used = channel_seats_used(&seats, at(0));
            assert!(
                used <= cap,
                "iteration {iteration}: {used} seats used under a slot cap of {cap}"
            );
        }
    });
}

/// A tight stream of REAL Text Update commits (`insert_mls_text_commit`)
/// with a 1 ms gap. It tracks the epoch and seat-list hash locally and
/// refetches them only after a loss (a racing writer, or a stale hash once a
/// seat PUT lands), so the group document is written as often as the commit
/// path allows. Runs until `stop`, counting wins in `won`; returns the
/// last commit error, for diagnosis.
async fn text_commit_stream(
    db: &Database,
    channel_id: &str,
    committer: &MlsMemberDevice,
    stop: &AtomicBool,
    won: &AtomicI64,
) -> Option<String> {
    let mut last_error = None;
    let mut state: Option<(String, i64, String)> = None;
    while !stop.load(SeqCst) {
        let (group_id, current_epoch, hash) = match state.take() {
            Some(state) => state,
            None => {
                let group = db
                    .fetch_seat_list_snapshot(channel_id)
                    .await
                    .unwrap()
                    .text_group
                    .unwrap();
                (
                    group.id,
                    group.current_epoch,
                    group.seat_list_ad_sha256.unwrap(),
                )
            }
        };
        let epoch = current_epoch + 1;
        let commit = crate::MlsCommit {
            id: crate::MlsCommit::composite_id(&group_id, epoch),
            group_id: group_id.clone(),
            epoch,
            committer: committer.clone(),
            commit: "b3BhcXVl".to_string(),
            size: 8,
            added: vec![],
            removed: vec![],
            created_at: Timestamp::now_utc(),
            rejoin_intents: vec![],
            removed_reasons: vec![],
            welcome: None,
            history_visible: None,
            added_protocols: vec![],
        };
        match db.insert_mls_text_commit(&commit, &hash, 0).await {
            Ok(crate::MlsCommitOutcome::Won) => {
                won.fetch_add(1, SeqCst);
                state = Some((group_id, epoch, hash));
            }
            // Losing a race is expected: refetch and go again
            Ok(other) => last_error = Some(format!("{other:?}")),
            Err(error) => last_error = Some(format!("{error:?}")),
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    last_error
}

/// Poll `done` every 2 ms for up to 5 s; whether it became true
async fn wait_until(done: impl Fn() -> bool) -> bool {
    for _ in 0..2_500 {
        if done() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    done()
}

/// Rounds of the seat-PUT starvation test (each a fresh channel)
const STARVATION_ROUNDS: u32 = 12;

/// Sequential seat PUTs per starvation round, from version 2
const PUTS_PER_ROUND: i64 = 5;
const FIRST_PUT_VERSION: i64 = 2;

#[tokio::test]
async fn seat_put_lands_while_text_commits_stream_in() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let owner = device(USER_A, DEVICE_A);
        for round in 0..STARVATION_ROUNDS {
            let channel_id = race_channel(2_000 + round);
            protected_in(&db, &channel_id, 10).await;
            let mut group = text_group(0, &owner, 0);
            group.id = format!("{:064x}", 0x00d0_0000 + round);
            group.channel_id = channel_id.clone();
            assert_eq!(
                db.create_text_mls_group(&group, None).await.unwrap(),
                MlsGroupCreateOutcome::Created
            );

            let stop = AtomicBool::new(false);
            let won = AtomicI64::new(0);
            let puts = async {
                // Fire the PUTs only once the commit stream is live
                let live = wait_until(|| won.load(SeqCst) >= 1).await;
                let before = won.load(SeqCst);
                // Several PUTs in a row (alternately seating and unseating
                // B), each racing the stream; every one must land
                let mut results = Vec::new();
                for version in FIRST_PUT_VERSION..FIRST_PUT_VERSION + PUTS_PER_ROUND {
                    let seats: &[&str] = if version % 2 == 0 {
                        &[USER_A, USER_B]
                    } else {
                        &[USER_A]
                    };
                    let submission = submit_in(&channel_id, version, seats);
                    results.push(
                        db.put_seat_list_unchecked(
                            &channel_id,
                            &submission,
                            true,
                            at(0),
                            Some(SEAT_PUT_REASON),
                        )
                        .await,
                    );
                }
                // Keep streaming until a commit lands on the newest hash
                let after = won.load(SeqCst);
                let adopted = wait_until(|| won.load(SeqCst) > after).await;
                stop.store(true, SeqCst);
                (results, live, before, adopted)
            };
            let (last_error, (results, live, before, adopted)) = tokio::join!(
                text_commit_stream(&db, &channel_id, &owner, &stop, &won),
                puts
            );

            assert!(
                live && before >= 1,
                "round {round}: the commit stream never went live (last error {last_error:?})"
            );
            for (offset, result) in results.into_iter().enumerate() {
                let outcome = result.unwrap_or_else(|error| {
                    panic!("round {round}, PUT {offset}: never landed (starved): {error:?}")
                });
                assert_eq!(outcome.list.version, FIRST_PUT_VERSION + offset as i64);
            }
            assert!(
                adopted,
                "round {round}: no commit landed on the new hash (last error {last_error:?})"
            );

            // The commits really landed on the group, and it carries the
            // PUT's hash (no write was lost on either side)
            let snapshot = db.fetch_seat_list_snapshot(&channel_id).await.unwrap();
            let list = snapshot.list.unwrap();
            let stored = snapshot.text_group.unwrap();
            assert_eq!(list.version, FIRST_PUT_VERSION + PUTS_PER_ROUND - 1);
            assert_eq!(stored.current_epoch, won.load(SeqCst), "round {round}");
            assert_eq!(
                stored.seat_list_ad_sha256,
                Some(list.commit_ad_sha256().unwrap()),
                "round {round}"
            );
        }
    });
}

// ---------------------------------------------------------------------------
// W2: N3, the growth flag, threads, and the decision 13 claims
// ---------------------------------------------------------------------------

#[tokio::test]
async fn genesis_reprotect_is_the_stored_success_and_writes_nothing() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let genesis = submit(1, &[USER_A, USER_B]);
        let landed = db.protect_channel(CHANNEL, &genesis, at(0)).await.unwrap();
        assert!(!landed.unchanged);

        // The owner's device opens the Text group right after protect (6.3),
        // so a retry that wrote anything would touch it too
        let group = text_group(0xee, &device(USER_A, DEVICE_A), 0);
        db.create_text_mls_group(&group, None).await.unwrap();

        let list_before = db.fetch_seat_list(CHANNEL).await.unwrap();
        let seats_before = db.fetch_channel_seats(CHANNEL).await.unwrap();
        let group_before = db.fetch_mls_group(&group.id).await.unwrap();
        let counters_before = write_counters(&db, &group.id).await;

        // The landed protect made its own preconditions false (the channel
        // is protected); the identical retry is still the stored success
        let again = db.protect_channel(CHANNEL, &genesis, at(5)).await.unwrap();
        assert!(again.unchanged);
        assert_eq!(again.list, landed.list);
        assert!(again.claimed.is_empty());
        assert!(again.released.is_empty());
        assert!(again.pending_removals_added.is_empty());

        // ... and it wrote nothing at all
        assert_eq!(db.fetch_seat_list(CHANNEL).await.unwrap(), list_before);
        assert_eq!(db.fetch_channel_seats(CHANNEL).await.unwrap(), seats_before);
        assert_eq!(db.fetch_mls_group(&group.id).await.unwrap(), group_before);
        assert_eq!(
            write_counters(&db, &group.id).await,
            counters_before,
            "the retry wrote a document"
        );
        assert!(db.fetch_channel(CHANNEL).await.unwrap().is_protected());

        // A different genesis body, or the same body re-signed, is refused
        let mut other = genesis.clone();
        other.body = body_with(1, 1_790_812_800_001, &[USER_A, USER_B]);
        let error = db
            .protect_channel(CHANNEL, &other, at(5))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        let mut resigned = genesis.clone();
        resigned.signature = signature(41);
        let error = db
            .protect_channel(CHANNEL, &resigned, at(5))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");

        // Once the stored list is past version 1, the genesis retry is refused
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A, USER_B]),
            true,
            at(1),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        let error = db
            .protect_channel(CHANNEL, &genesis, at(5))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
    });
}

#[tokio::test]
async fn genesis_reprotect_is_not_answered_once_the_signer_lost_the_server() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let genesis = submit(1, &[USER_A]);
        db.protect_channel(CHANNEL, &genesis, at(0)).await.unwrap();

        transfer_owner(&db, SERVER, USER_B).await;
        let error = db
            .protect_channel(CHANNEL, &genesis, at(1))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
    });
}

#[tokio::test]
async fn seat_claims_need_the_growth_flag_but_retries_and_removals_do_not() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();

        // Flag off: a new claim is refused and nothing is written
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_B]),
                false,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_growth_disabled(&error), "{error:?}");
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
            1
        );
        assert_eq!(db.fetch_channel_seats(CHANNEL).await.unwrap().len(), 1);

        // Flag on: B and C are seated
        let seated = submit(2, &[USER_A, USER_B, USER_C]);
        let outcome = db
            .put_seat_list_unchecked(CHANNEL, &seated, true, at(0), Some(SEAT_PUT_REASON))
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B, USER_C]);

        // C is removed from the server: its seat is released and cools
        db.release_channel_seats_for_user(USER_C, Some(SERVER), at(1))
            .await
            .unwrap();

        // Flag off: the byte-identical retry of the list that landed still
        // succeeds, although applying it again would reactivate C's seat
        let again = db
            .put_seat_list_unchecked(CHANNEL, &seated, false, at(1), Some(SEAT_PUT_REASON))
            .await
            .unwrap();
        assert!(again.unchanged, "{again:?}");

        // C1 (W2 audit): a list that still names C, whom the server removed
        // since v2, is refused before the flag is even looked at
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B, USER_C]),
                false,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_removed_users(&error, &[USER_C]), "{error:?}");

        // Flag off: a removal-only list lands
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A]),
                false,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        assert!(outcome.claimed.is_empty());

        // Flag off: reactivating a cooling seat is a claim (B's, which the
        // owner's v3 released)
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(4, &[USER_A, USER_B]),
                false,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_growth_disabled(&error), "{error:?}");

        // Flag off: a `device_cap`-only list lands
        let capped = SeatListSubmission {
            body: SeatListBody {
                channel_id: CHANNEL.to_string(),
                version: 4,
                device_cap: 2,
                issued_at: 1_790_812_800_000,
                signer_user_id: USER_A.to_string(),
                signer_device_id: DEVICE_A.to_string(),
                seats: vec![USER_A.to_string()],
                v2: None,
            }
            .build()
            .unwrap(),
            signature: signature(4),
            signer_device_id: DEVICE_A.to_string(),
            handover: None,
            authority: None,
        };
        let outcome = db
            .put_seat_list_unchecked(CHANNEL, &capped, false, at(2), Some(SEAT_PUT_REASON))
            .await
            .unwrap();
        assert!(!outcome.unchanged);
        assert!(outcome.claimed.is_empty() && outcome.released.is_empty());
        assert_eq!(outcome.list.version, 4);

        let active: Vec<String> = db
            .fetch_channel_seats(CHANNEL)
            .await
            .unwrap()
            .into_iter()
            .filter(|seat| seat.is_active())
            .map(|seat| seat.user_id)
            .collect();
        assert_eq!(active, vec![USER_A]);
    });
}

#[tokio::test]
async fn protect_refuses_a_channel_with_threads() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.insert_channel(&thread("01J9Z3K4M5N6P7Q8R9S0T1V2X1", CHANNEL))
            .await
            .unwrap();

        let error = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        assert!(db.fetch_seat_list(CHANNEL).await.unwrap().is_none());
        assert!(db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty());
        assert!(!db.fetch_channel(CHANNEL).await.unwrap().is_protected());

        // A thread of ANOTHER channel does not count
        protected_in(&db, &race_channel(3_000), 10).await;
        assert!(db
            .fetch_channel(&race_channel(3_000))
            .await
            .unwrap()
            .is_protected());
    });
}

#[tokio::test]
async fn protect_needs_the_owner_and_every_claim_needs_a_member() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let stranger = numbered_user(900);

        // A list signed by a member who does not own the server
        let by_member = SeatListSubmission {
            body: SeatListBody {
                channel_id: CHANNEL.to_string(),
                version: 1,
                device_cap: 5,
                issued_at: 1_790_812_800_000,
                signer_user_id: USER_B.to_string(),
                signer_device_id: DEVICE_B.to_string(),
                seats: vec![USER_B.to_string()],
                v2: None,
            }
            .build()
            .unwrap(),
            signature: signature(1),
            signer_device_id: DEVICE_B.to_string(),
            handover: None,
            authority: None,
        };
        let error = db
            .protect_channel(CHANNEL, &by_member, at(0))
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotOwner), "{error:?}");

        // A genesis list seating a non-member
        let error = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A, stranger.as_str()]), at(0))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        assert!(db.fetch_seat_list(CHANNEL).await.unwrap().is_none());
        assert!(db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty());
        assert!(!db.fetch_channel(CHANNEL).await.unwrap().is_protected());

        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_C]), at(0))
            .await
            .unwrap();

        // A PUT seating a non-member, or a member who has since left
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_C, stranger.as_str()]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        db.soft_delete_member(&MemberCompositeKey {
            server: SERVER.to_string(),
            user: USER_B.to_string(),
        })
        .await
        .unwrap();
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_B, USER_C]),
                true,
                at(0),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
            1
        );

        // Only NEW claims are checked: C leaves while still seated, and a
        // list that keeps C seated still lands
        db.soft_delete_member(&MemberCompositeKey {
            server: SERVER.to_string(),
            user: USER_C.to_string(),
        })
        .await
        .unwrap();
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A, USER_C]),
            true,
            at(0),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
    });
}

// ---------------------------------------------------------------------------
// C1 (W2 audit): a list still naming a user the server removed is refused
// ---------------------------------------------------------------------------

/// C1 (W2 audit; decision 2, confirmed by the user 2026-10-04: a removed or
/// re-invited member is not re-seated until the owner re-seats them). B is
/// kicked and rejoins; the owner's client still names B, so its next list
/// (adding C) would reactivate B's cooling seat with no dialog. That list
/// is refused with B's id and nothing is written, with the growth flag on or
/// off. The list without B lands; only then does a list naming B again
/// land, as an ordinary claim, and only with the flag on. The stored list's
/// byte-identical retry is unaffected. Control: the planner's
/// `seat_list_removed_users` check removed (the first PUT lands and B is
/// seated again).
#[tokio::test]
async fn a_list_still_naming_a_removed_user_is_refused_until_one_without_them_lands() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let genesis = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();

        // B is kicked, then rejoins by invite
        kick(&db, USER_B).await;
        insert_members(&db, SERVER, &[USER_B]).await;

        // The stored list's retry is still the stored success
        let again = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(1, &[USER_A, USER_B]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert!(again.unchanged, "{again:?}");

        for allow_claims in [true, false] {
            let error = db
                .put_seat_list_unchecked(
                    CHANNEL,
                    &submit(2, &[USER_A, USER_B, USER_C]),
                    allow_claims,
                    at(1),
                    Some(SEAT_PUT_REASON),
                )
                .await
                .unwrap_err();
            assert!(
                is_removed_users(&error, &[USER_B]),
                "growth {allow_claims}: {error:?}"
            );
        }
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap(),
            Some(genesis),
            "a refused list writes nothing"
        );
        let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
        assert!(
            seats.iter().all(|seat| seat.user_id != USER_C),
            "C was claimed: {seats:?}"
        );
        assert!(
            seats
                .iter()
                .any(|seat| seat.user_id == USER_B && !seat.is_active()),
            "B was seated again: {seats:?}"
        );

        // The list without B lands
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_C]),
                true,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_C]);
        assert!(outcome.released.is_empty(), "{outcome:?}");

        // Only now is B's re-seat an ordinary claim: refused with the
        // growth flag off, landed with it on
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B, USER_C]),
                false,
                at(3),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_growth_disabled(&error), "{error:?}");
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B, USER_C]),
                true,
                at(3),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B]);

        let active: Vec<String> = db
            .fetch_channel_seats(CHANNEL)
            .await
            .unwrap()
            .into_iter()
            .filter(|seat| seat.is_active())
            .map(|seat| seat.user_id)
            .collect();
        assert_eq!(active, vec![USER_A, USER_B, USER_C]);
    });
}

/// C1: which removals refuse a later list naming the user. The owner's own
/// unseat does not: the list that released B no longer names B, so a list
/// naming B again is an ordinary claim. A release by the server-forced
/// primitive does, whatever drove it: kick, ban, leaving the server of
/// one's own accord and account deletion all run
/// `release_channel_seats_for_user` (6.3), which carries no reason, so a
/// user who LEFT and rejoined is refused like a kicked one (fail closed:
/// their devices are pending removal exactly as after a kick, and the
/// owner's client still lists them). An expired cooldown changes nothing.
/// The signer is never reported, or a forced release of the owner's own
/// seat would wedge every later list.
#[tokio::test]
async fn only_a_server_removal_refuses_a_list_naming_the_user_again() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B, USER_C]), at(0))
            .await
            .unwrap();

        // The owner unseats B, then seats B again
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_C]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B, USER_C]),
                true,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B]);

        // C leaves the server (the leave runs the forced release) and is a
        // member again by the next list, whose time is past C's cooldown
        db.release_channel_seats_for_user(USER_C, Some(SERVER), at(3))
            .await
            .unwrap();
        let expired = at(3 + SEAT_COOLDOWN_DAYS + 1);
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(4, &[USER_A, USER_B, USER_C]),
                true,
                expired,
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_removed_users(&error, &[USER_C]), "{error:?}");

        // A forced release of the signer's own seat never refuses its lists
        db.release_channel_seats_for_user(USER_A, Some(SERVER), expired)
            .await
            .unwrap();
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(4, &[USER_A, USER_B]),
                true,
                expired,
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_A]);
    });
}

/// C1, pure: the rule reads the rows, never a release time. A seat released
/// BEFORE the stored list's `updated_at` while that list names its user is
/// still reported: that is a removal that committed between a seat PUT's
/// snapshot and its commit (the PUT writes no row of a user it keeps). A
/// released seat whose user the stored list does not name (the owner's own
/// unseat), an active seat and the signer are not. With no stored list
/// (genesis) nothing is; a stored body that no longer parses fails closed.
#[test]
fn removed_users_are_read_from_the_rows_not_from_release_times() {
    let row = |user_id: &str, released: Option<i64>| ChannelSeat {
        id: ChannelSeat::composite_id(CHANNEL, user_id),
        channel_id: CHANNEL.to_string(),
        user_id: user_id.to_string(),
        seated_at: at(0),
        released_at: released.map(at),
        cooldown_until: released.map(|days| at(days + SEAT_COOLDOWN_DAYS)),
        release_cause: None,
        keys_received_at: None,
    };
    let unseated = numbered_user(901);
    let stored = SeatList {
        id: CHANNEL.to_string(),
        version: 2,
        body: body_with(2, 1_790_812_800_000, &[USER_A, USER_B, USER_C]),
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        signature: signature(2),
        handovers: vec![],
        updated_at: at(5),
        authority: None,
        handover_floor: 0,
    };
    let seats = vec![
        row(USER_A, Some(1)),
        row(USER_B, Some(1)),
        row(USER_C, None),
        row(&unseated, Some(1)),
    ];
    let next = SeatListBody::parse(&body_with(
        3,
        1_790_812_800_000,
        &[USER_A, USER_B, USER_C, unseated.as_str()],
    ))
    .unwrap();

    assert_eq!(
        seat_list_removed_users(&next, Some(&stored), &seats).unwrap(),
        vec![USER_B]
    );
    assert!(seat_list_removed_users(&next, None, &seats)
        .unwrap()
        .is_empty());

    let mut corrupt = stored.clone();
    corrupt.body = "garbage".to_string();
    assert!(seat_list_removed_users(&next, Some(&corrupt), &seats).is_err());
}

/// C1 with re-review L3, pure: a user the stored list still names who has
/// NO seat row is reported (a landed list has an active row for every user
/// it names, so a missing one was removed); only an active row clears a
/// listed user. Control: the earlier `any(!is_active)` filter.
#[test]
fn a_listed_user_with_no_seat_row_is_reported_as_removed() {
    let rowless = numbered_user(902);
    let stored = SeatList {
        id: CHANNEL.to_string(),
        version: 2,
        body: body_with(2, 1_790_812_800_000, &[USER_A, USER_B, rowless.as_str()]),
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        signature: signature(2),
        handovers: vec![],
        updated_at: at(5),
        authority: None,
        handover_floor: 0,
    };
    let active = |user_id: &str| ChannelSeat {
        id: ChannelSeat::composite_id(CHANNEL, user_id),
        channel_id: CHANNEL.to_string(),
        user_id: user_id.to_string(),
        seated_at: at(0),
        released_at: None,
        cooldown_until: None,
        release_cause: None,
        keys_received_at: None,
    };
    // The signer has no row either: still never reported
    let seats = vec![active(USER_B)];
    let next = SeatListBody::parse(&body_with(
        3,
        1_790_812_800_000,
        &[USER_A, USER_B, rowless.as_str()],
    ))
    .unwrap();

    assert_eq!(
        seat_list_removed_users(&next, Some(&stored), &seats).unwrap(),
        vec![rowless]
    );
}

/// C1 with re-review L3: B is kicked and B's seat row is then deleted
/// outright (what a future released-seat sweep would do); B rejoins. The
/// owner's list still naming B is refused, not answered as a fresh claim of
/// a user with no row. Raw delete on both drivers. Control: the earlier
/// `any(!is_active)` filter (the list lands and seats B again).
#[tokio::test]
async fn a_removed_user_whose_seat_row_is_gone_is_still_refused() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        kick(&db, USER_B).await;

        let seat_id = ChannelSeat::composite_id(CHANNEL, USER_B);
        match &db {
            Database::Reference(reference) => {
                assert!(reference
                    .channel_seats
                    .lock()
                    .await
                    .remove(&seat_id)
                    .is_some());
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let result = mongo
                    .col::<bson::Document>("channel_seats")
                    .delete_one(doc! { "_id": &seat_id })
                    .await
                    .unwrap();
                assert_eq!(result.deleted_count, 1);
            }
        }
        insert_members(&db, SERVER, &[USER_B]).await;
        assert!(db
            .fetch_channel_seats(CHANNEL)
            .await
            .unwrap()
            .iter()
            .all(|seat| seat.user_id != USER_B));

        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A, USER_B, USER_C]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_removed_users(&error, &[USER_B]), "{error:?}");
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
            1
        );
        assert!(db
            .fetch_channel_seats(CHANNEL)
            .await
            .unwrap()
            .iter()
            .all(|seat| seat.user_id != USER_B && seat.user_id != USER_C));
    });
}

/// Rounds of each claim race below (every round uses fresh channels, and a
/// fresh user or server)
const CLAIM_RACE_ROUNDS: u32 = 10;

/// Back-to-back operations per round in the claim races. Each round's
/// stream straddles the one racing kick or transfer, so both of its
/// outcomes (landed before, refused after) occur without any pacing.
const CLAIM_RACE_STREAM: u32 = 8;

/// A kick at the database level, in the decision 11 (W2) order without the
/// thread loop and the events: the first release, the membership delete,
/// then the second release. Every step must succeed. Returns its window,
/// from the start of the first release to the end of the second.
async fn kick(db: &Database, user: &str) -> (Instant, Instant) {
    let started = Instant::now();
    db.release_channel_seats_for_user(user, Some(SERVER), at(0))
        .await
        .expect("first release");
    db.soft_delete_member(&MemberCompositeKey {
        server: SERVER.to_string(),
        user: user.to_string(),
    })
    .await
    .expect("membership delete");
    db.release_channel_seats_for_user(user, Some(SERVER), at(0))
        .await
        .expect("second release");
    (started, Instant::now())
}

/// Once a race with a kick has settled: `user` is not a member and holds no
/// active seat anywhere
async fn assert_kicked_and_unseated(db: &Database, user: &str, round: u32) {
    assert!(
        db.fetch_member(SERVER, user).await.is_err(),
        "round {round}: the kick did not remove the member"
    );
    let active = db
        .fetch_channel_seats_for_user(user)
        .await
        .unwrap()
        .into_iter()
        .filter(|seat| seat.is_active())
        .count();
    assert_eq!(
        active, 0,
        "round {round}: a non-member holds an active seat"
    );
}

/// Tally of a race's outcomes and timing (W2a audit WA#4, fix re-review
/// RR#3). Both outcomes occurring is not enough on its own: the round
/// alternation and the even-round start make it hold even when no claim
/// ever ran while the kick did. So under MONGODB the kick races also assert
/// that at least one claim operation OVERLAPPED the kick window (started
/// before the kick ended and ended after it started). REFERENCE keeps only
/// the outcome guard: its in-memory store does not yield inside an
/// operation and its locks serialize, so nothing there overlaps in time.
#[derive(Default)]
struct RaceTally {
    landed: u32,
    refused: u32,
    /// Rounds whose own stream saw both outcomes, i.e. the kick landed
    /// mid-stream (printed; REFERENCE never yields mid-stream)
    straddled: u32,
    /// Claim operations that overlapped their round's kick window
    overlapped: u32,
    /// Rounds with at least one such claim
    overlap_rounds: u32,
    /// (start, end) of each claim operation of one round's stream
    claims: Vec<(Instant, Instant)>,
}

impl RaceTally {
    /// Fold one round's stream into the run's tally, given that round's
    /// kick window
    fn add_round(&mut self, stream: RaceTally, kick: (Instant, Instant)) {
        let (kick_started, kick_ended) = kick;
        self.landed += stream.landed;
        self.refused += stream.refused;
        if stream.landed > 0 && stream.refused > 0 {
            self.straddled += 1;
        }
        let overlapped = stream
            .claims
            .iter()
            .filter(|(started, ended)| *started < kick_ended && *ended > kick_started)
            .count() as u32;
        self.overlapped += overlapped;
        if overlapped > 0 {
            self.overlap_rounds += 1;
        }
    }

    /// The guards, once every round ran (see the type docs). The overlap
    /// guard is checked first, so a run that never overlapped fails on it.
    fn assert_raced(&self, db: &Database, race: &str) {
        eprintln!(
            "{race}: {} claims landed, {} refused, {} of {CLAIM_RACE_ROUNDS} rounds saw both; \
             {} claims overlapped the kick, in {} of {CLAIM_RACE_ROUNDS} rounds",
            self.landed, self.refused, self.straddled, self.overlapped, self.overlap_rounds
        );
        if !matches!(db, Database::Reference(_)) {
            assert!(
                self.overlapped > 0,
                "{race}: no claim overlapped the kick in any round"
            );
        }
        assert!(
            self.landed > 0 && self.refused > 0,
            "{race}: one-sided race: {} claims landed, {} refused",
            self.landed,
            self.refused
        );
    }
}

#[tokio::test]
async fn seat_puts_racing_a_kick_never_seat_a_non_member() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let mut tally = RaceTally::default();
        for round in 0..CLAIM_RACE_ROUNDS {
            let channel_id = race_channel(4_000 + round);
            let user = numbered_user(4_000 + round);
            insert_members(&db, SERVER, &[user.as_str()]).await;
            protected_in(&db, &channel_id, 10).await;

            // Back to back: seat the user, unseat, seat again ..., ending on
            // a seat attempt, while the kick runs once. No pacing.
            let stream = async {
                let mut tally = RaceTally::default();
                let mut version = 2;
                for step in 0..=CLAIM_RACE_STREAM {
                    let seats: &[&str] = if step % 2 == 0 {
                        &[USER_A, user.as_str()]
                    } else {
                        &[USER_A]
                    };
                    let list = submit_in(&channel_id, version, seats);
                    let started = Instant::now();
                    let put = db
                        .put_seat_list_unchecked(&channel_id, &list, true, at(0), Some(SEAT_PUT_REASON))
                        .await;
                    if step % 2 == 0 {
                        tally.claims.push((started, Instant::now()));
                    }
                    match put {
                        Ok(_) => {
                            version += 1;
                            if step % 2 == 0 {
                                tally.landed += 1;
                            }
                        }
                        Err(error) => {
                            assert!(
                                step % 2 == 0 && is_failed_validation(&error),
                                "round {round} step {step}: {error:?}"
                            );
                            tally.refused += 1;
                        }
                    }
                }
                tally
            };
            let kicked = kick(&db, &user);
            let (stream, window) = if round % 2 == 0 {
                tokio::join!(stream, kicked)
            } else {
                let (window, stream) = tokio::join!(kicked, stream);
                (stream, window)
            };

            tally.add_round(stream, window);
            assert_kicked_and_unseated(&db, &user, round).await;
        }
        tally.assert_raced(&db, "seat PUT vs kick");
    });
}

#[tokio::test]
async fn protects_racing_a_kick_never_seat_a_non_member() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let mut tally = RaceTally::default();
        for round in 0..CLAIM_RACE_ROUNDS {
            let user = numbered_user(5_000 + round);
            insert_members(&db, SERVER, &[user.as_str()]).await;
            let channels: Vec<String> = (0..CLAIM_RACE_STREAM)
                .map(|index| race_channel(10_000 + round * 100 + index))
                .collect();
            for channel_id in &channels {
                protectable_in(&db, channel_id, SERVER, 10).await;
            }

            // Back to back: protect each channel seating the user, while
            // the kick runs once. No pacing: the kick (three short writes)
            // beats most protects under MONGODB, so on even rounds it starts
            // once the first protect has returned (an event, not a timer)
            // and races the rest; on odd rounds it starts at once and is
            // polled first. That start alone makes both outcomes certain, so
            // the overlap guard (`RaceTally`) is what shows a race happened.
            let first_returned = tokio::sync::Notify::new();
            let stream = async {
                let mut tally = RaceTally::default();
                for channel_id in &channels {
                    let genesis = submit_in(channel_id, 1, &[USER_A, user.as_str()]);
                    let started = Instant::now();
                    let protected = db.protect_channel(channel_id, &genesis, at(0)).await;
                    tally.claims.push((started, Instant::now()));
                    first_returned.notify_one();
                    let flag = db.fetch_channel(channel_id).await.unwrap().is_protected();
                    match protected {
                        Ok(outcome) => {
                            assert!(outcome.claimed.contains(&user), "round {round}");
                            assert!(flag, "round {round}");
                            tally.landed += 1;
                        }
                        Err(error) => {
                            assert!(is_failed_validation(&error), "round {round}: {error:?}");
                            assert!(!flag, "round {round}");
                            tally.refused += 1;
                        }
                    }
                }
                tally
            };
            let kicked = async {
                if round % 2 == 0 {
                    first_returned.notified().await;
                }
                kick(&db, &user).await
            };
            let (stream, window) = if round % 2 == 0 {
                tokio::join!(stream, kicked)
            } else {
                let (window, stream) = tokio::join!(kicked, stream);
                (stream, window)
            };

            tally.add_round(stream, window);
            assert_kicked_and_unseated(&db, &user, round).await;
        }
        tally.assert_raced(&db, "protect vs kick");
    });
}

#[tokio::test]
async fn protects_racing_an_ownership_transfer_never_commit_for_a_non_owner() {
    database_test!(|db| async move {
        let mut tally = RaceTally::default();
        for round in 0..CLAIM_RACE_ROUNDS {
            let server_id = format!("01HZXSERVER{round:015}");
            insert_server(&db, &server_id, USER_A).await;
            insert_members(&db, &server_id, &[USER_A]).await;
            let channels: Vec<String> = (0..CLAIM_RACE_STREAM)
                .map(|index| race_channel(20_000 + round * 100 + index))
                .collect();
            for channel_id in &channels {
                protectable_in(&db, channel_id, &server_id, 10).await;
            }

            // Back to back: protect each channel, while the owner is
            // transferred once. Right after the transfer lands, read every
            // channel: a protect that commits later committed for a
            // non-owner. No pacing: the transfer (one write) would otherwise
            // always beat the first protect, so on even rounds it starts
            // once the first protect has returned (an event, not a timer)
            // and races the rest; on odd rounds it starts at once and is
            // polled first (REFERENCE never yields mid-stream, so the poll
            // order is what decides it there).
            let first_returned = tokio::sync::Notify::new();
            let stream = async {
                let mut outcomes = Vec::new();
                for channel_id in &channels {
                    let genesis = submit_in(channel_id, 1, &[USER_A]);
                    outcomes.push(db.protect_channel(channel_id, &genesis, at(0)).await);
                    first_returned.notify_one();
                }
                outcomes
            };
            let transfer = async {
                if round % 2 == 0 {
                    first_returned.notified().await;
                }
                transfer_owner(&db, &server_id, USER_B).await;
                let mut protected = Vec::new();
                for channel_id in &channels {
                    protected.push(db.fetch_channel(channel_id).await.unwrap().is_protected());
                }
                protected
            };
            let (outcomes, protected_after_transfer) = if round % 2 == 0 {
                tokio::join!(stream, transfer)
            } else {
                let (after, outcomes) = tokio::join!(transfer, stream);
                (outcomes, after)
            };

            for (index, outcome) in outcomes.into_iter().enumerate() {
                let channel_id = &channels[index];
                match outcome {
                    Ok(outcome) => {
                        assert!(!outcome.unchanged, "round {round} channel {index}");
                        // Protect may only commit while the signer owns the
                        // server, i.e. before the transfer landed
                        assert!(
                            protected_after_transfer[index],
                            "round {round} channel {index}: protect committed after the owner changed"
                        );
                        tally.landed += 1;
                    }
                    Err(error) => {
                        assert!(
                            matches!(error.error_type, ErrorType::NotOwner),
                            "round {round} channel {index}: {error:?}"
                        );
                        assert!(!db.fetch_channel(channel_id).await.unwrap().is_protected());
                        tally.refused += 1;
                    }
                }
            }
        }
        eprintln!(
            "protect vs transfer: {} protects landed, {} refused",
            tally.landed, tally.refused
        );
    });
}

/// A scoped release reads only the `channel_id` of the server's
/// entitlements (W2a audit WA#6), so an undecodable entitlement of ANOTHER
/// channel cannot fail it (and with it every join, kick, leave and ban in
/// the server). A row whose `channel_id` is unusable still fails it, with
/// nothing released. MONGODB only: the reference store cannot hold an
/// undecodable row. Mutation: the full `ChannelEntitlement` decode.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_corrupt_entitlement_of_another_channel_does_not_block_a_release() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B, USER_C]), at(0))
            .await
            .unwrap();

        // `slot_cap` is not a number and most fields are missing, so every
        // typed read of the row fails
        let other = race_channel(6_000);
        mongo
            .col::<bson::Document>("channel_entitlements")
            .insert_one(doc! {
                "_id": "01HZXCORRUPTENTITLEMENT000",
                "channel_id": &other,
                "server_id": SERVER,
                "slot_cap": "ten",
            })
            .await
            .unwrap();
        assert!(
            mongo
                .col::<ChannelEntitlement>("channel_entitlements")
                .find_one(doc! { "channel_id": &other })
                .await
                .is_err(),
            "precondition: the corrupt entitlement does not decode"
        );

        assert_eq!(
            db.release_channel_seats_for_user(USER_B, Some(SERVER), at(1))
                .await
                .unwrap(),
            vec![CHANNEL]
        );
        let seats = db.fetch_channel_seats_for_user(USER_B).await.unwrap();
        assert_eq!(seats.len(), 1);
        assert_eq!(seats[0].released_at, Some(at(1)));

        // A row of the server without a usable `channel_id` cannot be
        // scoped, so it fails the release closed
        mongo
            .col::<bson::Document>("channel_entitlements")
            .insert_one(doc! {
                "_id": "01HZXCORRUPTENTITLEMENT001",
                "channel_id": 7,
                "server_id": SERVER,
            })
            .await
            .unwrap();
        let error = db
            .release_channel_seats_for_user(USER_C, Some(SERVER), at(1))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error.error_type,
                ErrorType::DatabaseError { collection, .. } if collection == "channel_entitlements"
            ),
            "{error:?}"
        );
        let seats = db.fetch_channel_seats_for_user(USER_C).await.unwrap();
        assert_eq!(seats.len(), 1);
        assert!(seats[0].is_active(), "a failed release released nothing");
    });
}

/// C9 (W2 audit): the release decodes neither the seat nor the group
/// document (a `channel_id` projection, then `update_many` on the same
/// filter), so a seat row and a Text group carrying a field added later
/// (unknown) and a field no typed read decodes still release: the user can
/// still be kicked, banned and can join. The extra field alone would prove
/// nothing (serde skips unknown fields), so each row also carries an
/// undecodable `seated_at` / `member_added`. MONGODB only: the reference
/// store cannot hold such a row. Control: today's typed `find_all` of
/// `ChannelSeat` and `MlsGroup`.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_release_never_decodes_the_seat_or_group_rows() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let group = text_group(0xcc, &owner, 0);
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(
            &db,
            &group.id,
            vec![owner.clone(), device(USER_B, DEVICE_B)],
        )
        .await;

        let seat_id = ChannelSeat::composite_id(CHANNEL, USER_B);
        for (collection, id, corrupt) in [
            ("channel_seats", seat_id.as_str(), "seated_at"),
            ("mls_groups", group.id.as_str(), "member_added"),
        ] {
            let mut set = doc! { "added_by_a_later_release": { "nested": true } };
            set.insert(corrupt, "not decodable");
            let result = mongo
                .col::<bson::Document>(collection)
                .update_one(doc! { "_id": id }, doc! { "$set": set })
                .await
                .unwrap();
            assert_eq!(result.modified_count, 1, "{collection}");
        }
        assert!(
            mongo
                .col::<ChannelSeat>("channel_seats")
                .find_one(doc! { "_id": &seat_id })
                .await
                .is_err(),
            "precondition: the seat row does not decode"
        );
        assert!(
            mongo
                .col::<MlsGroup>("mls_groups")
                .find_one(doc! { "_id": &group.id })
                .await
                .is_err(),
            "precondition: the group does not decode"
        );

        assert_eq!(
            db.release_channel_seats_for_user(USER_B, Some(SERVER), at(1))
                .await
                .unwrap(),
            vec![CHANNEL]
        );
        let millis = |time: Timestamp| {
            time.duration_since(Timestamp::UNIX_EPOCH)
                .whole_milliseconds() as i64
        };
        let seat = mongo
            .col::<bson::Document>("channel_seats")
            .find_one(doc! { "_id": &seat_id })
            .await
            .unwrap()
            .expect("the seat row");
        assert_eq!(seat.get_i64("released_at").ok(), Some(millis(at(1))));
        assert_eq!(
            seat.get_i64("cooldown_until").ok(),
            Some(millis(at(1 + SEAT_COOLDOWN_DAYS)))
        );
        let pending = |row: &bson::Document| -> Vec<String> {
            row.get_array("pending_removals")
                .unwrap()
                .iter()
                .map(|entry| {
                    entry
                        .as_document()
                        .and_then(|entry| entry.get_str("user_id").ok())
                        .unwrap()
                        .to_string()
                })
                .collect()
        };
        let stored = mongo
            .col::<bson::Document>("mls_groups")
            .find_one(doc! { "_id": &group.id })
            .await
            .unwrap()
            .expect("the group");
        assert_eq!(pending(&stored), vec![USER_B]);

        // Still idempotent: nothing left to release, no second entry
        assert!(db
            .release_channel_seats_for_user(USER_B, None, at(2))
            .await
            .unwrap()
            .is_empty());
        let stored = mongo
            .col::<bson::Document>("mls_groups")
            .find_one(doc! { "_id": &group.id })
            .await
            .unwrap()
            .expect("the group");
        assert_eq!(pending(&stored), vec![USER_B]);
    });
}

/// C9 (W2 audit), the closed side: with no row decoded, what still fails a
/// release (fail closed, in one transaction, so nothing is released) is a
/// write the database refuses, or a matched row whose `channel_id` is not a
/// string. Scoped (kick, ban, leave, join): a Text group of the server that
/// lists the user and whose `pending_removals` is not an array refuses the
/// `$push`. Unscoped (account deletion): a seat row of the user with an
/// Int32 `channel_id`. These are the triggers a test that needs a failing
/// release can use now that an undecodable `seated_at` releases. MONGODB
/// only.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_release_that_cannot_be_written_fails_closed_and_releases_nothing() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B, USER_C]), at(0))
            .await
            .unwrap();
        let group = text_group(0xcc, &owner, 0);
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(
            &db,
            &group.id,
            vec![owner.clone(), device(USER_B, DEVICE_B)],
        )
        .await;
        let result = mongo
            .col::<bson::Document>("mls_groups")
            .update_one(
                doc! { "_id": &group.id },
                doc! { "$set": { "pending_removals": "not an array" } },
            )
            .await
            .unwrap();
        assert_eq!(result.modified_count, 1);

        let error = db
            .release_channel_seats_for_user(USER_B, Some(SERVER), at(1))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error.error_type,
                ErrorType::DatabaseError { operation, collection }
                    if operation == "update_many" && collection == "mls_groups"
            ),
            "{error:?}"
        );
        let seats = db.fetch_channel_seats_for_user(USER_B).await.unwrap();
        assert!(seats[0].is_active(), "a failed release released nothing");

        // Unscoped: a seat row whose `channel_id` is an Int32
        mongo
            .col::<bson::Document>("channel_seats")
            .insert_one(doc! {
                "_id": "corrupt",
                "channel_id": 5_i32,
                "user_id": USER_C,
                "seated_at": 0_i64,
            })
            .await
            .unwrap();
        let error = db
            .release_channel_seats_for_user(USER_C, None, at(1))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error.error_type,
                ErrorType::DatabaseError { operation, collection }
                    if operation == "find" && collection == "channel_seats"
            ),
            "{error:?}"
        );
        let seat = db
            .fetch_channel_seats(CHANNEL)
            .await
            .unwrap()
            .into_iter()
            .find(|seat| seat.user_id == USER_C)
            .expect("C's seat");
        assert!(seat.is_active(), "a failed release released nothing");
    });
}

/// C4 (W2 audit): the channel ids of a server's entitlements, sorted, and
/// only that server's. Under MONGODB they are read through a projection: an
/// entitlement row nothing else decodes still answers its `channel_id`, and
/// a row whose `channel_id` is not a string fails the read closed.
#[tokio::test]
async fn entitled_channel_ids_list_every_entitlement_of_the_server() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let (second, first) = (race_channel(6_101), race_channel(6_100));
        protectable_in(&db, &second, SERVER, 10).await;
        protectable_in(&db, &first, SERVER, 10).await;
        protectable_in(&db, &race_channel(6_102), "01HZXOTHERSERVEROTHERSERVE", 10).await;

        assert_eq!(
            db.fetch_entitled_channel_ids(SERVER).await.unwrap(),
            vec![first.clone(), second.clone()]
        );
        assert!(db
            .fetch_entitled_channel_ids("01HZXNOSERVERNOSERVERNOSER")
            .await
            .unwrap()
            .is_empty());

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let corrupt = race_channel(6_103);
            mongo
                .col::<bson::Document>("channel_entitlements")
                .insert_one(doc! {
                    "_id": "01HZXCORRUPTENTITLEMENT100",
                    "channel_id": &corrupt,
                    "server_id": SERVER,
                    "slot_cap": "ten",
                })
                .await
                .unwrap();
            assert_eq!(
                db.fetch_entitled_channel_ids(SERVER).await.unwrap(),
                vec![first.clone(), second.clone(), corrupt]
            );

            mongo
                .col::<bson::Document>("channel_entitlements")
                .insert_one(doc! {
                    "_id": "01HZXCORRUPTENTITLEMENT101",
                    "channel_id": 7,
                    "server_id": SERVER,
                })
                .await
                .unwrap();
            let error = db.fetch_entitled_channel_ids(SERVER).await.unwrap_err();
            assert!(
                matches!(
                    &error.error_type,
                    ErrorType::DatabaseError { collection, .. } if collection == "channel_entitlements"
                ),
                "{error:?}"
            );
        }
    });
}

// ---------------------------------------------------------------------------
// M9 (b6 B47): a Call squat at a Text group's derived id is evicted
// ---------------------------------------------------------------------------

/// Section 5.5: the Text group ids of the 5.1 channel (`CHANNEL`)
const GROUP_ID_G0: &str = "4a4ba4afc6e6ea1c9f4a271f7eded44ea860fdb814e4e1377121e02635a715b5";
const GROUP_ID_G1: &str = "b4989a8d9b082e1668a726aa3303d3eb8b52688d340ca4dc1e0184f61fc67000";

/// Design 3.1, computed here independently of the drivers
fn derived_group_id(channel_id: &str, generation: u32) -> String {
    hex(&Sha256::digest(format!(
        "sloga-text-group-v1\n{channel_id}\n{generation}"
    )))
}

/// A distinct voice channel per squat (the database does not check it;
/// the Call route needs only call access there)
fn call_channel(n: u32) -> String {
    format!("01HZXVOICE{n:016}")
}

fn squatter() -> MlsMemberDevice {
    device(USER_C, DEVICE_B)
}

/// A Call group the squatter registers at `group_id`
fn call_group(group_id: &str, call_channel: &str) -> MlsGroup {
    let squatter = squatter();
    MlsGroup {
        id: group_id.to_string(),
        channel_id: call_channel.to_string(),
        open: true,
        created_by: squatter.clone(),
        created_at: Timestamp::now_utc(),
        current_epoch: 0,
        members: vec![squatter],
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
    }
}

fn call_commit(group_id: &str, epoch: i64) -> crate::MlsCommit {
    crate::MlsCommit {
        id: crate::MlsCommit::composite_id(group_id, epoch),
        group_id: group_id.to_string(),
        epoch,
        committer: squatter(),
        commit: "b3BhcXVl".to_string(),
        size: 6,
        added: vec![],
        removed: vec![],
        created_at: Timestamp::now_utc(),
        rejoin_intents: vec![],
        removed_reasons: vec![],
        welcome: None,
        history_visible: None,
        added_protocols: vec![],
    }
}

/// The device the squat's queued envelope is addressed to: its own per
/// group id, so counting that device's queue counts this squat's envelope
/// only (A6)
fn squat_recipient(group_id: &str) -> (&'static str, String) {
    (USER_B, group_id[..32].to_string())
}

/// Queued envelopes of the squat at `group_id` (A6)
async fn squat_envelopes(db: &Database, group_id: &str) -> usize {
    let (user_id, device_id) = squat_recipient(group_id);
    db.count_e2ee_envelopes(user_id, &device_id).await.unwrap() as usize
}

/// The squat through the REAL Call paths: the group, a won Call commit at
/// epoch 1, a join intent and the commit's queued envelope, i.e. every
/// Call-plane row keyed by the id
async fn squat(db: &Database, group_id: &str, call_channel: &str) {
    assert_eq!(
        db.create_mls_group(&call_group(group_id, call_channel), None)
            .await
            .unwrap(),
        MlsGroupCreateOutcome::Created
    );
    assert!(matches!(
        db.insert_mls_commit(&call_commit(group_id, 1))
            .await
            .unwrap(),
        crate::MlsCommitOutcome::Won
    ));
    let joiner = device(USER_B, DEVICE_A2);
    db.upsert_mls_join_intent(&crate::MlsJoinIntent {
        id: crate::MlsJoinIntent::composite_id(group_id, &joiner.user_id, &joiner.device_id),
        group_id: group_id.to_string(),
        user_id: joiner.user_id,
        device_id: joiner.device_id,
        key_package_ref: "cmVm".to_string(),
        signature: signature(1),
        created_at: at(0),
        generation: None,
        issued_at: None,
        protocol: None,
    })
    .await
    .unwrap();
    let (recipient_user_id, recipient_device_id) = squat_recipient(group_id);
    db.insert_e2ee_envelopes(&[E2EEEnvelope {
        id: ulid::Ulid::new().to_string(),
        recipient_user_id: recipient_user_id.to_string(),
        recipient_device_id,
        sender_user_id: squatter().user_id,
        sender_device_id: squatter().device_id,
        protocol_version: E2EE_PROTOCOL_VERSION,
        sequence: 0,
        ciphertext: "b3BhcXVl".to_string(),
        timestamp: Timestamp::now_utc(),
        content_type: E2EEContentType::MlsCommit,
        group_id: Some(group_id.to_string()),
        epoch: Some(1),
        committer: None,
        added: vec![],
        removed: vec![],
        rejoin_intents: vec![],
        removed_reasons: vec![],
        control: false,
        scope: None,
    }])
    .await
    .unwrap();
}

/// The squat and its Call-plane rows are all still there
async fn assert_squat_intact(db: &Database, group_id: &str, call_channel: &str, case: &str) {
    let group = db
        .fetch_mls_group(group_id)
        .await
        .unwrap_or_else(|error| panic!("{case}: the squat is gone: {error:?}"));
    assert_eq!(group.kind, MlsGroupKind::Call, "{case}");
    assert_eq!(group.channel_id, call_channel, "{case}");
    assert_eq!(
        db.fetch_mls_commits_from(group_id, 0, 10)
            .await
            .unwrap()
            .len(),
        1,
        "{case}: the squat's commit"
    );
    assert_eq!(
        db.fetch_mls_join_intents_for_group(group_id)
            .await
            .unwrap()
            .len(),
        1,
        "{case}: the squat's join intent"
    );
    assert_eq!(
        squat_envelopes(db, group_id).await,
        1,
        "{case}: the squat's queued envelope"
    );
}

/// The Text group stands at `group_id`, and nothing of the squat is left
async fn assert_text_group_replaced_the_squat(
    db: &Database,
    group_id: &str,
    channel_id: &str,
    generation: u32,
    creator: &MlsMemberDevice,
) {
    let group = db.fetch_mls_group(group_id).await.unwrap();
    assert_eq!(group.kind, MlsGroupKind::Text);
    assert_eq!(group.channel_id, channel_id);
    assert_eq!(group.generation, Some(generation));
    assert!(group.open);
    assert_eq!(group.members, vec![creator.clone()]);
    assert!(group.seat_list_ad_sha256.is_some());
    assert!(
        db.fetch_mls_commits_from(group_id, 0, 10)
            .await
            .unwrap()
            .is_empty(),
        "the squat's commits went with it"
    );
    assert!(
        db.fetch_mls_join_intents_for_group(group_id)
            .await
            .unwrap()
            .is_empty(),
        "the squat's join intents went with it"
    );
    // A6 (W2 audit): no envelope queued for the squat is left to reach the
    // Text group's members as that group's
    assert_eq!(
        squat_envelopes(db, group_id).await,
        0,
        "the squat's queued envelopes went with it"
    );
}

/// A REAL Text Update commit at the next epoch of the channel's open Text
/// group must win: no Call commit is left at that `{group}:{epoch}`
async fn assert_text_commit_wins(db: &Database, channel_id: &str, committer: &MlsMemberDevice) {
    let group = db
        .fetch_seat_list_snapshot(channel_id)
        .await
        .unwrap()
        .text_group
        .expect("open Text group");
    let epoch = group.current_epoch + 1;
    let commit = crate::MlsCommit {
        id: crate::MlsCommit::composite_id(&group.id, epoch),
        group_id: group.id.clone(),
        epoch,
        committer: committer.clone(),
        commit: "b3BhcXVl".to_string(),
        size: 6,
        added: vec![],
        removed: vec![],
        created_at: Timestamp::now_utc(),
        rejoin_intents: vec![],
        removed_reasons: vec![],
        welcome: None,
        history_visible: None,
        added_protocols: vec![],
    };
    let outcome = db
        .insert_mls_text_commit(&commit, &group.seat_list_ad_sha256.unwrap(), 0)
        .await
        .unwrap();
    assert!(
        matches!(outcome, crate::MlsCommitOutcome::Won),
        "the Text commit at epoch {epoch} lost to a leftover row: {outcome:?}"
    );
}

#[tokio::test]
async fn a_call_squat_at_the_text_group_id_no_longer_blocks_protect() {
    database_test!(|db| async move {
        // The squats name the 5.5 vector ids: the drivers' derivation must
        // be the design's, or nothing is evicted
        assert_eq!(derived_group_id(CHANNEL, 0), GROUP_ID_G0);
        assert_eq!(derived_group_id(CHANNEL, 1), GROUP_ID_G1);
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);

        // Pre-registered before the channel is even protected
        squat(&db, GROUP_ID_G0, &call_channel(0)).await;
        squat(&db, GROUP_ID_G1, &call_channel(1)).await;

        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let mut first = text_group(0, &owner, 0);
        first.id = GROUP_ID_G0.to_string();
        assert_eq!(
            db.create_text_mls_group(&first, None)
                .await
                .expect("a Call squat must not block the Text create"),
            MlsGroupCreateOutcome::Created
        );

        assert_text_group_replaced_the_squat(&db, GROUP_ID_G0, CHANNEL, 0, &owner).await;
        assert_text_commit_wins(&db, CHANNEL, &owner).await;
        // A squat at another generation's id is untouched
        assert_squat_intact(&db, GROUP_ID_G1, &call_channel(1), "generation 1").await;
    });
}

#[tokio::test]
async fn a_call_squat_at_a_successor_id_no_longer_blocks_supersession() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let mut first = text_group(0, &owner, 0);
        first.id = GROUP_ID_G0.to_string();
        assert_eq!(
            db.create_text_mls_group(&first, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        );

        squat(&db, GROUP_ID_G1, &call_channel(1)).await;
        let generation_2 = derived_group_id(CHANNEL, 2);
        squat(&db, &generation_2, &call_channel(2)).await;

        // A row written before `kind` existed is a Call group too (Mongo
        // only: a Reference row always has its kind)
        if let Database::MongoDb(mongo) = &db {
            let result = mongo
                .col::<bson::Document>("mls_groups")
                .update_one(
                    doc! { "_id": GROUP_ID_G1 },
                    doc! { "$unset": { "kind": "" } },
                )
                .await
                .unwrap();
            assert_eq!(result.modified_count, 1, "precondition: kind removed");
        }

        let mut successor = text_group(0, &owner, 1);
        successor.id = GROUP_ID_G1.to_string();
        assert_eq!(
            db.create_text_mls_group(&successor, Some(GROUP_ID_G0))
                .await
                .expect("a Call squat must not block the successor"),
            MlsGroupCreateOutcome::Created
        );

        assert_text_group_replaced_the_squat(&db, GROUP_ID_G1, CHANNEL, 1, &owner).await;
        let old = db.fetch_mls_group(GROUP_ID_G0).await.unwrap();
        assert!(!old.open);
        assert_eq!(old.superseded_by.as_deref(), Some(GROUP_ID_G1));
        assert_text_commit_wins(&db, CHANNEL, &owner).await;
        assert_squat_intact(&db, &generation_2, &call_channel(2), "generation 2").await;
    });
}

#[tokio::test]
async fn a_text_group_at_the_id_still_answers_as_before() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let mut first = text_group(0, &owner, 0);
        first.id = GROUP_ID_G0.to_string();
        assert_eq!(
            db.create_text_mls_group(&first, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        );

        // The channel's own open Text group: `Conflict`, as before
        assert_eq!(
            db.create_text_mls_group(&first, None).await.unwrap(),
            MlsGroupCreateOutcome::Conflict {
                open_group_id: GROUP_ID_G0.to_string(),
                channel_id: CHANNEL.to_string(),
            }
        );

        // Another channel's Text group at the id (the database does not
        // derive Text ids, the route does): refused, and left as it was
        let other = race_channel(7_000);
        let holder = race_channel(7_001);
        protected_in(&db, &other, 10).await;
        protected_in(&db, &holder, 10).await;
        let taken_id = derived_group_id(&other, 0);
        let mut holding = text_group(0, &owner, 0);
        holding.id = taken_id.clone();
        holding.channel_id = holder.clone();
        assert_eq!(
            db.create_text_mls_group(&holding, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        );

        let mut wanted = text_group(0, &owner, 0);
        wanted.id = taken_id.clone();
        wanted.channel_id = other.clone();
        let error = db.create_text_mls_group(&wanted, None).await.unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        let kept = db.fetch_mls_group(&taken_id).await.unwrap();
        assert_eq!(kept.kind, MlsGroupKind::Text);
        assert_eq!(kept.channel_id, holder);
        assert!(kept.open);
        assert!(db
            .fetch_seat_list_snapshot(&other)
            .await
            .unwrap()
            .text_group
            .is_none());
    });
}

#[tokio::test]
async fn a_refused_text_create_leaves_a_call_squat_untouched() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        squat(&db, GROUP_ID_G0, &call_channel(0)).await;
        let mut first = text_group(0, &owner, 0);
        first.id = GROUP_ID_G0.to_string();

        // No seat list yet
        let error = db.create_text_mls_group(&first, None).await.unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        assert_squat_intact(&db, GROUP_ID_G0, &call_channel(0), "no seat list").await;

        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();

        // Not the signer device
        let mut other_device = text_group(0, &device(USER_A, DEVICE_A2), 0);
        other_device.id = GROUP_ID_G0.to_string();
        let error = db
            .create_text_mls_group(&other_device, None)
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        assert_squat_intact(&db, GROUP_ID_G0, &call_channel(0), "not the signer").await;

        // The signer's create then lands
        assert_eq!(
            db.create_text_mls_group(&first, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        );
        assert_text_group_replaced_the_squat(&db, GROUP_ID_G0, CHANNEL, 0, &owner).await;
    });
}

#[tokio::test]
async fn a_call_group_at_an_id_the_create_does_not_derive_is_never_evicted() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();

        // A random id, another generation's id, another channel's id: none
        // is this generation-0 create's own id, so another call's group
        // there is never deleted
        let cases = [
            ("a random id", "ab".repeat(32)),
            ("generation 1's id", GROUP_ID_G1.to_string()),
            (
                "another channel's id",
                derived_group_id(&race_channel(7_100), 0),
            ),
        ];
        for (n, (case, group_id)) in cases.iter().enumerate() {
            squat(&db, group_id, &call_channel(n as u32)).await;
            let mut naming = text_group(0, &owner, 0);
            naming.id = group_id.clone();
            let error = db.create_text_mls_group(&naming, None).await.unwrap_err();
            assert!(is_invalid_operation(&error), "{case}: {error:?}");
            assert_squat_intact(&db, group_id, &call_channel(n as u32), case).await;
        }
    });
}

/// The squatter re-registering its Call group at `group_id` as fast as it
/// can until `stop`, counting its attempts
async fn resquat_loop(
    db: &Database,
    group_id: &str,
    call_channel: &str,
    stop: &AtomicBool,
    attempts: &AtomicI64,
) {
    while !stop.load(SeqCst) {
        let _ = db
            .create_mls_group(&call_group(group_id, call_channel), None)
            .await;
        attempts.fetch_add(1, SeqCst);
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_text_create_racing_a_resquat_still_lands() {
    database_test!(|db| async move {
        // Under REFERENCE the create holds every lock it needs at once, so
        // this is structural; the eviction's atomicity against a squatter
        // that re-registers in between is exercised under MONGODB
        server_ready(&db).await;
        let owner = device(USER_A, DEVICE_A);
        for iteration in 0..RACE_ITERATIONS {
            let channel_id = race_channel(8_000 + iteration);
            protected_in(&db, &channel_id, 10).await;
            let group_id = derived_group_id(&channel_id, 0);
            let call_channel = call_channel(100 + iteration);
            squat(&db, &group_id, &call_channel).await;

            let mut group = text_group(0, &owner, 0);
            group.id = group_id.clone();
            group.channel_id = channel_id.clone();
            let stop = AtomicBool::new(false);
            let attempts = AtomicI64::new(0);
            let create = async {
                // Fire the create only once the squatter is live
                let live = wait_until(|| attempts.load(SeqCst) >= 1).await;
                let created = db.create_text_mls_group(&group, None).await;
                stop.store(true, SeqCst);
                (live, created)
            };
            let ((live, created), ()) = tokio::join!(
                create,
                resquat_loop(&db, &group_id, &call_channel, &stop, &attempts)
            );

            assert!(live, "iteration {iteration}: the squatter never went live");
            assert_eq!(
                created.unwrap_or_else(|error| panic!(
                    "iteration {iteration}: the Text create was refused: {error:?}"
                )),
                MlsGroupCreateOutcome::Created
            );
            let stored = db.fetch_mls_group(&group_id).await.unwrap();
            assert_eq!(stored.kind, MlsGroupKind::Text, "iteration {iteration}");
            assert_eq!(stored.channel_id, channel_id, "iteration {iteration}");
        }
    });
}

/// The squatter streaming REAL Call commits on its squat, one epoch after
/// the other, until `stop`; counts the wins
async fn call_commit_stream(db: &Database, group_id: &str, stop: &AtomicBool, won: &AtomicI64) {
    while !stop.load(SeqCst) {
        if let Ok(group) = db.fetch_mls_group(group_id).await {
            if group.kind == MlsGroupKind::Call {
                let commit = call_commit(group_id, group.current_epoch + 1);
                if let Ok(crate::MlsCommitOutcome::Won) = db.insert_mls_commit(&commit).await {
                    won.fetch_add(1, SeqCst);
                }
            }
        }
        tokio::task::yield_now().await;
    }
}

/// Rounds of the commit-stream test (each a fresh channel)
const SQUAT_STREAM_ROUNDS: u32 = 8;

#[tokio::test]
async fn a_text_create_lands_while_the_squat_streams_call_commits() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let owner = device(USER_A, DEVICE_A);
        for round in 0..SQUAT_STREAM_ROUNDS {
            let channel_id = race_channel(9_000 + round);
            protected_in(&db, &channel_id, 10).await;
            let group_id = derived_group_id(&channel_id, 0);
            squat(&db, &group_id, &call_channel(200 + round)).await;

            let mut group = text_group(0, &owner, 0);
            group.id = group_id.clone();
            group.channel_id = channel_id.clone();
            let stop = AtomicBool::new(false);
            let won = AtomicI64::new(0);
            let create = async {
                let live = wait_until(|| won.load(SeqCst) >= 2).await;
                let created = db.create_text_mls_group(&group, None).await;
                stop.store(true, SeqCst);
                (live, created)
            };
            let ((live, created), ()) =
                tokio::join!(create, call_commit_stream(&db, &group_id, &stop, &won));

            assert!(live, "round {round}: the commit stream never went live");
            assert_eq!(
                created.unwrap_or_else(|error| panic!(
                    "round {round}: the Text create never landed: {error:?}"
                )),
                MlsGroupCreateOutcome::Created
            );
            let stored = db.fetch_mls_group(&group_id).await.unwrap();
            assert_eq!(stored.kind, MlsGroupKind::Text, "round {round}");

            // Not asserted (a residual outside this driver): a Call commit
            // that read its group before the eviction committed is still
            // inserted after it, since the Call commit path is not one
            // transaction
            let left = db
                .fetch_mls_commits_from(&group_id, 0, 1_000)
                .await
                .unwrap()
                .len();
            if left > 0 {
                eprintln!(
                    "NOTE round {round}: {left} Call commit row(s) landed at the evicted id after the eviction"
                );
            }
        }
    });
}

/// What the Mongo Text create runs mid-transaction (test-only, see
/// `run_text_create_hook`)
type TextCreateHook =
    std::sync::Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// The group id the hook fires for, and the hook. Keyed by id, so the
/// tests running beside the one that sets it are never affected.
static TEXT_CREATE_HOOK: std::sync::Mutex<Option<(String, TextCreateHook)>> =
    std::sync::Mutex::new(None);

/// Called by the Mongo Text create (`ops/mongodb.rs`, `#[cfg(test)]` only)
/// inside every transaction attempt, once the attempt's snapshot is fixed
/// and before it reads and evicts the row at its id
pub(super) async fn run_text_create_hook(group_id: &str) {
    let hook = TEXT_CREATE_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .filter(|(id, _)| id == group_id)
        .map(|(_, hook)| hook.clone());
    if let Some(hook) = hook {
        hook().await;
    }
}

/// How long the squatter's mid-transaction write may wait before the
/// create goes on without it
const SQUAT_WRITE_WAIT_MS: u64 = 300;

#[tokio::test]
async fn a_text_create_claims_the_squat_row_before_the_squatter_can_starve_it() {
    database_test!(|db| async move {
        // MONGODB only (under REFERENCE the create holds every lock it
        // needs at once). The create's FIRST operation writes the squat's
        // row (`claim_groups_first`), so a squatter writing that row while
        // the create is in flight (a won Call commit's effects update) waits
        // for the create's transaction. Without the claim the row is first
        // written by the eviction's delete, after the snapshot, so a write
        // landing in between write-conflicts the attempt, and a squatter
        // that does it on every attempt starves the create until the retry
        // budget runs out. The hook is that squatter, made deterministic.
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        server_ready(&db).await;
        let owner = device(USER_A, DEVICE_A);
        let channel_id = race_channel(9_500);
        protected_in(&db, &channel_id, 10).await;
        let group_id = derived_group_id(&channel_id, 0);
        squat(&db, &group_id, &call_channel(300)).await;

        let fired = std::sync::Arc::new(AtomicI64::new(0));
        let landed = std::sync::Arc::new(AtomicI64::new(0));
        let hook: TextCreateHook = {
            let (mongo, group_id) = (mongo.clone(), group_id.clone());
            let (fired, landed) = (fired.clone(), landed.clone());
            std::sync::Arc::new(move || {
                let (mongo, group_id) = (mongo.clone(), group_id.clone());
                let (fired, landed) = (fired.clone(), landed.clone());
                Box::pin(async move {
                    fired.fetch_add(1, SeqCst);
                    // Outside any transaction, filtered on the Call kind (a
                    // Call commit never writes a Text group)
                    let write = async {
                        mongo
                            .col::<bson::Document>("mls_groups")
                            .update_one(
                                doc! { "_id": &group_id, "kind": "Call" },
                                doc! { "$inc": { "squat_writes": 1_i64 } },
                            )
                            .await
                    };
                    let waited = std::time::Duration::from_millis(SQUAT_WRITE_WAIT_MS);
                    if let Ok(Ok(result)) = tokio::time::timeout(waited, write).await {
                        if result.modified_count == 1 {
                            landed.fetch_add(1, SeqCst);
                        }
                    }
                })
            })
        };
        *TEXT_CREATE_HOOK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((group_id.clone(), hook));

        let mut group = text_group(0, &owner, 0);
        group.id = group_id.clone();
        group.channel_id = channel_id.clone();
        let created = db.create_text_mls_group(&group, None).await;
        *TEXT_CREATE_HOOK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;

        let (fired, landed) = (fired.load(SeqCst), landed.load(SeqCst));
        assert_eq!(
            created.unwrap_or_else(|error| panic!(
                "the squatter starved the Text create ({fired} attempts, its write \
                 landed mid-transaction {landed} times): {error:?}"
            )),
            MlsGroupCreateOutcome::Created
        );
        assert!(fired >= 1, "the hook never ran: the test proves nothing");
        assert_eq!(
            landed, 0,
            "the squatter's write landed while the create's transaction was open"
        );
        assert_text_group_replaced_the_squat(&db, &group_id, &channel_id, 0, &owner).await;
    });
}

/// A cooling seat row exactly as an S1 build (dafb3433) stores it
const SEAT_S1: &str = r#"{"_id":"01J9Z3K4M5N6P7Q8R9S0T1V2W3:01HZXBBBBBBBBBBBBBBBBBBBBB","channel_id":"01J9Z3K4M5N6P7Q8R9S0T1V2W3","user_id":"01HZXBBBBBBBBBBBBBBBBBBBBB","seated_at":"2026-10-04T12:00:00.000Z","released_at":"2026-10-05T12:00:00.000Z","cooldown_until":"2026-10-19T12:00:00.000Z"}"#;

/// A seat list row exactly as an S1 build (dafb3433) stores it
const SEAT_LIST_S1: &str = r#"{"_id":"01J9Z3K4M5N6P7Q8R9S0T1V2W3","version":3,"body":"body","signer_user_id":"01HZXAAAAAAAAAAAAAAAAAAAAA","signer_device_id":"00112233445566778899aabbccddeeff","signature":"c2ln","handovers":[{"body":"handover","signature":"aG8"}],"updated_at":"2026-10-04T12:00:00.000Z"}"#;

/// Decodes `s1`, checks it is byte-identical on re-encode (JSON) and has
/// the same keys as a BSON document, and returns it
fn s1_round_trip<T>(s1: &str) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let parsed: T = serde_json::from_str(s1).expect("an S1 row decodes");
    assert_eq!(serde_json::to_string(&parsed).unwrap(), s1);

    let expected: serde_json::Map<String, serde_json::Value> = serde_json::from_str(s1).unwrap();
    let document = bson::to_document(&parsed).unwrap();
    assert_eq!(
        document.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>(),
        "the stored BSON keys are the S1 keys"
    );
    assert_eq!(bson::from_document::<T>(document).unwrap(), parsed);
    parsed
}

/// S2 (2.3): `release_cause` and `keys_received_at` are absent when `None`,
/// so an S1 seat row decodes and re-encodes byte-identical; set values are
/// stored snake_case under their exact keys
#[test]
fn seat_s2_fields_are_absent_when_empty() {
    let seat: ChannelSeat = s1_round_trip(SEAT_S1);
    assert_eq!(seat.release_cause, None);
    assert_eq!(seat.keys_received_at, None);

    for (cause, wire) in [
        (SeatReleaseCause::OwnerUnseat, "owner_unseat"),
        (SeatReleaseCause::ServerRemoval, "server_removal"),
        (SeatReleaseCause::AccessLost, "access_lost"),
        (SeatReleaseCause::DeviceNeverJoined, "device_never_joined"),
    ] {
        let s2 = ChannelSeat {
            release_cause: Some(cause),
            keys_received_at: Some(seat.seated_at),
            ..seat.clone()
        };
        let value = serde_json::to_value(&s2).unwrap();
        assert_eq!(value["release_cause"], wire);
        assert_eq!(value["keys_received_at"], value["seated_at"]);
        assert_eq!(serde_json::from_value::<ChannelSeat>(value).unwrap(), s2);
        let document = bson::to_document(&s2).unwrap();
        assert_eq!(document.get_str("release_cause").unwrap(), wire);
        assert_eq!(bson::from_document::<ChannelSeat>(document).unwrap(), s2);
    }
}

/// S2 (2.4): `authority` is absent when `None`, so an S1 seat list row
/// decodes and re-encodes byte-identical; a set authority round-trips
#[test]
fn seat_list_authority_is_absent_when_empty() {
    let list: SeatList = s1_round_trip(SEAT_LIST_S1);
    assert_eq!(list.authority, None);

    let s2 = SeatList {
        authority: Some(SignedAuthority {
            body: "authority".to_string(),
            signature: "YXV0aA".to_string(),
        }),
        ..list
    };
    let value = serde_json::to_value(&s2).unwrap();
    assert_eq!(value["authority"]["body"], "authority");
    assert_eq!(value["authority"]["signature"], "YXV0aA");
    let document = bson::to_document(&s2).unwrap();
    assert!(document.contains_key("authority"));
    assert_eq!(bson::from_document::<SeatList>(document).unwrap(), s2);
}

/// `ProtectedChannelChanged.scope` items (7.5): the exact wire strings
#[test]
fn protected_scopes_are_the_wire_strings() {
    assert_eq!(PROTECTED_SCOPE_SEATS, "seats");
    assert_eq!(PROTECTED_SCOPE_TEXT_GROUP, "text_group");
}

// ---------------------------------------------------------------------------
// S2 (W1-1b): the 5.8 `tv2:` vectors and the 4.3 "S2 additions" rules
// ---------------------------------------------------------------------------

// `tv:inputs` seeds (5.1) and `tv2:inputs` (5.8)
const OWNER_SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const MEMBER_SEED: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const NEW_OWNER_SEED: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const CID: &str = "01JA0000000000000000000MSG";
const GROUP_SALT: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const SEAT_V2_VERSION: i64 = 4;
const SEAT_V2_DEVICE_CAP: u32 = 5;
const SEAT_V2_ISSUED_AT: i64 = 1_790_812_860_000;
const AUTHORITY_VERSION: i64 = 1;
const AUTHORITY_ISSUED_AT: i64 = 1_790_812_860_000;
const AUTHORITY_DELEGATE_MAX_DEVICE_CAP: u32 = 5;
const JOIN_GENERATION: u32 = 0;
const JOIN_KEY_PACKAGE_REF: &str = "S2JvaW5LZXlQYWNrYWdlUmVmVjE+/0123456789";
const JOIN_ISSUED_AT: i64 = 1_790_812_870_000;
const SUCCESSION_RANK: u8 = 1;
const SUCCESSION_ISSUED_AT: i64 = 1_790_812_880_000;
const EXTRA1_SEED: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
const EXTRA2_SEED: &str = "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

// Section 5.2 member key; `MAX` of the 5.8 worst case
const MEMBER_IDENTITY_KEY: &str = "Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc";
const MAX_INT: i64 = 9_007_199_254_740_991;

// The `tv2:` expected values, copied verbatim from 5.8. Each test rebuilds
// the value from the inputs above and compares.
const TV2_AUTHORITY_BODY: &str = "sloga-channel-authority-v1\nv:1\nchannel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3\nversion:1\nowner_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA\nsigner_device_id:00112233445566778899aabbccddeeff\nissued_at:1790812860000\nowner_devices:00112233445566778899aabbccddeeff.A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg,0123456789abcdef0123456789abcdef.zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o\ndelegates:01HZXBBBBBBBBBBBBBBBBBBBBB.ffeeddccbbaa99887766554433221100.Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc\ndelegate_scope:seat\ndelegate_max_device_cap:5\nsuccessors:01HZXBBBBBBBBBBBBBBBBBBBBB.ffeeddccbbaa99887766554433221100.Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc\nprev:";
const TV2_AUTHORITY_BODY_SHA256: &str =
    "0277b8d50e6322568380e1fede0ee1a7a03ae70444420445e86d10e99dc7cd71";
const TV2_AUTHORITY_SIGNATURE: &str =
    "xRMnLtvVVtb5tra2OK01NOd+gCbkWfTqnQSYJThQ1Wlc5Cv2XObDdLXviQH/kji2qjWDRj7PMWDTfqkQusupAA";
const TV2_SEAT_LIST_V2_BODY: &str = "sloga-seat-list-v2\nv:2\nchannel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3\nversion:4\ndevice_cap:5\nissued_at:1790812860000\nsigner_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA\nsigner_device_id:00112233445566778899aabbccddeeff\nseats:01HZXAAAAAAAAAAAAAAAAAAAAA,01HZXBBBBBBBBBBBBBBBBBBBBB,01HZXCCCCCCCCCCCCCCCCCCCCC\nauthority:0277b8d50e6322568380e1fede0ee1a7a03ae70444420445e86d10e99dc7cd71\nhistory:visible\nhistory_boundary:\npre_history:kept\ngroup_salt:a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const TV2_SEAT_LIST_V2_BODY_SHA256: &str =
    "6822d2c987006383581ee0cf0c5fd758dd3785bb2c214d514332dd7eed336806";
const TV2_SEAT_LIST_V2_SIGNATURE: &str =
    "2fpKyQ7i80lUPxe8a4K8CjJAeoRR1xH4s3owXpN4L92AeR2ot0pcaRD/qLR8bbH97vLzYNNQ/5jP+M6GXybwAg";
const TV2_GROUP_ID_V2_INPUT_G0_HEX: [&str; 4] = [
    "0013736c6f67612d746578742d67726f75702d7632",
    "001a30314a395a334b344d354e365037513852395330543156325733",
    "0000000000000000",
    "0020a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
];
const TV2_GROUP_ID_V2_G0: &str = "6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3";
const TV2_GROUP_ID_V2_G1: &str = "f5d67f0df1e16b362c46ede8a927a8cb63b95ddca63822da6d691475b56fe81f";
const TV2_GROUP_ID_V2_G64: &str =
    "787025fd12b11b64a85630a1fa261c420d919691633a6ab349a51173c671eb95";
const TV2_GROUP_ID_V2_G65535: &str =
    "c6e859ede61183b2d91d57c50484667f004a96e931dc5cbc38d614674ae5e4c3";
const TV2_COMMIT_AD_V2_HEX: [&str; 8] = [
    "0017736c6f67612d746578742d636f6d6d69742d61642d7632",
    "01e8736c6f67612d736561742d6c6973742d76320a763a320a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a76657273696f6e3a340a6465766963655f6361703a350a6973737565645f61743a313739303831323836303030300a7369676e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a73656174733a3031485a584141414141414141414141414141414141414141412c3031485a584242424242424242424242424242424242424242422c3031485a584343434343434343434343434343434343434343430a617574686f726974793a303237376238643530653633323235363833383065316665646530656531613761303361653730343434343230343435653836643130653939646337636437310a686973746f72793a76697369626c650a686973746f72795f626f756e646172793a0a7072655f686973746f72793a6b6570740a67726f75705f73616c743a61306131613261336134613561366137613861396161616261636164616561666230623162326233623462356236623762386239626162626263626462656266",
    "0040d9fa4ac90ee2f349543f17bc6b82bc0a32407a8451d711f8b37a305e93782fdd80791da8b74a5c6910ffa8b47c6db1fdeef2f360d350ff98cff8ce865f26f002",
    "0001",
    "017f736c6f67612d6f776e65722d68616e646f7665722d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a66726f6d5f757365725f69643a3031485a584141414141414141414141414141414141414141410a66726f6d5f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a66726f6d5f6964656e746974795f6b65793a41364548762f504f454c3464634e3059353076416d57666b316a436270513166486479475a424a564d62670a746f5f757365725f69643a3031485a584141414141414141414141414141414141414141410a746f5f6465766963655f69643a30313233343536373839616263646566303132333435363738396162636465660a746f5f6964656e746974795f6b65793a7a52537a663556756c5447552f332b334f7a3242334d5668316870314f416c4c664434615a44376c38366f0a6973737565645f61743a31373930383132383030303030",
    "004024a9d8b5a88afe2ded612c55ef55e85f2cfd9745da0ec588873a02bbcb3d22e4dd9859965f904db68121a6dfaff604af844fa7a92dbf919100d025fa82247a04",
    "0282736c6f67612d6368616e6e656c2d617574686f726974792d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a76657273696f6e3a310a6f776e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a6973737565645f61743a313739303831323836303030300a6f776e65725f646576696365733a30303131323233333434353536363737383839396161626263636464656566662e41364548762f504f454c3464634e3059353076416d57666b316a436270513166486479475a424a564d62672c30313233343536373839616263646566303132333435363738396162636465662e7a52537a663556756c5447552f332b334f7a3242334d5668316870314f416c4c664434615a44376c38366f0a64656c6567617465733a3031485a584242424242424242424242424242424242424242422e66666565646463636262616139393838373736363535343433333232313130302e4b61793634554738797643794c6871553030304c787a5965556d304c2f684c496c3553386b794b576264630a64656c65676174655f73636f70653a736561740a64656c65676174655f6d61785f6465766963655f6361703a350a737563636573736f72733a3031485a584242424242424242424242424242424242424242422e66666565646463636262616139393838373736363535343433333232313130302e4b61793634554738797643794c6871553030304c787a5965556d304c2f684c496c3553386b794b576264630a707265763a",
    "0040c513272edbd556d6f9b6b6b638ad3534e77e8026e459f4ea9d0498253850d5695ce42bf65ce6c374b5ef8901ff9238b6aa3583463ecf3160d37ea910bacba900",
];
const TV2_COMMIT_AD_V2_SHA256: &str =
    "38495363a9d10a817ed464523a1d17852f6c634008124118d6ff814397299d46";
const TV2_TEXT_JOIN_BODY: &str = "sloga-text-join-v1\nv:1\nuser_id:01HZXBBBBBBBBBBBBBBBBBBBBB\ndevice_id:ffeeddccbbaa99887766554433221100\nchannel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3\ngeneration:0\ngroup_id:6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3\nkey_package_ref:S2JvaW5LZXlQYWNrYWdlUmVmVjE+/0123456789\nissued_at:1790812870000";
const TV2_TEXT_JOIN_SIGNATURE: &str =
    "l6DoK5goYia40tveyilADPFzJ46y8uVz/IUGtdn3DuybteG/t0xU1Hfur8G0siBGCbEVQNxzNiGKayHnCjKABw";
const TV2_SUCCESSION_BODY: &str = "sloga-owner-succession-v1\nv:1\nchannel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3\nfrom_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA\nfrom_identity_key:A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg\nto_user_id:01HZXBBBBBBBBBBBBBBBBBBBBB\nto_device_id:ffeeddccbbaa99887766554433221100\nto_identity_key:Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc\nauthority_sha256:0277b8d50e6322568380e1fede0ee1a7a03ae70444420445e86d10e99dc7cd71\nrank:1\nissued_at:1790812880000";
const TV2_SUCCESSION_SIGNATURE: &str =
    "FTQqMwVpolS3sn+iveaRPZwuthYIbGn1P99OBmLp1OpCrcOYSG8C3o90XFn1LsqMt3yxRBiJqtHkW+6mOEZhCw";
const TV2_WORST_COMMIT_AD_V2_LEN: &str = "14112";
const TV2_WORST_COMMIT_AD_V2_SHA256: &str =
    "745d6adff648976eb588bab96cb005001819f66858b6556bba5f59bf3dcd68c1";

fn unhex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn signing_key(seed_hex: &str) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&unhex(seed_hex).try_into().unwrap())
}

/// b64 of the Ed25519 public key of a seed (5.2)
fn identity_key_of(seed_hex: &str) -> String {
    STANDARD_NO_PAD.encode(signing_key(seed_hex).verifying_key().as_bytes())
}

/// b64 Ed25519 signature by a seed (deterministic, so the 5.8 signatures
/// are reproducible)
fn sign_b64(seed_hex: &str, message: &str) -> String {
    use ed25519_dalek::Signer;
    STANDARD_NO_PAD.encode(signing_key(seed_hex).sign(message.as_bytes()).to_bytes())
}

fn hex32(n: u32) -> String {
    format!("{n:032x}")
}

/// Refused with `FailedValidation` by the rule whose message contains
/// `needle`, so a rule's test fails when that rule is gone even if another
/// rule refuses the input. Every failure names `case`.
fn assert_refused<T: std::fmt::Debug>(result: revolt_result::Result<T>, needle: &str, case: &str) {
    match result {
        Err(error) => match error.error_type {
            ErrorType::FailedValidation { error } => assert!(
                error.contains(needle),
                "{case}: refused with {error:?}, expected {needle:?}"
            ),
            other => panic!("{case}: expected FailedValidation, got {other:?}"),
        },
        Ok(value) => panic!("{case}: expected a refusal, got {value:?}"),
    }
}

fn is_resecuring(error: &revolt_result::Error) -> bool {
    matches!(&error.error_type, ErrorType::ProtectedChannelResecuring { reason } if reason == "owner_device_lost")
}

/// `body` with the value of its one `label:` line replaced
fn with_line(body: &str, label: &str, value: &str) -> String {
    let prefix = format!("{label}:");
    let mut found = 0;
    let lines: Vec<String> = body
        .split('\n')
        .map(|line| {
            if line.starts_with(&prefix) {
                found += 1;
                format!("{prefix}{value}")
            } else {
                line.to_string()
            }
        })
        .collect();
    assert_eq!(found, 1, "{label}");
    lines.join("\n")
}

fn owner_device(device_id: &str, identity_key: &str) -> AuthorityOwnerDevice {
    AuthorityOwnerDevice {
        device_id: device_id.to_string(),
        identity_key: identity_key.to_string(),
    }
}

fn user_device(user_id: &str, device_id: &str, identity_key: &str) -> AuthorityUserDevice {
    AuthorityUserDevice {
        user_id: user_id.to_string(),
        device_id: device_id.to_string(),
        identity_key: identity_key.to_string(),
    }
}

/// The 5.8 authority from its inputs; the owner devices are given out of
/// order (the builder sorts)
fn vector_authority() -> ChannelAuthorityBody {
    ChannelAuthorityBody {
        channel_id: CHANNEL.to_string(),
        version: AUTHORITY_VERSION,
        owner_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        issued_at: AUTHORITY_ISSUED_AT,
        owner_devices: vec![
            owner_device(DEVICE_A2, &identity_key_of(NEW_OWNER_SEED)),
            owner_device(DEVICE_A, &identity_key_of(OWNER_SEED)),
        ],
        delegates: vec![user_device(USER_B, DEVICE_B, &identity_key_of(MEMBER_SEED))],
        delegate_max_device_cap: AUTHORITY_DELEGATE_MAX_DEVICE_CAP,
        successors: vec![user_device(USER_B, DEVICE_B, &identity_key_of(MEMBER_SEED))],
        prev: None,
    }
}

/// The 5.8 seat list v2 (5.3's seats, unsorted: the builder sorts)
fn vector_seat_list_v2(authority_sha256: &str) -> SeatListBody {
    SeatListBody {
        channel_id: CHANNEL.to_string(),
        version: SEAT_V2_VERSION,
        device_cap: SEAT_V2_DEVICE_CAP,
        issued_at: SEAT_V2_ISSUED_AT,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        seats: vec![USER_C.to_string(), USER_A.to_string(), USER_B.to_string()],
        v2: Some(SeatListV2Lines {
            authority_sha256: Some(authority_sha256.to_string()),
            // `seat_v2_history`, `seat_v2_pre_history`
            history: SeatListHistory::Visible,
            history_boundary: None,
            pre_history: SeatListPreHistory::Kept,
            group_salt: GROUP_SALT.to_string(),
        }),
    }
}

/// The 5.8 AD v2 row: the v2 list, the 5.4 handover and the 5.8 authority,
/// every signature computed from its seed
fn vector_v2_row() -> SeatList {
    let authority = ChannelAuthority::build(&vector_authority()).unwrap();
    let body = vector_seat_list_v2(&ChannelAuthority::sha256(&authority))
        .build()
        .unwrap();
    SeatList {
        id: CHANNEL.to_string(),
        version: SEAT_V2_VERSION,
        signature: sign_b64(OWNER_SEED, &body),
        body,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        handovers: vec![SignedHandover {
            body: VECTOR_HANDOVER_BODY.to_string(),
            signature: sign_b64(OWNER_SEED, VECTOR_HANDOVER_BODY),
        }],
        updated_at: at(0),
        authority: Some(SignedAuthority {
            signature: sign_b64(OWNER_SEED, &authority),
            body: authority,
        }),
        handover_floor: 0,
    }
}

/// Chain entries of filler bodies (the AD builder never parses chain
/// entries, as in S1) that bring an AD of `base_len` bytes to `target`
fn filler_chain(base_len: usize, target: usize) -> Vec<SignedHandover> {
    let mut remaining = target - base_len;
    let mut chain = Vec::new();
    while remaining > 0 {
        assert!(remaining > 68, "filler chain cannot hit {target} exactly");
        let len = (remaining - 68).min(1024);
        chain.push(SignedHandover {
            body: "x".repeat(len),
            signature: signature(chain.len() as i64),
        });
        remaining -= 68 + len;
    }
    assert!(chain.len() <= MAX_SEAT_LIST_HANDOVERS);
    chain
}

#[test]
fn s2_seeds_give_the_5_2_identity_keys() {
    assert_eq!(identity_key_of(OWNER_SEED), OWNER_IDENTITY_KEY);
    assert_eq!(identity_key_of(NEW_OWNER_SEED), NEW_OWNER_IDENTITY_KEY);
    assert_eq!(identity_key_of(MEMBER_SEED), MEMBER_IDENTITY_KEY);
}

#[test]
fn authority_matches_the_5_8_vector() {
    let body = ChannelAuthority::build(&vector_authority()).unwrap();
    assert_eq!(body, TV2_AUTHORITY_BODY);
    assert_eq!(ChannelAuthority::sha256(&body), TV2_AUTHORITY_BODY_SHA256);
    assert_eq!(sign_b64(OWNER_SEED, &body), TV2_AUTHORITY_SIGNATURE);

    let mut sorted = vector_authority();
    sorted.owner_devices.reverse();
    assert_eq!(ChannelAuthority::parse(TV2_AUTHORITY_BODY).unwrap(), sorted);
}

#[test]
fn seat_list_v2_matches_the_5_8_vector() {
    let authority = ChannelAuthority::build(&vector_authority()).unwrap();
    let authority_sha256 = ChannelAuthority::sha256(&authority);
    let unsorted = vector_seat_list_v2(&authority_sha256);
    let body = unsorted.build().unwrap();
    assert_eq!(body, TV2_SEAT_LIST_V2_BODY);
    assert_eq!(unsorted.build_v2().unwrap(), TV2_SEAT_LIST_V2_BODY);
    assert_eq!(
        hex(&Sha256::digest(body.as_bytes())),
        TV2_SEAT_LIST_V2_BODY_SHA256
    );
    assert_eq!(sign_b64(OWNER_SEED, &body), TV2_SEAT_LIST_V2_SIGNATURE);

    // `parse` dispatches on the context line; `parse_v1` refuses v2 bytes
    let parsed = SeatListBody::parse(TV2_SEAT_LIST_V2_BODY).unwrap();
    assert_eq!(
        parsed,
        SeatListBody {
            seats: vec![USER_A.to_string(), USER_B.to_string(), USER_C.to_string()],
            ..unsorted
        }
    );
    assert_eq!(
        SeatListBody::parse_v2(TV2_SEAT_LIST_V2_BODY).unwrap(),
        parsed
    );
    assert_refused(
        SeatListBody::parse_v1(TV2_SEAT_LIST_V2_BODY),
        "exactly 9 lines",
        "v2 bytes through parse_v1",
    );
}

/// v1 byte identity: an S1 body still parses as v1 (no v2 lines) and builds
/// back to the same bytes; `build_v2` refuses it
#[test]
fn s1_bodies_still_parse_as_v1_and_rebuild_byte_identical() {
    let parsed = SeatListBody::parse(VECTOR_BODY).unwrap();
    assert_eq!(parsed.v2, None);
    assert_eq!(SeatListBody::parse_v1(VECTOR_BODY).unwrap(), parsed);
    assert_eq!(parsed.build().unwrap(), VECTOR_BODY);
    assert_refused(
        SeatListBody::parse_v2(VECTOR_BODY),
        "exactly 14 lines",
        "v1 bytes through parse_v2",
    );
    assert_refused(
        parsed.build_v2(),
        "v2 lines missing",
        "build_v2 of a v1 body",
    );
}

#[test]
fn seat_list_v2_body_refuses_every_non_canonical_form() {
    let base = TV2_SEAT_LIST_V2_BODY;
    let mut swapped: Vec<&str> = base.split('\n').collect();
    swapped.swap(10, 12);
    let swapped = swapped.join("\n");

    let cases: Vec<(&str, String, &str)> = vec![
        ("trailing LF", format!("{base}\n"), "exactly 14 lines"),
        ("CR", base.replacen('\n', "\r\n", 1), "contains CR"),
        (
            "13 lines",
            base.rsplit_once('\n').unwrap().0.to_string(),
            "exactly 14 lines",
        ),
        (
            "v2 context, v:1",
            base.replace("\nv:2\n", "\nv:1\n"),
            "context or format version",
        ),
        (
            "v1 context, v:2, 14 lines",
            base.replace("sloga-seat-list-v2", "sloga-seat-list-v1"),
            "exactly 9 lines",
        ),
        (
            "v1 context, v:2, 9 lines",
            VECTOR_BODY.replace("\nv:1\n", "\nv:2\n"),
            "context or format version",
        ),
        (
            "authority charset",
            with_line(base, "authority", &TV2_AUTHORITY_BODY_SHA256.to_uppercase()),
            "seat list authority",
        ),
        (
            "authority length",
            with_line(base, "authority", &TV2_AUTHORITY_BODY_SHA256[..63]),
            "seat list authority",
        ),
        (
            "history value",
            with_line(base, "history", "shown"),
            "seat list history",
        ),
        (
            "boundary charset",
            with_line(base, "history_boundary", &CID.to_lowercase()),
            "seat list history_boundary",
        ),
        (
            "pre_history value",
            with_line(base, "pre_history", "gone"),
            "seat list pre_history",
        ),
        (
            "wiped without a boundary",
            with_line(base, "pre_history", "wiped"),
            "wiped without a boundary",
        ),
        (
            "empty salt",
            with_line(base, "group_salt", ""),
            "seat list group_salt",
        ),
        (
            "salt charset",
            with_line(base, "group_salt", &GROUP_SALT.to_uppercase()),
            "seat list group_salt",
        ),
        ("lines out of order", swapped, "seat list label"),
        (
            "seats unsorted",
            with_line(base, "seats", &format!("{USER_B},{USER_A},{USER_C}")),
            "not sorted and unique",
        ),
    ];
    for (case, body, needle) in &cases {
        assert_ne!(body, base, "{case} changed nothing");
        assert_refused(SeatListBody::parse(body), needle, case);
    }

    // Format-valid: an empty authority line, `hidden`, a boundary with `wiped`
    for valid in [
        with_line(base, "authority", ""),
        with_line(base, "history", "hidden"),
        with_line(
            &with_line(base, "history_boundary", CID),
            "pre_history",
            "wiped",
        ),
    ] {
        assert!(SeatListBody::parse(&valid).is_ok(), "{valid}");
    }
}

#[test]
fn channel_authority_refuses_every_format_violation() {
    let base = TV2_AUTHORITY_BODY;
    let a = format!("{DEVICE_A}.{OWNER_IDENTITY_KEY}");
    let a2 = format!("{DEVICE_A2}.{NEW_OWNER_IDENTITY_KEY}");
    let entry = |user: &str, n: u32| format!("{user}.{}.{MEMBER_IDENTITY_KEY}", hex32(n));
    let joined = |entries: Vec<String>| entries.join(",");
    let hash = "ab".repeat(32);

    let cases: Vec<(&str, String, &str)> = vec![
        ("trailing LF", format!("{base}\n"), "exactly 13 lines"),
        ("CR", base.replacen('\n', "\r\n", 1), "contains CR"),
        (
            "12 lines",
            base.rsplit_once('\n').unwrap().0.to_string(),
            "exactly 13 lines",
        ),
        (
            "context",
            base.replace("sloga-channel-authority-v1", "sloga-channel-authority-v2"),
            "context or format version",
        ),
        (
            "format version",
            base.replace("\nv:1\n", "\nv:2\n"),
            "context or format version",
        ),
        (
            "over 3072 bytes",
            with_line(base, "delegates", &"x".repeat(3100)),
            "too long",
        ),
        (
            "label",
            base.replace("owner_user_id:", "owner_user:"),
            "authority label",
        ),
        (
            "channel charset",
            with_line(base, "channel_id", &CHANNEL.to_lowercase()),
            "authority channel_id",
        ),
        (
            "version 0",
            with_line(base, "version", "0"),
            "authority version",
        ),
        (
            "version leading zero",
            with_line(base, "version", "01"),
            "authority version",
        ),
        (
            "version above 2^53 - 1",
            with_line(base, "version", "9007199254740992"),
            "authority version",
        ),
        (
            "owner charset",
            with_line(base, "owner_user_id", &USER_A.to_lowercase()),
            "authority owner_user_id",
        ),
        (
            "signer device charset",
            with_line(base, "signer_device_id", &DEVICE_A.to_uppercase()),
            "authority signer_device_id",
        ),
        (
            "issued_at above 2^53 - 1",
            with_line(base, "issued_at", "9007199254740992"),
            "authority issued_at",
        ),
        (
            "no owner device",
            with_line(base, "owner_devices", ""),
            "owner_devices count",
        ),
        (
            "six owner devices",
            with_line(
                base,
                "owner_devices",
                &joined(
                    (0..6)
                        .map(|n| format!("{}.{OWNER_IDENTITY_KEY}", hex32(n)))
                        .collect(),
                ),
            ),
            "owner_devices count",
        ),
        (
            "owner devices unsorted",
            with_line(base, "owner_devices", &format!("{a2},{a}")),
            "owner_devices not sorted",
        ),
        (
            "owner device twice",
            with_line(
                base,
                "owner_devices",
                &format!("{a},{DEVICE_A}.{NEW_OWNER_IDENTITY_KEY}"),
            ),
            "device id twice",
        ),
        (
            "owner identity key twice",
            with_line(
                base,
                "owner_devices",
                &format!("{a},{DEVICE_A2}.{OWNER_IDENTITY_KEY}"),
            ),
            "owner identity key twice",
        ),
        (
            "signer device not an owner device",
            with_line(base, "signer_device_id", DEVICE_B),
            "no owner_devices entry",
        ),
        (
            "owner entry shape",
            with_line(base, "owner_devices", &format!("{USER_A}.{a}")),
            "entry shape",
        ),
        (
            "owner entry key",
            with_line(
                base,
                "owner_devices",
                &format!("{DEVICE_A}.{}", &OWNER_IDENTITY_KEY[..42]),
            ),
            "entry charset",
        ),
        (
            "empty entry",
            with_line(base, "owner_devices", &format!("{a},,{a2}")),
            "empty entry",
        ),
        (
            "owner as delegate",
            with_line(base, "delegates", &entry(USER_A, 1)),
            "names the owner",
        ),
        (
            "delegates unsorted",
            with_line(
                base,
                "delegates",
                &format!("{},{}", entry(USER_C, 2), entry(USER_B, 1)),
            ),
            "delegates not sorted",
        ),
        (
            "delegate device twice",
            with_line(
                base,
                "delegates",
                &format!("{},{}", entry(USER_B, 1), entry(USER_C, 1)),
            ),
            "device id twice",
        ),
        (
            "eleven delegates",
            with_line(
                base,
                "delegates",
                &joined((0..11).map(|n| entry(&numbered_user(n), n)).collect()),
            ),
            "too many entries",
        ),
        (
            "delegate entry shape",
            with_line(base, "delegates", &format!("{USER_B}.{DEVICE_B}")),
            "entry shape",
        ),
        (
            "delegate scope",
            with_line(base, "delegate_scope", "all"),
            "authority delegate_scope",
        ),
        (
            "empty delegate scope",
            with_line(base, "delegate_scope", ""),
            "authority delegate_scope",
        ),
        (
            "delegate cap above u32",
            with_line(base, "delegate_max_device_cap", "4294967296"),
            "delegate_max_device_cap",
        ),
        (
            "owner as successor",
            with_line(base, "successors", &entry(USER_A, 1)),
            "names the owner",
        ),
        (
            "six successor users",
            with_line(
                base,
                "successors",
                &joined((0..6).map(|n| entry(&numbered_user(n), n)).collect()),
            ),
            "more than 5 successor users",
        ),
        (
            "successors not contiguous",
            with_line(
                base,
                "successors",
                &format!(
                    "{},{},{}",
                    entry(USER_B, 1),
                    entry(USER_C, 2),
                    entry(USER_B, 3)
                ),
            ),
            "not contiguous",
        ),
        (
            "successor devices unsorted",
            with_line(
                base,
                "successors",
                &format!("{},{}", entry(USER_B, 2), entry(USER_B, 1)),
            ),
            "successor devices not sorted",
        ),
        (
            "eleven successors",
            with_line(
                base,
                "successors",
                &joined((0..11).map(|n| entry(&numbered_user(n / 3), n)).collect()),
            ),
            "too many entries",
        ),
        (
            "prev at version 1",
            with_line(base, "prev", &hash),
            "exactly at version 1",
        ),
        (
            "no prev at version 2",
            with_line(base, "version", "2"),
            "exactly at version 1",
        ),
        (
            "prev charset",
            with_line(
                &with_line(base, "version", "2"),
                "prev",
                &hash.to_uppercase(),
            ),
            "authority prev",
        ),
    ];
    for (case, body, needle) in &cases {
        assert_ne!(body, base, "{case} changed nothing");
        assert_refused(ChannelAuthority::parse(body), needle, case);
    }

    // The bounds are inclusive: 5 owner devices, 10 delegates, 5 successor
    // users with 2 devices each, the u32 cap, empty lists
    let five_owner_devices = joined(
        [
            (hex32(1), MEMBER_IDENTITY_KEY.to_string()),
            (hex32(2), identity_key_of(EXTRA1_SEED)),
            (hex32(3), identity_key_of(EXTRA2_SEED)),
            (DEVICE_A.to_string(), OWNER_IDENTITY_KEY.to_string()),
            (DEVICE_A2.to_string(), NEW_OWNER_IDENTITY_KEY.to_string()),
        ]
        .iter()
        .map(|(device, key)| format!("{device}.{key}"))
        .collect(),
    );
    let valid = [
        with_line(base, "owner_devices", &five_owner_devices),
        with_line(
            base,
            "delegates",
            &joined((0..10).map(|n| entry(&numbered_user(n), n)).collect()),
        ),
        with_line(
            base,
            "successors",
            &joined((0..10).map(|n| entry(&numbered_user(n / 2), n)).collect()),
        ),
        with_line(base, "delegate_max_device_cap", "4294967295"),
        with_line(&with_line(base, "delegates", ""), "successors", ""),
        with_line(
            &with_line(base, "version", "9007199254740991"),
            "prev",
            &hash,
        ),
    ];
    for body in &valid {
        assert!(ChannelAuthority::parse(body).is_ok(), "{body}");
    }
}

#[test]
fn text_group_id_v2_matches_the_5_8_vectors() {
    let input = text_group_id_v2_input(CHANNEL, 0, GROUP_SALT).unwrap();
    assert_eq!(input.len(), 91);
    assert_eq!(hex(&input), TV2_GROUP_ID_V2_INPUT_G0_HEX.concat());
    for (generation, expected) in [
        (0, TV2_GROUP_ID_V2_G0),
        (1, TV2_GROUP_ID_V2_G1),
        (64, TV2_GROUP_ID_V2_G64),
        (65_535, TV2_GROUP_ID_V2_G65535),
    ] {
        assert_eq!(
            text_group_id_v2(CHANNEL, generation, GROUP_SALT).unwrap(),
            expected,
            "g = {generation}"
        );
    }

    // The v1 derivation never stands in for a v2 id (3.1.1 control)
    assert_ne!(derived_group_id(CHANNEL, 0), TV2_GROUP_ID_V2_G0);

    assert_refused(
        text_group_id_v2(CHANNEL, 65_536, GROUP_SALT),
        "text group generation",
        "g = 65536",
    );
    assert_refused(
        text_group_id_v2(CHANNEL, 0, &GROUP_SALT.to_uppercase()),
        "text group salt",
        "uppercase salt",
    );
    assert_refused(
        text_group_id_v2(CHANNEL, 0, &GROUP_SALT[..62]),
        "text group salt",
        "short salt",
    );
    assert_refused(
        text_group_id_v2(&CHANNEL.to_lowercase(), 0, GROUP_SALT),
        "text group channel id",
        "lowercase channel",
    );
}

#[test]
fn commit_ad_v2_matches_the_5_8_vector() {
    let row = vector_v2_row();
    assert_eq!(row.handovers[0].signature, VECTOR_HANDOVER_SIGNATURE);

    let ad = row.commit_ad_v2().unwrap();
    assert_eq!(ad.len(), 1744);
    assert_eq!(hex(&ad), TV2_COMMIT_AD_V2_HEX.concat());
    assert_eq!(hex(&Sha256::digest(&ad)), TV2_COMMIT_AD_V2_SHA256);

    // `commit_ad` dispatches a v2 row to the v2 AD, and the group hash
    // follows it (3.12.1: `seat_list_ad_sha256` hashes the v2 bytes)
    assert!(row.is_v2());
    assert_eq!(row.commit_ad().unwrap(), ad);
    assert_eq!(row.commit_ad_sha256().unwrap(), TV2_COMMIT_AD_V2_SHA256);
}

/// v1 byte identity of the AD: an S1 row stays on the v1 AD (5.7), and a v1
/// row never carries an authority
#[test]
fn commit_ad_v1_rows_keep_the_s1_bytes_and_carry_no_authority() {
    let row = SeatList {
        id: CHANNEL.to_string(),
        version: 3,
        body: VECTOR_BODY.to_string(),
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        signature: VECTOR_SIGNATURE.to_string(),
        handovers: vec![SignedHandover {
            body: VECTOR_HANDOVER_BODY.to_string(),
            signature: VECTOR_HANDOVER_SIGNATURE.to_string(),
        }],
        updated_at: at(0),
        authority: None,
        handover_floor: 0,
    };
    assert!(!row.is_v2());
    assert_eq!(
        hex(&row.commit_ad().unwrap()),
        VECTOR_COMMIT_AD_HEX.concat()
    );
    assert_refused(
        row.commit_ad_v2(),
        "exactly 14 lines",
        "v1 row through the v2 AD",
    );

    let with_authority = SeatList {
        authority: vector_v2_row().authority,
        ..row
    };
    assert_refused(
        with_authority.commit_ad(),
        "carries no authority",
        "v1 row with an authority",
    );
}

#[test]
fn commit_ad_v2_refuses_an_authority_that_does_not_match_its_line() {
    let row = vector_v2_row();
    let no_line = SeatListBody {
        v2: Some(SeatListV2Lines {
            authority_sha256: None,
            ..vector_seat_list_v2("").v2.unwrap()
        }),
        ..vector_seat_list_v2("")
    }
    .build()
    .unwrap();

    let missing = SeatList {
        authority: None,
        ..row.clone()
    };
    assert_refused(missing.commit_ad_v2(), "disagree", "a line, no authority");

    let extra = SeatList {
        body: no_line.clone(),
        ..row.clone()
    };
    assert_refused(extra.commit_ad_v2(), "disagree", "an authority, no line");

    let mut other = row.clone();
    other.authority.as_mut().unwrap().body = ChannelAuthority::build(&ChannelAuthorityBody {
        issued_at: AUTHORITY_ISSUED_AT + 1,
        ..vector_authority()
    })
    .unwrap();
    assert_refused(
        other.commit_ad_v2(),
        "does not match the seat list",
        "authority hash differs from the line",
    );

    let mut short = row.clone();
    short.authority.as_mut().unwrap().signature = "AAAA".to_string();
    assert_refused(short.commit_ad_v2(), "signature length", "short signature");

    // Neither: two empty fields close the AD
    let neither = SeatList {
        body: no_line,
        authority: None,
        ..row
    };
    let ad = neither.commit_ad_v2().unwrap();
    assert_eq!(&ad[ad.len() - 4..], &[0, 0, 0, 0]);
}

/// 3.12.1: an AD of exactly 16383 bytes passes and one of 16384 is refused
#[test]
fn commit_ad_v2_is_refused_above_16383_bytes() {
    let mut row = vector_v2_row();
    row.handovers.clear();
    let base = row.commit_ad_v2().unwrap().len();

    row.handovers = filler_chain(base, MAX_COMMIT_AD_LEN);
    assert_eq!(row.commit_ad_v2().unwrap().len(), MAX_COMMIT_AD_LEN);

    row.handovers = filler_chain(base, MAX_COMMIT_AD_LEN + 1);
    assert_refused(row.commit_ad_v2(), "commit ad too long", "16384 bytes");
}

/// 3.12.1 / 5.8 worst case: authority 2836 bytes, list 3161, 16 succession
/// statements of 429, AD 14112 bytes and its SHA-256
#[test]
fn worst_case_commit_ad_v2_matches_the_5_8_vector() {
    let member_key = identity_key_of(MEMBER_SEED);
    let vector_authority_sha256 =
        ChannelAuthority::sha256(&ChannelAuthority::build(&vector_authority()).unwrap());

    let authority = ChannelAuthorityBody {
        channel_id: CHANNEL.to_string(),
        version: MAX_INT,
        owner_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        issued_at: MAX_INT,
        owner_devices: vec![
            owner_device(DEVICE_A, &identity_key_of(OWNER_SEED)),
            owner_device(DEVICE_A2, &identity_key_of(NEW_OWNER_SEED)),
            owner_device(&hex32(1), &member_key),
            owner_device(&hex32(2), &identity_key_of(EXTRA1_SEED)),
            owner_device(&hex32(3), &identity_key_of(EXTRA2_SEED)),
        ],
        delegates: (0..=9)
            .map(|i| user_device(&format!("01HZXD{i:020}"), &hex32(16 + i), &member_key))
            .collect(),
        delegate_max_device_cap: u32::MAX,
        successors: (0..=4)
            .flat_map(|u| {
                let user = format!("01HZXW{u:020}");
                [
                    user_device(&user, &hex32(32 + 2 * u), &member_key),
                    user_device(&user, &hex32(33 + 2 * u), &member_key),
                ]
            })
            .collect(),
        prev: Some(vector_authority_sha256),
    };
    let authority_body = ChannelAuthority::build(&authority).unwrap();
    assert_eq!(authority_body.len(), 2836);
    let authority_sha256 = ChannelAuthority::sha256(&authority_body);

    let mut seats = vec![USER_A.to_string()];
    seats.extend((0..=98).map(|i| format!("01HZXS{i:020}")));
    let list = SeatListBody {
        channel_id: CHANNEL.to_string(),
        version: MAX_INT,
        device_cap: u32::MAX,
        issued_at: MAX_INT,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        seats,
        v2: Some(SeatListV2Lines {
            authority_sha256: Some(authority_sha256.clone()),
            history: SeatListHistory::Visible,
            history_boundary: Some(CID.to_string()),
            pre_history: SeatListPreHistory::Wiped,
            group_salt: GROUP_SALT.to_string(),
        }),
    };
    let list_body = list.build().unwrap();
    assert_eq!(list_body.len(), 3161);

    let chain: Vec<SignedHandover> = (0..=15)
        .map(|i| {
            let body = SuccessionStatement {
                channel_id: CHANNEL.to_string(),
                from_user_id: USER_A.to_string(),
                from_identity_key: identity_key_of(OWNER_SEED),
                to_user_id: format!("01HZXT{i:020}"),
                to_device_id: hex32(i),
                to_identity_key: member_key.clone(),
                authority_sha256: authority_sha256.clone(),
                rank: 5,
                issued_at: MAX_INT,
            }
            .build()
            .unwrap();
            assert_eq!(body.len(), 429);
            SignedHandover {
                signature: sign_b64(MEMBER_SEED, &body),
                body,
            }
        })
        .collect();

    let row = SeatList {
        id: CHANNEL.to_string(),
        version: MAX_INT,
        signature: sign_b64(OWNER_SEED, &list_body),
        body: list_body,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        handovers: chain,
        updated_at: at(0),
        authority: Some(SignedAuthority {
            signature: sign_b64(OWNER_SEED, &authority_body),
            body: authority_body,
        }),
        handover_floor: 0,
    };
    let ad = row.commit_ad_v2().unwrap();
    assert_eq!(ad.len().to_string(), TV2_WORST_COMMIT_AD_V2_LEN);
    assert_eq!(hex(&Sha256::digest(&ad)), TV2_WORST_COMMIT_AD_V2_SHA256);

    // Format-valid, but S2 refuses its boundary and `wiped` (4.3 step 4c)
    assert!(check_seat_list_v2_lines(&list, None).is_err());
}

fn vector_text_join() -> TextJoinPayload {
    TextJoinPayload {
        user_id: USER_B.to_string(),
        device_id: DEVICE_B.to_string(),
        channel_id: CHANNEL.to_string(),
        generation: JOIN_GENERATION,
        group_id: text_group_id_v2(CHANNEL, JOIN_GENERATION, GROUP_SALT).unwrap(),
        key_package_ref: JOIN_KEY_PACKAGE_REF.to_string(),
        issued_at: JOIN_ISSUED_AT,
    }
}

#[test]
fn text_join_payload_matches_the_5_8_vector() {
    let body = vector_text_join().build().unwrap();
    assert_eq!(body, TV2_TEXT_JOIN_BODY);
    assert_eq!(sign_b64(MEMBER_SEED, &body), TV2_TEXT_JOIN_SIGNATURE);
}

#[test]
fn text_join_payload_refuses_out_of_charset_inputs() {
    let good = vector_text_join();
    let cases: Vec<(&str, TextJoinPayload, &str)> = vec![
        (
            "generation 65536",
            TextJoinPayload {
                generation: 65_536,
                ..good.clone()
            },
            "text join generation",
        ),
        (
            "user charset",
            TextJoinPayload {
                user_id: USER_B.to_lowercase(),
                ..good.clone()
            },
            "text join user or channel id",
        ),
        (
            "channel charset",
            TextJoinPayload {
                channel_id: CHANNEL[..25].to_string(),
                ..good.clone()
            },
            "text join user or channel id",
        ),
        (
            "device charset",
            TextJoinPayload {
                device_id: DEVICE_B.to_uppercase(),
                ..good.clone()
            },
            "text join device id",
        ),
        (
            "group id charset",
            TextJoinPayload {
                group_id: good.group_id.to_uppercase(),
                ..good.clone()
            },
            "text join group id",
        ),
        (
            "empty key_package_ref",
            TextJoinPayload {
                key_package_ref: String::new(),
                ..good.clone()
            },
            "text join key_package_ref",
        ),
        (
            "key_package_ref separator",
            TextJoinPayload {
                key_package_ref: "a.b".to_string(),
                ..good.clone()
            },
            "text join key_package_ref",
        ),
        (
            "key_package_ref of 65 chars",
            TextJoinPayload {
                key_package_ref: "A".repeat(65),
                ..good.clone()
            },
            "text join key_package_ref",
        ),
        (
            "negative issued_at",
            TextJoinPayload {
                issued_at: -1,
                ..good.clone()
            },
            "text join issued_at",
        ),
        (
            "issued_at above 2^53 - 1",
            TextJoinPayload {
                issued_at: MAX_INT + 1,
                ..good.clone()
            },
            "text join issued_at",
        ),
    ];
    for (case, payload, needle) in cases {
        assert_refused(payload.build(), needle, case);
    }

    // The bounds are inclusive
    assert!(TextJoinPayload {
        generation: 65_535,
        issued_at: MAX_INT,
        key_package_ref: "A".repeat(64),
        ..good
    }
    .build()
    .is_ok());
}

fn vector_succession() -> SuccessionStatement {
    SuccessionStatement {
        channel_id: CHANNEL.to_string(),
        from_user_id: USER_A.to_string(),
        from_identity_key: identity_key_of(OWNER_SEED),
        to_user_id: USER_B.to_string(),
        to_device_id: DEVICE_B.to_string(),
        to_identity_key: identity_key_of(MEMBER_SEED),
        authority_sha256: ChannelAuthority::sha256(
            &ChannelAuthority::build(&vector_authority()).unwrap(),
        ),
        rank: SUCCESSION_RANK,
        issued_at: SUCCESSION_ISSUED_AT,
    }
}

#[test]
fn succession_statement_matches_the_5_8_vector() {
    let body = vector_succession().build().unwrap();
    assert_eq!(body, TV2_SUCCESSION_BODY);
    assert_eq!(sign_b64(MEMBER_SEED, &body), TV2_SUCCESSION_SIGNATURE);
    assert_eq!(
        SuccessionStatement::parse(TV2_SUCCESSION_BODY).unwrap(),
        vector_succession()
    );
}

#[test]
fn succession_statement_refuses_every_format_violation() {
    let base = TV2_SUCCESSION_BODY;
    let cases: Vec<(&str, String, &str)> = vec![
        ("trailing LF", format!("{base}\n"), "exactly 11 lines"),
        ("CR", base.replacen('\n', "\r\n", 1), "contains CR"),
        (
            "context",
            base.replace("sloga-owner-succession-v1", "sloga-owner-handover-v1"),
            "context or format version",
        ),
        (
            "format version",
            base.replace("\nv:1\n", "\nv:2\n"),
            "context or format version",
        ),
        (
            "over 1024 bytes",
            with_line(base, "to_identity_key", &"x".repeat(1100)),
            "too long",
        ),
        (
            "label",
            base.replace("\nrank:", "\nrnk:"),
            "succession label",
        ),
        ("rank 0", with_line(base, "rank", "0"), "succession rank"),
        ("rank 6", with_line(base, "rank", "6"), "succession rank"),
        (
            "rank leading zero",
            with_line(base, "rank", "01"),
            "succession rank",
        ),
        (
            "authority hash charset",
            with_line(
                base,
                "authority_sha256",
                &TV2_AUTHORITY_BODY_SHA256.to_uppercase(),
            ),
            "succession authority_sha256",
        ),
        (
            "device charset",
            with_line(base, "to_device_id", &DEVICE_B.to_uppercase()),
            "succession device id",
        ),
        (
            "key charset",
            with_line(base, "from_identity_key", &OWNER_IDENTITY_KEY[..42]),
            "succession identity key",
        ),
        (
            "user charset",
            with_line(base, "to_user_id", &USER_B.to_lowercase()),
            "succession user or channel id",
        ),
        (
            "issued_at above 2^53 - 1",
            with_line(base, "issued_at", "9007199254740992"),
            "succession issued_at",
        ),
    ];
    for (case, body, needle) in &cases {
        assert_ne!(body, base, "{case} changed nothing");
        assert_refused(SuccessionStatement::parse(body), needle, case);
    }
    assert!(SuccessionStatement::parse(&with_line(base, "rank", "5")).is_ok());
}

// --- 4.3 S2 rules: helpers ---------------------------------------------------

fn v2_lines(salt: &str) -> SeatListV2Lines {
    SeatListV2Lines {
        authority_sha256: None,
        history: SeatListHistory::Visible,
        history_boundary: None,
        pre_history: SeatListPreHistory::Kept,
        group_salt: salt.to_string(),
    }
}

/// A v2 body (signer A on `signer_device`)
fn v2_body_by(signer_device: &str, version: i64, seats: &[&str], lines: SeatListV2Lines) -> String {
    SeatListBody {
        channel_id: CHANNEL.to_string(),
        version,
        device_cap: 5,
        issued_at: 1_790_812_800_000,
        signer_user_id: USER_A.to_string(),
        signer_device_id: signer_device.to_string(),
        seats: seats.iter().map(|seat| seat.to_string()).collect(),
        v2: Some(lines),
    }
    .build()
    .unwrap()
}

fn v2_body(version: i64, seats: &[&str], lines: SeatListV2Lines) -> String {
    v2_body_by(DEVICE_A, version, seats, lines)
}

fn submit_v2(
    version: i64,
    seats: &[&str],
    lines: SeatListV2Lines,
    authority: Option<SignedAuthority>,
) -> SeatListSubmission {
    SeatListSubmission {
        body: v2_body(version, seats, lines),
        signature: signature(version),
        signer_device_id: DEVICE_A.to_string(),
        handover: None,
        authority,
    }
}

/// The stored row a submission would become (no chain)
fn stored_row(submission: &SeatListSubmission) -> SeatList {
    let body = SeatListBody::parse(&submission.body).unwrap();
    SeatList {
        id: CHANNEL.to_string(),
        version: body.version,
        body: submission.body.clone(),
        signer_user_id: body.signer_user_id,
        signer_device_id: body.signer_device_id,
        signature: submission.signature.clone(),
        handovers: vec![],
        updated_at: at(0),
        authority: submission.authority.clone(),
        handover_floor: 0,
    }
}

fn active_seats(users: &[&str]) -> Vec<ChannelSeat> {
    users
        .iter()
        .map(|user| ChannelSeat {
            id: ChannelSeat::composite_id(CHANNEL, user),
            channel_id: CHANNEL.to_string(),
            user_id: user.to_string(),
            seated_at: at(0),
            released_at: None,
            cooldown_until: None,
            release_cause: None,
            keys_received_at: None,
        })
        .collect()
}

/// The planner as a driver calls it (no open Text group, claims allowed,
/// a removal reason)
fn plan(
    kind: SeatListWriteKind,
    submission: &SeatListSubmission,
    stored: Option<&SeatList>,
    seats: &[ChannelSeat],
    formats_v2: bool,
) -> revolt_result::Result<SeatListWriteDecision> {
    plan_with_reason(
        kind,
        submission,
        stored,
        seats,
        formats_v2,
        Some(SEAT_PUT_REASON),
    )
}

/// [`plan`] with the PUT's `removal_reason` as given (4.3 step 4d)
fn plan_with_reason(
    kind: SeatListWriteKind,
    submission: &SeatListSubmission,
    stored: Option<&SeatList>,
    seats: &[ChannelSeat],
    formats_v2: bool,
    removal_reason: Option<&str>,
) -> revolt_result::Result<SeatListWriteDecision> {
    let entitlement = entitlement(100);
    plan_seat_list_write(&SeatListWriteInput {
        kind,
        channel_id: CHANNEL,
        submission,
        stored,
        entitlement: Some(&entitlement),
        seats,
        text_group: None,
        allow_claims: true,
        server_slots: false,
        formats_v2,
        // S2's tests: the S4 flag off, as in the test configuration
        history_setting: false,
        wipe_history: None,
        text_group_users: &BTreeSet::new(),
        removal_reason,
        recovery_signer_rule: true,
        caller: None,
        now: at(1),
    })
}

fn applied(decision: SeatListWriteDecision) -> SeatListWritePlan {
    match decision {
        SeatListWriteDecision::Apply(plan) => plan,
        other => panic!("expected a write, got {other:?}"),
    }
}

// --- 4.3 step 1 (format; #218) -----------------------------------------------

#[test]
fn step1_protect_takes_a_v2_genesis_only_with_formats_v2_on() {
    let genesis = submit_v2(1, &[USER_A], v2_lines(GROUP_SALT), None);
    let landed = applied(plan(SeatListWriteKind::Protect, &genesis, None, &[], true).unwrap());
    assert!(landed.row.is_v2());
    assert_refused(
        plan(SeatListWriteKind::Protect, &genesis, None, &[], false),
        "a v2 genesis list needs formats_v2",
        "v2 genesis, flag off",
    );
}

#[test]
fn step1_protect_takes_a_v1_genesis_only_with_formats_v2_off() {
    let genesis = submit(1, &[USER_A]);
    let landed = applied(plan(SeatListWriteKind::Protect, &genesis, None, &[], false).unwrap());
    assert!(!landed.row.is_v2());
    assert_refused(
        plan(SeatListWriteKind::Protect, &genesis, None, &[], true),
        "must be v2 while formats_v2 is on",
        "v1 genesis, flag on",
    );
}

#[test]
fn step1_a_v1_list_never_replaces_a_v2_list() {
    let stored = stored_row(&submit_v2(1, &[USER_A, USER_B], v2_lines(GROUP_SALT), None));
    let seats = active_seats(&[USER_A, USER_B]);
    for formats_v2 in [false, true] {
        assert_refused(
            plan(
                SeatListWriteKind::Put,
                &submit(2, &[USER_A, USER_B]),
                Some(&stored),
                &seats,
                formats_v2,
            ),
            "a v1 seat list cannot replace a v2 list",
            &format!("v1 over v2, formats_v2 = {formats_v2}"),
        );
    }
}

/// #218: a channel already on v2 keeps v2 with the flag off: a removal-only
/// PUT lands and a byte-identical re-PUT answers its stored success
#[test]
fn step1_a_v2_channel_keeps_working_with_formats_v2_off() {
    let genesis = submit_v2(1, &[USER_A, USER_B], v2_lines(GROUP_SALT), None);
    let stored = stored_row(&genesis);
    let seats = active_seats(&[USER_A, USER_B]);

    let removal = submit_v2(2, &[USER_A], v2_lines(GROUP_SALT), None);
    let landed = applied(
        plan(
            SeatListWriteKind::Put,
            &removal,
            Some(&stored),
            &seats,
            false,
        )
        .unwrap(),
    );
    assert_eq!(landed.released, vec![USER_B.to_string()]);
    assert!(landed.row.is_v2());
    assert_eq!(
        landed.seat_list_ad_sha256,
        hex(&Sha256::digest(landed.row.commit_ad_v2().unwrap()))
    );

    assert!(matches!(
        plan(
            SeatListWriteKind::Put,
            &genesis,
            Some(&stored),
            &seats,
            false
        ),
        Ok(SeatListWriteDecision::Unchanged(_))
    ));
}

#[test]
fn step1_a_v1_to_v2_upgrade_needs_formats_v2() {
    let stored = stored_row(&submit(1, &[USER_A, USER_B]));
    let seats = active_seats(&[USER_A, USER_B]);
    let upgrade = submit_v2(2, &[USER_A, USER_B], v2_lines(GROUP_SALT), None);

    assert_refused(
        plan(
            SeatListWriteKind::Put,
            &upgrade,
            Some(&stored),
            &seats,
            false,
        ),
        "a v2 seat list over a v1 list needs formats_v2",
        "upgrade, flag off",
    );
    let landed = applied(
        plan(
            SeatListWriteKind::Put,
            &upgrade,
            Some(&stored),
            &seats,
            true,
        )
        .unwrap(),
    );
    assert!(landed.row.is_v2());

    // A v1 channel may stay on v1 with the flag on (#232)
    assert!(matches!(
        plan(
            SeatListWriteKind::Put,
            &submit(2, &[USER_A, USER_B]),
            Some(&stored),
            &seats,
            true
        ),
        Ok(SeatListWriteDecision::Apply(_))
    ));
}

// --- 4.3 step 3b (authority; #215, #225) -------------------------------------

/// An authority over the owner devices A and A2, signed by `signer_device_id`
fn test_authority(
    version: i64,
    signer_device_id: &str,
    prev: Option<String>,
) -> ChannelAuthorityBody {
    ChannelAuthorityBody {
        channel_id: CHANNEL.to_string(),
        version,
        owner_user_id: USER_A.to_string(),
        signer_device_id: signer_device_id.to_string(),
        issued_at: AUTHORITY_ISSUED_AT,
        owner_devices: vec![
            owner_device(DEVICE_A, OWNER_IDENTITY_KEY),
            owner_device(DEVICE_A2, NEW_OWNER_IDENTITY_KEY),
        ],
        delegates: vec![],
        delegate_max_device_cap: 0,
        successors: vec![],
        prev,
    }
}

fn signed_authority(authority: &ChannelAuthorityBody) -> SignedAuthority {
    SignedAuthority {
        body: ChannelAuthority::build(authority).unwrap(),
        signature: signature(authority.version),
    }
}

fn lines_naming(authority: &SignedAuthority) -> SeatListV2Lines {
    SeatListV2Lines {
        authority_sha256: Some(ChannelAuthority::sha256(&authority.body)),
        ..v2_lines(GROUP_SALT)
    }
}

/// A parsed v2 body signed by A's `signer_device`, naming `authority`
fn body_naming(
    version: i64,
    signer_device: &str,
    authority: Option<&SignedAuthority>,
) -> SeatListBody {
    let lines = authority
        .map(lines_naming)
        .unwrap_or_else(|| v2_lines(GROUP_SALT));
    SeatListBody::parse(&v2_body_by(signer_device, version, &[USER_A], lines)).unwrap()
}

/// A stored v2 row (version 1, by A's first device) carrying `authority`
fn stored_with(authority: Option<&SignedAuthority>) -> SeatList {
    SeatList {
        id: CHANNEL.to_string(),
        version: 1,
        body: body_naming(1, DEVICE_A, authority).build().unwrap(),
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        signature: signature(1),
        handovers: vec![],
        updated_at: at(0),
        authority: authority.cloned(),
        handover_floor: 0,
    }
}

#[test]
fn step3b_a_first_authority_is_version_1_and_returns_the_signer_entry_key() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    let change = check_seat_list_authority(&body_naming(1, DEVICE_A, Some(&a1)), Some(&a1), None)
        .unwrap()
        .expect("a first authority is a change");
    assert_eq!(change.authority.version, 1);
    assert_eq!(change.signer_identity_key, OWNER_IDENTITY_KEY);

    // Over a stored v1 list (no authority) too; by the other owner device,
    // its entry's key is the one the route must check
    let v1 = stored_row(&submit(1, &[USER_A]));
    let by_a2 = signed_authority(&test_authority(1, DEVICE_A2, None));
    let change = check_seat_list_authority(
        &body_naming(2, DEVICE_A2, Some(&by_a2)),
        Some(&by_a2),
        Some(&v1),
    )
    .unwrap()
    .expect("a change");
    assert_eq!(change.signer_identity_key, NEW_OWNER_IDENTITY_KEY);

    // No line, no authority, nothing stored: nothing to check
    assert_eq!(
        check_seat_list_authority(&body_naming(1, DEVICE_A, None), None, None).unwrap(),
        None
    );
}

#[test]
fn step3b_a_non_empty_line_needs_its_authority() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    assert_refused(
        check_seat_list_authority(&body_naming(1, DEVICE_A, Some(&a1)), None, None),
        "line without an authority",
        "line, no authority",
    );
}

#[test]
fn step3b_an_authority_needs_its_line() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    assert_refused(
        check_seat_list_authority(&body_naming(1, DEVICE_A, None), Some(&a1), None),
        "authority without a seat list authority line",
        "v2 body with an empty line",
    );
    let v1 = SeatListBody::parse(&body_with(1, 1_790_812_800_000, &[USER_A])).unwrap();
    assert_refused(
        check_seat_list_authority(&v1, Some(&a1), None),
        "authority without a seat list authority line",
        "v1 body",
    );
}

#[test]
fn step3b_the_line_never_empties_over_a_stored_authority() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    assert_refused(
        check_seat_list_authority(
            &body_naming(2, DEVICE_A, None),
            None,
            Some(&stored_with(Some(&a1))),
        ),
        "drops the stored authority",
        "empty line over a stored authority",
    );
}

#[test]
fn step3b_the_authority_hashes_to_the_line() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    let other = signed_authority(&ChannelAuthorityBody {
        issued_at: AUTHORITY_ISSUED_AT + 1,
        ..test_authority(1, DEVICE_A, None)
    });
    assert_refused(
        check_seat_list_authority(&body_naming(1, DEVICE_A, Some(&a1)), Some(&other), None),
        "does not match the seat list authority line",
        "hash differs",
    );
}

#[test]
fn step3b_the_authority_names_the_route_channel() {
    let elsewhere = signed_authority(&ChannelAuthorityBody {
        channel_id: "01J9Z3K4M5N6P7Q8R9S0T1V2W4".to_string(),
        ..test_authority(1, DEVICE_A, None)
    });
    assert_refused(
        check_seat_list_authority(
            &body_naming(1, DEVICE_A, Some(&elsewhere)),
            Some(&elsewhere),
            None,
        ),
        "channel_id does not match",
        "another channel",
    );
}

#[test]
fn step3b_the_authority_owner_is_the_list_signer() {
    let foreign = signed_authority(&ChannelAuthorityBody {
        owner_user_id: USER_B.to_string(),
        ..test_authority(1, DEVICE_A, None)
    });
    assert_refused(
        check_seat_list_authority(
            &body_naming(1, DEVICE_A, Some(&foreign)),
            Some(&foreign),
            None,
        ),
        "owner is not the seat list signer",
        "another owner",
    );
}

#[test]
fn step3b_a_changed_authority_is_signed_by_the_list_signer_device() {
    let by_a2 = signed_authority(&test_authority(1, DEVICE_A2, None));
    assert_refused(
        check_seat_list_authority(&body_naming(1, DEVICE_A, Some(&by_a2)), Some(&by_a2), None),
        "signed by the list's signer device",
        "authority by A2 on a list by A",
    );
}

/// #225: a list from another listed owner device may carry the stored
/// authority unchanged; it is not a change and is not re-verified
#[test]
fn step3b_an_unchanged_authority_rides_on_another_owner_devices_list() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    let stored = stored_with(Some(&a1));
    assert_eq!(
        check_seat_list_authority(
            &body_naming(2, DEVICE_A2, Some(&a1)),
            Some(&a1),
            Some(&stored)
        )
        .unwrap(),
        None
    );

    // Same body, another signature: a change, refused (same version)
    let resigned = SignedAuthority {
        signature: signature(9),
        ..a1.clone()
    };
    assert_refused(
        check_seat_list_authority(
            &body_naming(2, DEVICE_A, Some(&resigned)),
            Some(&resigned),
            Some(&stored),
        ),
        "version must be the stored version + 1",
        "re-signed authority",
    );
}

#[test]
fn step3b_a_change_is_the_stored_version_plus_1() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    let stored = stored_with(Some(&a1));
    let after_a1 = Some(ChannelAuthority::sha256(&a1.body));

    let skipped = signed_authority(&test_authority(3, DEVICE_A, after_a1.clone()));
    let same_version = signed_authority(&ChannelAuthorityBody {
        issued_at: AUTHORITY_ISSUED_AT + 1,
        ..test_authority(1, DEVICE_A, None)
    });
    for (case, authority, stored) in [
        ("a skipped version", &skipped, Some(&stored)),
        (
            "the same version, another body",
            &same_version,
            Some(&stored),
        ),
        (
            "a first authority above version 1",
            &signed_authority(&test_authority(2, DEVICE_A, after_a1.clone())),
            None,
        ),
    ] {
        assert_refused(
            check_seat_list_authority(
                &body_naming(2, DEVICE_A, Some(authority)),
                Some(authority),
                stored,
            ),
            "version must be the stored version + 1",
            case,
        );
    }

    // Never lower: a stored version 3 refuses a version 2
    let a3 = signed_authority(&test_authority(3, DEVICE_A, Some("ab".repeat(32))));
    let lower = signed_authority(&test_authority(
        2,
        DEVICE_A,
        Some(ChannelAuthority::sha256(&a3.body)),
    ));
    assert_refused(
        check_seat_list_authority(
            &body_naming(2, DEVICE_A, Some(&lower)),
            Some(&lower),
            Some(&stored_with(Some(&a3))),
        ),
        "version must be the stored version + 1",
        "a lower version",
    );

    // The next version naming the stored body is accepted
    let a2 = signed_authority(&test_authority(2, DEVICE_A, after_a1));
    assert!(check_seat_list_authority(
        &body_naming(2, DEVICE_A, Some(&a2)),
        Some(&a2),
        Some(&stored)
    )
    .unwrap()
    .is_some());
}

#[test]
fn step3b_a_change_names_the_stored_authority_as_prev() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    let wrong_prev = signed_authority(&test_authority(2, DEVICE_A, Some("ab".repeat(32))));
    assert_refused(
        check_seat_list_authority(
            &body_naming(2, DEVICE_A, Some(&wrong_prev)),
            Some(&wrong_prev),
            Some(&stored_with(Some(&a1))),
        ),
        "prev must name the stored authority",
        "prev names another body",
    );
}

#[test]
fn step3b_the_authority_signature_is_64_bytes_of_b64() {
    let short = SignedAuthority {
        signature: "AAAA".to_string(),
        ..signed_authority(&test_authority(1, DEVICE_A, None))
    };
    assert_refused(
        check_seat_list_authority(&body_naming(1, DEVICE_A, Some(&short)), Some(&short), None),
        "signature length",
        "short signature",
    );
}

/// Step 3b runs in the planner, and the landed row carries the authority
/// its AD v2 binds
#[test]
fn step3b_runs_in_the_planner_and_the_row_carries_the_authority() {
    let a1 = signed_authority(&test_authority(1, DEVICE_A, None));
    let genesis = submit_v2(1, &[USER_A], lines_naming(&a1), Some(a1.clone()));
    let landed = applied(plan(SeatListWriteKind::Protect, &genesis, None, &[], true).unwrap());
    assert_eq!(landed.row.authority, Some(a1.clone()));
    let ad = landed.row.commit_ad_v2().unwrap();
    assert_eq!(landed.seat_list_ad_sha256, hex(&Sha256::digest(&ad)));
    assert!(ad.ends_with(&crate::decode_signature_b64(&a1.signature).unwrap()));

    let without = SeatListSubmission {
        authority: None,
        ..genesis
    };
    assert_refused(
        plan(SeatListWriteKind::Protect, &without, None, &[], true),
        "line without an authority",
        "planner, line without an authority",
    );
}

// --- 4.3 step 4c (immutable and one-way lines) -------------------------------

/// A stored v2 row with the given lines (a boundary or `wiped` row stands
/// for S4 data; S2 never writes one)
fn stored_v2(lines: SeatListV2Lines) -> SeatList {
    stored_row(&submit_v2(1, &[USER_A], lines, None))
}

fn next_v2(lines: SeatListV2Lines) -> SeatListBody {
    SeatListBody::parse(&v2_body(2, &[USER_A], lines)).unwrap()
}

fn with_boundary(lines: SeatListV2Lines, pre_history: SeatListPreHistory) -> SeatListV2Lines {
    SeatListV2Lines {
        history_boundary: Some(CID.to_string()),
        pre_history,
        ..lines
    }
}

#[test]
fn step4c_group_salt_is_immutable() {
    let stored = stored_v2(v2_lines(GROUP_SALT));
    assert_refused(
        check_seat_list_v2_lines(&next_v2(v2_lines(&"5".repeat(64))), Some(&stored)),
        "group_salt is immutable",
        "another salt",
    );
    assert!(check_seat_list_v2_lines(&next_v2(v2_lines(GROUP_SALT)), Some(&stored)).is_ok());
}

#[test]
fn step4c_history_boundary_is_immutable() {
    let stored = stored_v2(with_boundary(
        v2_lines(GROUP_SALT),
        SeatListPreHistory::Kept,
    ));
    assert_refused(
        check_seat_list_v2_lines(&next_v2(v2_lines(GROUP_SALT)), Some(&stored)),
        "history_boundary is immutable",
        "boundary dropped",
    );
}

#[test]
fn step4c_pre_history_never_goes_from_wiped_to_kept() {
    let stored = stored_v2(with_boundary(
        v2_lines(GROUP_SALT),
        SeatListPreHistory::Wiped,
    ));
    assert_refused(
        check_seat_list_v2_lines(&next_v2(v2_lines(GROUP_SALT)), Some(&stored)),
        "cannot go from wiped to kept",
        "wiped to kept",
    );
}

/// Until S4 (`history_setting` off): a `wiped` genesis is refused, and
/// `kept` to `wiped` is refused on the PUT (as it is with the flag on: only
/// the wipe write moves it; fix round F1)
#[test]
fn step4c_pre_history_wiped_is_refused_until_s4() {
    let wiped = next_v2(with_boundary(
        v2_lines(GROUP_SALT),
        SeatListPreHistory::Wiped,
    ));
    assert_refused(
        check_seat_list_v2_lines(&wiped, None),
        "pre_history wiped is refused until S4",
        "wiped genesis",
    );
    let stored = stored_v2(with_boundary(
        v2_lines(GROUP_SALT),
        SeatListPreHistory::Kept,
    ));
    assert_refused(
        check_seat_list_v2_lines(&wiped, Some(&stored)),
        "only through the history wipe",
        "kept to wiped",
    );
}

/// Until S4 (`history_setting` off): a genesis may not carry a boundary; a
/// PUT carrying the stored one unchanged is no new boundary and passes (fix
/// round F1, the H1 wedge)
#[test]
fn step4c_a_new_history_boundary_is_refused_until_s4() {
    let boundary = next_v2(with_boundary(
        v2_lines(GROUP_SALT),
        SeatListPreHistory::Kept,
    ));
    assert_refused(
        check_seat_list_v2_lines(&boundary, None),
        "history_boundary is refused until S4",
        "boundary genesis",
    );
    let stored = stored_v2(with_boundary(
        v2_lines(GROUP_SALT),
        SeatListPreHistory::Kept,
    ));
    assert!(check_seat_list_v2_lines(&boundary, Some(&stored)).is_ok());
}

/// 4.1.1 / PA-18: a stored v1 list is the predecessor `{ authority: empty,
/// history: hidden, history_boundary: empty, pre_history: kept }`: any salt
/// and any `history` (#222), but no boundary
#[test]
fn step4c_a_stored_v1_list_is_the_v2_predecessor() {
    let stored = stored_row(&submit(1, &[USER_A]));
    for history in [SeatListHistory::Visible, SeatListHistory::Hidden] {
        let lines = SeatListV2Lines {
            history,
            ..v2_lines(&"5".repeat(64))
        };
        assert!(check_seat_list_v2_lines(&next_v2(lines), Some(&stored)).is_ok());
    }
    assert_refused(
        check_seat_list_v2_lines(
            &next_v2(with_boundary(
                v2_lines(GROUP_SALT),
                SeatListPreHistory::Kept,
            )),
            Some(&stored),
        ),
        "history_boundary is immutable",
        "a boundary over v1",
    );
}

#[test]
fn step4c_history_may_change_either_way() {
    for (from, to) in [
        (SeatListHistory::Visible, SeatListHistory::Hidden),
        (SeatListHistory::Hidden, SeatListHistory::Visible),
    ] {
        let stored = stored_v2(SeatListV2Lines {
            history: from,
            ..v2_lines(GROUP_SALT)
        });
        let next = next_v2(SeatListV2Lines {
            history: to,
            ..v2_lines(GROUP_SALT)
        });
        assert!(check_seat_list_v2_lines(&next, Some(&stored)).is_ok());
    }
}

/// 4c runs in the planner AFTER the byte-identical return of step 4
#[test]
fn step4c_runs_in_the_planner_after_the_retry_return() {
    let stored_submission = submit_v2(
        1,
        &[USER_A],
        with_boundary(v2_lines(GROUP_SALT), SeatListPreHistory::Kept),
        None,
    );
    let stored = stored_row(&stored_submission);
    let seats = active_seats(&[USER_A]);
    assert!(matches!(
        plan(
            SeatListWriteKind::Put,
            &stored_submission,
            Some(&stored),
            &seats,
            true
        ),
        Ok(SeatListWriteDecision::Unchanged(_))
    ));
    assert_refused(
        plan(
            SeatListWriteKind::Put,
            &submit_v2(2, &[USER_A], v2_lines(&"5".repeat(64)), None),
            Some(&stored),
            &seats,
            true,
        ),
        "group_salt is immutable",
        "planner, new salt",
    );
}

// --- 4.3 step 4d (removal reason) --------------------------------------------

#[test]
fn step4d_a_release_needs_a_non_empty_reason() {
    let released = vec![USER_B.to_string()];
    for reason in [None, Some(""), Some("  \t")] {
        let error = check_removal_reason(&released, reason).unwrap_err();
        assert!(
            matches!(error.error_type, ErrorType::RemovalReasonRequired),
            "{reason:?}"
        );
    }
    assert!(check_removal_reason(&released, Some("left the team")).is_ok());

    // Nothing released (a retry, a growth-only list): no reason needed
    assert!(check_removal_reason(&[], None).is_ok());
}

/// 4.3 step 4d wired into the planner: a list that releases B is refused
/// without a reason (absent, empty, whitespace only) and lands with one;
/// the byte-identical retry of the stored list and a list that only claims
/// need none. Control: the `check_removal_reason` call removed from
/// `plan_seat_list_write`.
#[test]
fn step4d_the_planner_refuses_a_release_without_a_reason() {
    let stored = stored_row(&submit(1, &[USER_A, USER_B]));
    let seats = active_seats(&[USER_A, USER_B]);
    let unseat = submit(2, &[USER_A]);
    let put = |submission: &SeatListSubmission, reason: Option<&str>| {
        plan_with_reason(
            SeatListWriteKind::Put,
            submission,
            Some(&stored),
            &seats,
            false,
            reason,
        )
    };

    for reason in [None, Some(""), Some("  ")] {
        let error = put(&unseat, reason).unwrap_err();
        assert!(
            matches!(error.error_type, ErrorType::RemovalReasonRequired),
            "{reason:?}: {error:?}"
        );
    }
    let landed = applied(put(&unseat, Some("left the team")).unwrap());
    assert_eq!(landed.released, vec![USER_B.to_string()]);

    let retry = put(&submit(1, &[USER_A, USER_B]), None).unwrap();
    assert!(
        matches!(retry, SeatListWriteDecision::Unchanged(_)),
        "{retry:?}"
    );

    let growth = applied(put(&submit(2, &[USER_A, USER_B, USER_C]), None).unwrap());
    assert_eq!(growth.claimed, vec![USER_C.to_string()]);
    assert!(growth.released.is_empty());
}

/// 4.3 step 4d through both drivers: a PUT that releases B without a
/// reason is `RemovalReasonRequired` and writes nothing (neither the list
/// nor B's seat); with one it lands, and its byte-identical retry without
/// one is the stored success. Control: the reason check moved after the
/// write (the refused PUT then leaves version 2 stored).
#[tokio::test]
async fn step4d_a_releasing_put_without_a_reason_writes_nothing() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let sorted_seats = |mut seats: Vec<ChannelSeat>| {
            seats.sort_by(|a, b| a.id.cmp(&b.id));
            seats
        };
        let list_before = db.fetch_seat_list(CHANNEL).await.unwrap();
        let seats_before = sorted_seats(db.fetch_channel_seats(CHANNEL).await.unwrap());

        let unseat = submit(2, &[USER_A]);
        let error = db
            .put_seat_list_unchecked(CHANNEL, &unseat, true, at(1), None)
            .await
            .unwrap_err();
        assert!(
            matches!(error.error_type, ErrorType::RemovalReasonRequired),
            "{error:?}"
        );
        assert_eq!(db.fetch_seat_list(CHANNEL).await.unwrap(), list_before);
        assert_eq!(
            sorted_seats(db.fetch_channel_seats(CHANNEL).await.unwrap()),
            seats_before
        );

        let outcome = db
            .put_seat_list_unchecked(CHANNEL, &unseat, true, at(1), Some("left the team"))
            .await
            .unwrap();
        assert!(!outcome.unchanged);
        assert_eq!(outcome.released, vec![USER_B.to_string()]);

        let retry = db
            .put_seat_list_unchecked(CHANNEL, &unseat, true, at(2), None)
            .await
            .unwrap();
        assert!(retry.unchanged);
        assert_eq!(retry.list.version, 2);
    });
}

// --- 4.3 step 7 (`signer_lost`; #222, #224) ----------------------------------

/// An open Text group whose `signer_lost` names A's first device
fn signer_lost_group(members: &[&str]) -> MlsGroup {
    let mut group = text_group(0x07, &device(USER_A, DEVICE_A2), 1);
    group.members = members.iter().map(|id| device(USER_A, id)).collect();
    group.signer_lost = Some(MlsSignerLost {
        user_id: USER_A.to_string(),
        device_id: DEVICE_A.to_string(),
        cause: MlsSignerLostCause::DeviceRevoked,
        at: at(0),
    });
    group
}

/// An authority change by A2 whose `owner_devices` drops or keeps A
fn recovery_authority(keeps_lost: bool) -> ChannelAuthorityBody {
    let mut authority = test_authority(2, DEVICE_A2, Some("ab".repeat(32)));
    if !keeps_lost {
        authority
            .owner_devices
            .retain(|device| device.device_id != DEVICE_A);
    }
    authority
}

#[test]
fn step7_nothing_to_resolve_without_signer_lost() {
    let list = body_naming(2, DEVICE_A2, None);
    assert_eq!(
        resolve_signer_lost(None, &list, None, false, at(1)).unwrap(),
        SignerLostResolution::NotLost
    );
    let group = text_group(0x07, &device(USER_A, DEVICE_A), 1);
    assert_eq!(
        resolve_signer_lost(Some(&group), &list, None, false, at(1)).unwrap(),
        SignerLostResolution::NotLost
    );
}

#[test]
fn step7_another_device_without_an_authority_change_is_refused() {
    let group = signer_lost_group(&[DEVICE_A, DEVICE_A2]);
    let error = resolve_signer_lost(
        Some(&group),
        &body_naming(2, DEVICE_A2, None),
        None,
        false,
        at(1),
    )
    .unwrap_err();
    assert!(is_resecuring(&error), "{error:?}");
}

#[test]
fn step7_an_authority_still_listing_the_lost_device_is_refused() {
    let group = signer_lost_group(&[DEVICE_A, DEVICE_A2]);
    let error = resolve_signer_lost(
        Some(&group),
        &body_naming(2, DEVICE_A2, None),
        Some(&recovery_authority(true)),
        false,
        at(1),
    )
    .unwrap_err();
    assert!(is_resecuring(&error), "{error:?}");
}

#[test]
fn step7_a_list_by_the_lost_device_itself_is_refused() {
    let group = signer_lost_group(&[DEVICE_A, DEVICE_A2]);
    let error = resolve_signer_lost(
        Some(&group),
        &body_naming(2, DEVICE_A, None),
        Some(&recovery_authority(false)),
        false,
        at(1),
    )
    .unwrap_err();
    assert!(is_resecuring(&error), "{error:?}");
}

#[test]
fn step7_a_qualifying_list_clears_and_queues_the_lost_leaf() {
    let group = signer_lost_group(&[DEVICE_A, DEVICE_A2]);
    assert_eq!(
        resolve_signer_lost(
            Some(&group),
            &body_naming(2, DEVICE_A2, None),
            Some(&recovery_authority(false)),
            false,
            at(1),
        )
        .unwrap(),
        SignerLostResolution::Clear {
            pending_device: Some(MlsPendingDeviceRemoval {
                user_id: USER_A.to_string(),
                device_id: DEVICE_A.to_string(),
                created_at: at(1),
            })
        }
    );
}

/// #224: a lost device that holds no leaf (a recovery successor) is only
/// cleared; an entry nobody can remove would freeze every send
#[test]
fn step7_a_lost_device_without_a_leaf_is_only_cleared() {
    let group = signer_lost_group(&[DEVICE_A2]);
    assert_eq!(
        resolve_signer_lost(
            Some(&group),
            &body_naming(2, DEVICE_A2, None),
            Some(&recovery_authority(false)),
            false,
            at(1),
        )
        .unwrap(),
        SignerLostResolution::Clear {
            pending_device: None
        }
    );
}

#[test]
fn step7_an_already_pending_lost_device_is_not_queued_twice() {
    let mut group = signer_lost_group(&[DEVICE_A, DEVICE_A2]);
    group.pending_device_removals = vec![MlsPendingDeviceRemoval {
        user_id: USER_A.to_string(),
        device_id: DEVICE_A.to_string(),
        created_at: at(0),
    }];
    assert_eq!(
        resolve_signer_lost(
            Some(&group),
            &body_naming(2, DEVICE_A2, None),
            Some(&recovery_authority(false)),
            false,
            at(1),
        )
        .unwrap(),
        SignerLostResolution::Clear {
            pending_device: None
        }
    );
}

// --- AD size in the planner (3.12.1) -----------------------------------------

#[test]
fn the_planner_refuses_a_row_whose_ad_v2_exceeds_16383_bytes() {
    let mut stored = stored_row(&submit_v2(1, &[USER_A], v2_lines(GROUP_SALT), None));
    let next = submit_v2(2, &[USER_A], v2_lines(GROUP_SALT), None);
    let base = stored_row(&next).commit_ad_v2().unwrap().len();
    let seats = active_seats(&[USER_A]);

    stored.handovers = filler_chain(base, MAX_COMMIT_AD_LEN);
    let landed =
        applied(plan(SeatListWriteKind::Put, &next, Some(&stored), &seats, false).unwrap());
    assert_eq!(landed.row.commit_ad().unwrap().len(), MAX_COMMIT_AD_LEN);

    stored.handovers = filler_chain(base, MAX_COMMIT_AD_LEN + 1);
    assert_refused(
        plan(SeatListWriteKind::Put, &next, Some(&stored), &seats, false),
        "commit ad too long",
        "16384-byte AD",
    );
}

// ---------------------------------------------------------------------------
// S2 (W1-2): release causes, release primitives, device revocation, the
// 2.5 clearing rule and the 4.3 step-7 `signer_lost` write
// ---------------------------------------------------------------------------

const DEVICE_C: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";

/// The channel's open Text group
async fn open_group(db: &Database, channel_id: &str) -> MlsGroup {
    db.fetch_seat_list_snapshot(channel_id)
        .await
        .unwrap()
        .text_group
        .expect("an open Text group")
}

/// `user`'s seat row in `channel_id`
async fn seat_of(db: &Database, channel_id: &str, user: &str) -> ChannelSeat {
    db.fetch_channel_seats(channel_id)
        .await
        .unwrap()
        .into_iter()
        .find(|seat| seat.user_id == user)
        .expect("a seat row")
}

/// Test-only edit of a stored group on both drivers (the commit paths that
/// really write these fields belong to another lane)
async fn edit_group(db: &Database, group_id: &str, edit: impl FnOnce(&mut MlsGroup)) {
    match db {
        Database::Reference(reference) => {
            edit(
                reference
                    .mls_groups
                    .lock()
                    .await
                    .get_mut(group_id)
                    .expect("group"),
            );
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let collection = mongo.col::<MlsGroup>("mls_groups");
            let mut group = collection
                .find_one(doc! { "_id": group_id })
                .await
                .unwrap()
                .expect("group");
            edit(&mut group);
            let result = collection
                .replace_one(doc! { "_id": group_id }, &group)
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// Test-only edit of a seat row on both drivers (the Text commit stamps
/// `keys_received_at`; that path belongs to another lane)
async fn edit_seat(
    db: &Database,
    channel_id: &str,
    user: &str,
    edit: impl FnOnce(&mut ChannelSeat),
) {
    let id = ChannelSeat::composite_id(channel_id, user);
    match db {
        Database::Reference(reference) => {
            edit(
                reference
                    .channel_seats
                    .lock()
                    .await
                    .get_mut(&id)
                    .expect("seat"),
            );
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let collection = mongo.col::<ChannelSeat>("channel_seats");
            let mut seat = collection
                .find_one(doc! { "_id": &id })
                .await
                .unwrap()
                .expect("seat");
            edit(&mut seat);
            let result = collection
                .replace_one(doc! { "_id": &id }, &seat)
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// Test-only overwrite of the stored seat-list row on both drivers (the
/// test config keeps `formats_v2` off, so no route can enter v2)
async fn replace_seat_list(db: &Database, row: &SeatList) {
    match db {
        Database::Reference(reference) => {
            reference
                .channel_seat_lists
                .lock()
                .await
                .insert(row.id.clone(), row.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<SeatList>("channel_seat_lists")
                .replace_one(doc! { "_id": &row.id }, row)
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// A v1 list of CHANNEL signed by A's `signer_device`
fn submit_by(signer_device: &str, version: i64, seats: &[&str]) -> SeatListSubmission {
    let mut body = SeatListBody::parse(&body_with(version, 1_790_812_800_000, seats)).unwrap();
    body.signer_device_id = signer_device.to_string();
    SeatListSubmission {
        body: body.build().unwrap(),
        signature: signature(version),
        signer_device_id: signer_device.to_string(),
        handover: None,
        authority: None,
    }
}

/// `signer_lost` naming A's `device_id`, recorded on day `days`
fn lost(device_id: &str, days: i64) -> MlsSignerLost {
    MlsSignerLost {
        user_id: USER_A.to_string(),
        device_id: device_id.to_string(),
        cause: MlsSignerLostCause::DeviceRevoked,
        at: at(days),
    }
}

fn pending_device(user: &str, device_id: &str, days: i64) -> MlsPendingDeviceRemoval {
    MlsPendingDeviceRemoval {
        user_id: user.to_string(),
        device_id: device_id.to_string(),
        created_at: at(days),
    }
}

/// CHANNEL protected with `seats` (cap 10) and its generation-0 Text group,
/// created by A's first device, holding `members`; returns the group id
async fn protected_with_group(
    db: &Database,
    seats: &[&str],
    members: Vec<MlsMemberDevice>,
) -> String {
    setup(db, 10).await;
    db.protect_channel(CHANNEL, &submit(1, seats), at(0))
        .await
        .unwrap();
    let group = text_group(0xcc, &device(USER_A, DEVICE_A), 0);
    db.create_text_mls_group(&group, None).await.unwrap();
    set_group_members(db, &group.id, members).await;
    group.id
}

fn pending_users(group: &MlsGroup) -> Vec<&str> {
    group
        .pending_removals
        .iter()
        .map(|pending| pending.user_id.as_str())
        .collect()
}

/// 2.3 (S2-D21, O-4): the release terms, and a re-seat while cooling
/// clearing the cause but keeping the stamp (F-1)
#[test]
fn a_release_cools_only_once_the_keys_were_received_and_a_cooling_reseat_keeps_them() {
    let mut seat = active_seats(&[USER_B]).remove(0);
    seat.release(at(1), SeatReleaseCause::OwnerUnseat, false)
        .unwrap();
    assert_eq!(
        seat.release_cause,
        Some(SeatReleaseCause::DeviceNeverJoined)
    );
    assert_eq!(seat.cooldown_until, None);
    assert!(!seat.counts_against_cap(at(1)));

    // Stamped by the commit: cools, whatever the cause
    seat.reactivate(at(2));
    seat.keys_received_at = Some(at(2));
    seat.release(at(3), SeatReleaseCause::AccessLost, false)
        .unwrap();
    assert_eq!(seat.release_cause, Some(SeatReleaseCause::AccessLost));
    assert_eq!(seat.cooldown_until, Some(at(3 + SEAT_COOLDOWN_DAYS)));

    // A re-seat while cooling overwrites the cause, keeps the stamp (F-1)
    seat.reactivate(at(4));
    assert_eq!(seat.release_cause, None);
    assert_eq!(seat.keys_received_at, Some(at(2)));
    seat.release(at(5), SeatReleaseCause::ServerRemoval, true)
        .unwrap();
    assert_eq!(seat.release_cause, Some(SeatReleaseCause::ServerRemoval));
    assert!(seat.is_cooling(at(5)));
}

/// 2.5 "Clearing" (#224), pure: only entries whose (user, device) holds a
/// leaf survive
#[test]
fn clearing_keeps_only_pending_device_entries_whose_device_holds_a_leaf() {
    let mut group = text_group(0x07, &device(USER_A, DEVICE_A), 0);
    group.members = vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)];
    group.pending_device_removals = vec![
        pending_device(USER_B, DEVICE_B, 0),
        pending_device(USER_B, DEVICE_C, 0),
        // A member's device id under another user is not that member
        pending_device(USER_C, DEVICE_B, 0),
    ];
    retain_member_pending_device_removals(&mut group);
    assert_eq!(
        group.pending_device_removals,
        vec![pending_device(USER_B, DEVICE_B, 0)]
    );
}

/// 6.3 "Reconciler": `release_channel_seat` is a compare-and-set on
/// `{ active, seated_at }`; a mismatch writes nothing, so a stale reconcile
/// never undoes an owner re-seat. Control: drop the `seated_at` filter.
#[tokio::test]
async fn release_channel_seat_is_a_compare_and_set_on_seated_at() {
    database_test!(|db| async move {
        protected_with_group(
            &db,
            &[USER_A, USER_B],
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;
        edit_seat(&db, CHANNEL, USER_B, |seat| {
            seat.keys_received_at = Some(at(0))
        })
        .await;

        // A wrong `seated_at`: nothing written
        assert!(!db
            .release_channel_seat(CHANNEL, USER_B, at(5), SeatReleaseCause::AccessLost, at(1))
            .await
            .unwrap());
        assert!(seat_of(&db, CHANNEL, USER_B).await.is_active());
        assert!(open_group(&db, CHANNEL).await.pending_removals.is_empty());

        // The read `seated_at`: released with its cause, cooling, one entry
        assert!(db
            .release_channel_seat(CHANNEL, USER_B, at(0), SeatReleaseCause::AccessLost, at(1))
            .await
            .unwrap());
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(seat.released_at, Some(at(1)));
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::AccessLost));
        assert_eq!(seat.cooldown_until, Some(at(1 + SEAT_COOLDOWN_DAYS)));
        let group = open_group(&db, CHANNEL).await;
        assert_eq!(pending_users(&group), vec![USER_B]);
        assert_eq!(group.signer_lost, None);

        // Already released: false, no second entry, nothing rewritten
        assert!(!db
            .release_channel_seat(CHANNEL, USER_B, at(0), SeatReleaseCause::AccessLost, at(2))
            .await
            .unwrap());
        assert_eq!(open_group(&db, CHANNEL).await.pending_removals.len(), 1);
        assert_eq!(seat_of(&db, CHANNEL, USER_B).await.released_at, Some(at(1)));

        // The owner re-seats B (C1: a list without B lands first); a
        // reconcile that read the old seat now matches nothing
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A]),
            true,
            at(2),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(3, &[USER_A, USER_B]),
            true,
            at(2),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(seat.seated_at, at(2));
        assert_eq!(seat.release_cause, None, "a re-seat clears the cause");
        assert_eq!(seat.keys_received_at, Some(at(0)), "cooling: kept");
        assert!(!db
            .release_channel_seat(CHANNEL, USER_B, at(0), SeatReleaseCause::AccessLost, at(3))
            .await
            .unwrap());
        assert!(seat_of(&db, CHANNEL, USER_B).await.is_active());

        // No row at all
        assert!(!db
            .release_channel_seat(CHANNEL, USER_C, at(0), SeatReleaseCause::AccessLost, at(3))
            .await
            .unwrap());
    });
}

/// S2-D15 through `release_channel_seat`: releasing the user who signed the
/// stored list (the reconciler never does, #222) sets `signer_lost` naming
/// the signer device and never queues the signer; another user's release
/// still queues. Control: queue the signer instead.
#[tokio::test]
async fn a_reconciler_release_of_the_list_signer_sets_signer_lost_never_an_entry() {
    database_test!(|db| async move {
        protected_with_group(
            &db,
            &[USER_A, USER_B],
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;

        assert!(db
            .release_channel_seat(CHANNEL, USER_A, at(0), SeatReleaseCause::AccessLost, at(1))
            .await
            .unwrap());
        let group = open_group(&db, CHANNEL).await;
        assert!(group.pending_removals.is_empty());
        assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 1)));
        let seat = seat_of(&db, CHANNEL, USER_A).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::AccessLost));
        assert!(seat.is_cooling(at(2)));

        assert!(db
            .release_channel_seat(CHANNEL, USER_B, at(0), SeatReleaseCause::AccessLost, at(2))
            .await
            .unwrap());
        let group = open_group(&db, CHANNEL).await;
        assert_eq!(pending_users(&group), vec![USER_B]);
        assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 1)));
    });
}

/// S2-D15 through the forced release (kick, ban, leave, deletion): the list
/// signer gets `signer_lost`, never an entry, with `ServerRemoval`.
/// Control: queue the signer instead.
#[tokio::test]
async fn a_forced_release_of_the_list_signer_sets_signer_lost_never_an_entry() {
    database_test!(|db| async move {
        protected_with_group(
            &db,
            &[USER_A, USER_B],
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;

        assert_eq!(
            db.release_channel_seats_for_user(USER_A, Some(SERVER), at(1))
                .await
                .unwrap(),
            vec![CHANNEL]
        );
        let group = open_group(&db, CHANNEL).await;
        assert!(group.pending_removals.is_empty());
        assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 1)));
        let seat = seat_of(&db, CHANNEL, USER_A).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::ServerRemoval));
        assert!(seat.is_cooling(at(2)));

        // Idempotent; another user's forced release queues as before
        assert!(db
            .release_channel_seats_for_user(USER_A, None, at(2))
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.release_channel_seats_for_user(USER_B, None, at(2))
                .await
                .unwrap(),
            vec![CHANNEL]
        );
        let group = open_group(&db, CHANNEL).await;
        assert_eq!(pending_users(&group), vec![USER_B]);
        assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 1)));
    });
}

/// 2.3 (S2-D21): a release while the user never received the keys (no
/// stamp, never in any of the channel's Text groups) writes
/// `DeviceNeverJoined` and frees the slot at once, on every release path.
/// Control: always cool.
#[tokio::test]
async fn an_unused_seat_frees_its_slot_at_once_on_every_release_path() {
    database_test!(|db| async move {
        setup(&db, 2).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let assert_freed = |seat: ChannelSeat| {
            assert_eq!(
                seat.release_cause,
                Some(SeatReleaseCause::DeviceNeverJoined),
                "{}",
                seat.user_id
            );
            assert_eq!(seat.cooldown_until, None, "{}", seat.user_id);
        };

        // The owner's unseat; the slot is free at once (cap 2)
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        assert_freed(seat_of(&db, CHANNEL, USER_B).await);
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(3, &[USER_A, USER_C]),
            true,
            at(1),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();

        // The reconciler's release
        assert!(db
            .release_channel_seat(CHANNEL, USER_C, at(1), SeatReleaseCause::AccessLost, at(2))
            .await
            .unwrap());
        assert_freed(seat_of(&db, CHANNEL, USER_C).await);

        // The forced release, with a Text group that never held B
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(4, &[USER_A]),
            true,
            at(2),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(5, &[USER_A, USER_B]),
            true,
            at(2),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        db.create_text_mls_group(&text_group(0xcc, &device(USER_A, DEVICE_A), 0), None)
            .await
            .unwrap();
        assert_eq!(
            db.release_channel_seats_for_user(USER_B, Some(SERVER), at(3))
                .await
                .unwrap(),
            vec![CHANNEL]
        );
        assert_freed(seat_of(&db, CHANNEL, USER_B).await);
        assert_eq!(
            channel_seats_used(&db.fetch_channel_seats(CHANNEL).await.unwrap(), at(3)),
            1
        );
    });
}

/// 2.3: once the keys count as received the slot cools 14 days on every
/// path: a member device in the open group (owner unseat), a past
/// `member_added` in a CLOSED generation only (forced release; the pre-S2
/// fallback), the commit's `keys_received_at` stamp (the reconciler)
#[tokio::test]
async fn a_used_seat_cools_on_every_release_path() {
    database_test!(|db| async move {
        let owner = device(USER_A, DEVICE_A);
        let user_d = numbered_user(4);
        setup(&db, 10).await;
        insert_members(&db, SERVER, &[user_d.as_str()]).await;
        db.protect_channel(
            CHANNEL,
            &submit(1, &[user_d.as_str(), USER_A, USER_B, USER_C]),
            at(0),
        )
        .await
        .unwrap();

        // C was added in generation 0 and has not rejoined generation 1
        let first = text_group(0xcc, &owner, 0);
        db.create_text_mls_group(&first, None).await.unwrap();
        edit_group(&db, &first.id, |group| {
            group.member_added.push(MlsMemberAdded {
                user_id: USER_C.to_string(),
                device_id: DEVICE_C.to_string(),
                epoch: 1,
                at: at(0),
            })
        })
        .await;
        let successor = text_group(0xdd, &owner, 1);
        db.create_text_mls_group(&successor, Some(&first.id))
            .await
            .unwrap();
        set_group_members(
            &db,
            &successor.id,
            vec![owner.clone(), device(USER_B, DEVICE_B)],
        )
        .await;
        edit_seat(&db, CHANNEL, &user_d, |seat| {
            seat.keys_received_at = Some(at(0))
        })
        .await;

        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[user_d.as_str(), USER_A, USER_C]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::OwnerUnseat));
        assert_eq!(seat.cooldown_until, Some(at(1 + SEAT_COOLDOWN_DAYS)));

        db.release_channel_seats_for_user(USER_C, Some(SERVER), at(2))
            .await
            .unwrap();
        let seat = seat_of(&db, CHANNEL, USER_C).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::ServerRemoval));
        assert_eq!(seat.cooldown_until, Some(at(2 + SEAT_COOLDOWN_DAYS)));

        assert!(db
            .release_channel_seat(CHANNEL, &user_d, at(0), SeatReleaseCause::AccessLost, at(3))
            .await
            .unwrap());
        let seat = seat_of(&db, CHANNEL, &user_d).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::AccessLost));
        assert_eq!(seat.cooldown_until, Some(at(3 + SEAT_COOLDOWN_DAYS)));
    });
}

/// The `race_channel(n)` channels for `n` in `range`, each protected
/// (genesis A) with an open Text group created by A's first device and
/// holding `members(index)`
async fn channels_with_groups(
    db: &Database,
    count: u32,
    members: impl Fn(usize) -> Vec<MlsMemberDevice>,
) -> Vec<String> {
    server_ready(db).await;
    let owner = device(USER_A, DEVICE_A);
    let channels: Vec<String> = (1..=count).map(race_channel).collect();
    for (index, channel_id) in channels.iter().enumerate() {
        protected_in(db, channel_id, 10).await;
        let mut group = text_group(0xa0 + index as u8, &owner, 0);
        group.channel_id = channel_id.clone();
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(db, &group.id, members(index)).await;
    }
    channels
}

/// 6.3 "Device revocation", the pending pass: every OPEN Text group holding
/// the device gets one entry; a repeat adds nothing and returns nothing
#[tokio::test]
async fn a_device_revocation_queues_the_device_in_every_open_group_holding_it() {
    database_test!(|db| async move {
        let channels = channels_with_groups(&db, 3, |index| {
            let mut members = vec![device(USER_A, DEVICE_A)];
            if index < 2 {
                members.push(device(USER_B, DEVICE_B));
            }
            members
        })
        .await;

        assert_eq!(
            db.add_pending_device_removal(USER_B, DEVICE_B, at(1))
                .await
                .unwrap(),
            channels[..2].to_vec()
        );
        for (index, channel_id) in channels.iter().enumerate() {
            let group = open_group(&db, channel_id).await;
            let expected = if index < 2 {
                vec![pending_device(USER_B, DEVICE_B, 1)]
            } else {
                vec![]
            };
            assert_eq!(group.pending_device_removals, expected, "{channel_id}");
            assert_eq!(group.signer_lost, None, "{channel_id}");
            assert!(group.pending_removals.is_empty(), "{channel_id}");
        }

        assert!(db
            .add_pending_device_removal(USER_B, DEVICE_B, at(2))
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            open_group(&db, &channels[0]).await.pending_device_removals,
            vec![pending_device(USER_B, DEVICE_B, 1)]
        );
        assert!(db
            .add_pending_device_removal(USER_B, DEVICE_C, at(2))
            .await
            .unwrap()
            .is_empty());
    });
}

/// S2-D15 (#222) through the revocation pass: the device that signed a
/// channel's stored list sets that open group's `signer_lost`, whether or
/// not it still holds a leaf there, and is never queued; another owner
/// device is queued as usual. Control: queue the signer instead.
#[tokio::test]
async fn a_device_revocation_of_the_list_signer_sets_signer_lost_never_an_entry() {
    database_test!(|db| async move {
        let channels = channels_with_groups(&db, 2, |index| {
            // The second channel: the signer device holds no leaf any more
            if index == 0 {
                vec![device(USER_A, DEVICE_A), device(USER_A, DEVICE_A2)]
            } else {
                vec![device(USER_A, DEVICE_A2)]
            }
        })
        .await;

        assert_eq!(
            db.add_pending_device_removal(USER_A, DEVICE_A, at(1))
                .await
                .unwrap(),
            channels
        );
        for channel_id in &channels {
            let group = open_group(&db, channel_id).await;
            assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 1)), "{channel_id}");
            assert!(group.pending_device_removals.is_empty(), "{channel_id}");
        }

        // A repeat keeps the first `signer_lost`
        assert!(db
            .add_pending_device_removal(USER_A, DEVICE_A, at(2))
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            open_group(&db, &channels[0]).await.signer_lost,
            Some(lost(DEVICE_A, 1))
        );

        // The owner's other device did not sign: an entry
        assert_eq!(
            db.add_pending_device_removal(USER_A, DEVICE_A2, at(2))
                .await
                .unwrap(),
            channels
        );
        assert_eq!(
            open_group(&db, &channels[1]).await.pending_device_removals,
            vec![pending_device(USER_A, DEVICE_A2, 2)]
        );
    });
}

/// 2.5 "Clearing" (#224): every seat-list write drops the open group's
/// `pending_device_removals` entries whose device holds no leaf, keeps the
/// others, and leaves the field absent once empty. Control: skip it.
#[tokio::test]
async fn every_seat_list_write_drops_pending_device_entries_of_non_members() {
    database_test!(|db| async move {
        let group_id = protected_with_group(
            &db,
            &[USER_A, USER_B],
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;
        edit_group(&db, &group_id, |group| {
            group.pending_device_removals = vec![
                pending_device(USER_B, DEVICE_B, 0),
                pending_device(USER_B, DEVICE_C, 0),
                pending_device(USER_C, DEVICE_C, 0),
            ]
        })
        .await;

        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A, USER_B]),
            true,
            at(1),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        assert_eq!(
            open_group(&db, CHANNEL).await.pending_device_removals,
            vec![pending_device(USER_B, DEVICE_B, 0)]
        );

        // B's device leaves; the next write drops the last entry
        set_group_members(&db, &group_id, vec![device(USER_A, DEVICE_A)]).await;
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(3, &[USER_A, USER_B]),
            true,
            at(2),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        assert!(open_group(&db, CHANNEL)
            .await
            .pending_device_removals
            .is_empty());
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let row = mongo
                .col::<bson::Document>("mls_groups")
                .find_one(doc! { "_id": &group_id })
                .await
                .unwrap()
                .expect("the group");
            assert!(!row.contains_key("pending_device_removals"));
        }
    });
}

/// #213: a successor create COPIES `signer_lost` and starts with both
/// pending lists empty; no create takes the S2 fields from the request.
/// Control: skip the copy.
#[tokio::test]
async fn a_successor_copies_signer_lost_and_starts_with_empty_pending_lists() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let owner = device(USER_A, DEVICE_A);

        let mut first = text_group(0xcc, &owner, 0);
        first.signer_lost = Some(lost(DEVICE_A2, 0));
        first.pending_device_removals = vec![pending_device(USER_A, DEVICE_A, 0)];
        first.rejoin_readd = vec![MlsRejoinReadd {
            user_id: USER_B.to_string(),
            device_id: DEVICE_B.to_string(),
            at: at(0),
            protocol: None,
        }];
        db.create_text_mls_group(&first, None).await.unwrap();
        let stored = open_group(&db, CHANNEL).await;
        assert_eq!(stored.signer_lost, None);
        assert!(stored.pending_device_removals.is_empty());
        assert!(stored.rejoin_readd.is_empty());

        edit_group(&db, &first.id, |group| {
            group.members.push(device(USER_B, DEVICE_B));
            group.signer_lost = Some(lost(DEVICE_A, 0));
            group.pending_removals = vec![MlsPendingRemoval {
                user_id: USER_B.to_string(),
                created_at: at(0),
            }];
            group.pending_device_removals = vec![pending_device(USER_B, DEVICE_B, 0)];
        })
        .await;

        let successor = text_group(0xdd, &owner, 1);
        assert!(matches!(
            db.create_text_mls_group(&successor, Some(&first.id))
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Created
        ));
        let stored = open_group(&db, CHANNEL).await;
        assert_eq!(stored.id, successor.id);
        assert_eq!(stored.signer_lost, Some(lost(DEVICE_A, 0)));
        assert!(stored.pending_removals.is_empty());
        assert!(stored.pending_device_removals.is_empty());
    });
}

/// 4.3 step 7 (#222): while the open group carries `signer_lost`, a list
/// that does not resolve it is
/// `ProtectedChannelResecuring { owner_device_lost }` and writes nothing:
/// on a v1 channel a list signed by the lost device itself; on a v2 channel
/// a list without an authority change omitting the lost device, whether
/// another device or the lost one signed it. The byte-identical retry of
/// the stored list still answers first. (A v1 list from ANOTHER device over
/// a stored v1 list clears the mark instead:
/// `a_v1_recovery_list_clears_signer_lost_through_both_drivers`.) Control:
/// drop the refusal.
#[tokio::test]
async fn while_signer_lost_is_set_a_list_without_a_recovery_authority_is_refused() {
    database_test!(|db| async move {
        let group_id = protected_with_group(
            &db,
            &[USER_A, USER_B],
            vec![
                device(USER_A, DEVICE_A),
                device(USER_A, DEVICE_A2),
                device(USER_B, DEVICE_B),
            ],
        )
        .await;
        edit_group(&db, &group_id, |group| {
            group.signer_lost = Some(lost(DEVICE_A, 0))
        })
        .await;
        let before = open_group(&db, CHANNEL).await;

        // v1: the lost device itself
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit_by(DEVICE_A, 2, &[USER_A]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_resecuring(&error), "v1, the lost device: {error:?}");
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
            1
        );
        assert!(seat_of(&db, CHANNEL, USER_B).await.is_active());
        assert_eq!(open_group(&db, CHANNEL).await, before);

        assert!(
            db.put_seat_list_unchecked(
                CHANNEL,
                &submit(1, &[USER_A, USER_B]),
                true,
                at(1),
                Some(SEAT_PUT_REASON)
            )
            .await
            .unwrap()
            .unchanged
        );

        // v2 (the stored row is written directly, as in the test below):
        // either device, carrying the stored authority unchanged
        let first = signed_authority(&test_authority(1, DEVICE_A, None));
        replace_seat_list(
            &db,
            &SeatList {
                id: CHANNEL.to_string(),
                version: 1,
                body: v2_body_by(DEVICE_A, 1, &[USER_A, USER_B], lines_naming(&first)),
                signer_user_id: USER_A.to_string(),
                signer_device_id: DEVICE_A.to_string(),
                signature: signature(1),
                handovers: vec![],
                updated_at: at(0),
                authority: Some(first.clone()),
                handover_floor: 0,
            },
        )
        .await;
        for signer_device in [DEVICE_A2, DEVICE_A] {
            let submission = SeatListSubmission {
                body: v2_body_by(signer_device, 2, &[USER_A], lines_naming(&first)),
                signature: signature(2),
                signer_device_id: signer_device.to_string(),
                handover: None,
                authority: Some(first.clone()),
            };
            let error = db
                .put_seat_list_unchecked(CHANNEL, &submission, true, at(1), Some(SEAT_PUT_REASON))
                .await
                .unwrap_err();
            assert!(is_resecuring(&error), "v2, {signer_device}: {error:?}");
        }
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
            1
        );
        assert!(seat_of(&db, CHANNEL, USER_B).await.is_active());
        assert_eq!(open_group(&db, CHANNEL).await, before);
    });
}

/// 4.3 step 7 (#222, #224): a list from another owner device carrying an
/// authority change that omits the lost device clears `signer_lost` in its
/// own write and queues the lost device, which still holds a leaf. The
/// stored v2 row is written directly: the test config keeps `formats_v2`
/// off, and a stored v2 list keeps v2 whatever the flag says (step 1).
#[tokio::test]
async fn a_recovery_list_clears_signer_lost_and_queues_the_lost_leaf() {
    database_test!(|db| async move {
        let group_id = protected_with_group(
            &db,
            &[USER_A, USER_B],
            vec![
                device(USER_A, DEVICE_A),
                device(USER_A, DEVICE_A2),
                device(USER_B, DEVICE_B),
            ],
        )
        .await;
        let first = signed_authority(&test_authority(1, DEVICE_A, None));
        replace_seat_list(
            &db,
            &SeatList {
                id: CHANNEL.to_string(),
                version: 1,
                body: v2_body_by(DEVICE_A, 1, &[USER_A, USER_B], lines_naming(&first)),
                signer_user_id: USER_A.to_string(),
                signer_device_id: DEVICE_A.to_string(),
                signature: signature(1),
                handovers: vec![],
                updated_at: at(0),
                authority: Some(first.clone()),
                handover_floor: 0,
            },
        )
        .await;
        edit_group(&db, &group_id, |group| {
            group.signer_lost = Some(lost(DEVICE_A, 0))
        })
        .await;

        let mut recovery =
            test_authority(2, DEVICE_A2, Some(ChannelAuthority::sha256(&first.body)));
        recovery
            .owner_devices
            .retain(|owner| owner.device_id != DEVICE_A);
        let recovery = signed_authority(&recovery);
        let submission = SeatListSubmission {
            body: v2_body_by(DEVICE_A2, 2, &[USER_A, USER_B], lines_naming(&recovery)),
            signature: signature(2),
            signer_device_id: DEVICE_A2.to_string(),
            handover: None,
            authority: Some(recovery),
        };
        let outcome = db
            .put_seat_list_unchecked(CHANNEL, &submission, true, at(1), Some(SEAT_PUT_REASON))
            .await
            .unwrap();
        assert!(outcome.signer_lost_cleared);
        let group = open_group(&db, CHANNEL).await;
        assert_eq!(group.signer_lost, None);
        assert_eq!(
            group.pending_device_removals,
            vec![pending_device(USER_A, DEVICE_A, 1)]
        );
        assert_eq!(
            db.fetch_seat_list(CHANNEL)
                .await
                .unwrap()
                .unwrap()
                .signer_device_id,
            DEVICE_A2
        );
    });
}

/// 6.3 "Sweep" (S2-D14): the channels holding an ACTIVE seat, paged in id
/// order strictly after `after`
#[tokio::test]
async fn channels_with_active_seats_page_in_channel_order() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let channels: Vec<String> = (1..=4).map(race_channel).collect();
        for channel_id in &channels {
            protected_in(&db, channel_id, 10).await;
        }
        // The third channel's only seat is released
        assert!(db
            .release_channel_seat(
                &channels[2],
                USER_A,
                at(0),
                SeatReleaseCause::AccessLost,
                at(1)
            )
            .await
            .unwrap());
        let active = [&channels[0], &channels[1], &channels[3]];

        assert_eq!(
            db.fetch_channels_with_active_seats(None, 10).await.unwrap(),
            active.map(String::clone).to_vec()
        );
        assert_eq!(
            db.fetch_channels_with_active_seats(None, 2).await.unwrap(),
            active[..2]
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            db.fetch_channels_with_active_seats(Some(channels[1].clone()), 2)
                .await
                .unwrap(),
            vec![channels[3].clone()]
        );
        assert!(db
            .fetch_channels_with_active_seats(Some(channels[3].clone()), 2)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .fetch_channels_with_active_seats(None, 0)
            .await
            .unwrap()
            .is_empty());
    });
}

/// 7.1 (#218): both drivers read `formats_v2` from the config. Protect
/// takes a v2 genesis exactly when it is on, and a seat PUT the v1-to-v2
/// upgrade. The suite runs it with the test config (off); run it once more
/// with `REVOLT__FEATURES__PROTECTED_CHANNELS__FORMATS_V2=true` for the on
/// side.
#[tokio::test]
async fn protect_and_put_read_formats_v2_from_the_config() {
    database_test!(|db| async move {
        let formats_v2 = revolt_config::config()
            .await
            .features
            .protected_channels
            .formats_v2;
        setup(&db, 10).await;
        let v1 = submit(1, &[USER_A]);
        let v2 = submit_v2(1, &[USER_A], v2_lines(GROUP_SALT), None);
        let (refused, accepted) = if formats_v2 { (&v1, &v2) } else { (&v2, &v1) };

        let error = db
            .protect_channel(CHANNEL, refused, at(0))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        db.protect_channel(CHANNEL, accepted, at(0)).await.unwrap();
        assert_eq!(
            db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().is_v2(),
            formats_v2
        );

        // The upgrade over a stored v1 list
        replace_seat_list(&db, &stored_row(&v1)).await;
        let upgrade = submit_v2(2, &[USER_A], v2_lines(GROUP_SALT), None);
        let result = db
            .put_seat_list_unchecked(CHANNEL, &upgrade, true, at(1), Some(SEAT_PUT_REASON))
            .await;
        if formats_v2 {
            assert!(result.unwrap().list.is_v2());
        } else {
            assert!(is_failed_validation(&result.unwrap_err()));
        }
    });
}

/// 2.3 S2-D21 / O-4 (S2-W1 wave audit F-1), the exploit sequence: B's
/// device received the keys (the stamp), the owner unseats B (cools 14
/// days), B is in no Text group (as once a Remove commit dropped its
/// `member_added`), the owner re-seats B while it cools (no new slot) and
/// unseats B again. That release cools as well, so the slot stays used and
/// cannot rotate to C. Control: clear the stamp on every reactivation.
#[tokio::test]
async fn a_reseat_while_cooling_keeps_the_slot_used_so_the_next_unseat_cools() {
    database_test!(|db| async move {
        setup(&db, 2).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        edit_seat(&db, CHANNEL, USER_B, |seat| {
            seat.keys_received_at = Some(at(0))
        })
        .await;

        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::OwnerUnseat));
        assert!(seat.is_cooling(at(2)));

        // The re-seat reactivates the cooling row and keeps the stamp
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B]),
                true,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B]);
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert!(seat.is_active());
        assert_eq!(seat.keys_received_at, Some(at(0)));

        // The second unseat cools from now; it is not `DeviceNeverJoined`
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(4, &[USER_A]),
                true,
                at(3),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(seat.release_cause, Some(SeatReleaseCause::OwnerUnseat));
        assert_eq!(seat.cooldown_until, Some(at(3 + SEAT_COOLDOWN_DAYS)));
        assert_eq!(
            channel_seats_used(&db.fetch_channel_seats(CHANNEL).await.unwrap(), at(4)),
            2
        );

        // So the slot does not pass to C
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(5, &[USER_A, USER_C]),
                true,
                at(4),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_seat_cap(&error, 2), "{error:?}");
    });
}

/// F-1 counter-test: a re-seat after a release that did not cool (the user
/// never received the keys) is a new slot use, and its next unseat still
/// frees at once. Control: carry or set the stamp on every reactivation.
#[tokio::test]
async fn a_reseat_after_a_never_joined_release_still_frees_at_once() {
    database_test!(|db| async move {
        setup(&db, 2).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        let assert_freed = |seat: ChannelSeat| {
            assert_eq!(
                seat.release_cause,
                Some(SeatReleaseCause::DeviceNeverJoined)
            );
            assert_eq!(seat.cooldown_until, None);
        };

        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A]),
            true,
            at(1),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        assert_freed(seat_of(&db, CHANNEL, USER_B).await);

        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B]);
        assert_eq!(seat_of(&db, CHANNEL, USER_B).await.keys_received_at, None);

        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(4, &[USER_A]),
            true,
            at(2),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        assert_freed(seat_of(&db, CHANNEL, USER_B).await);
        assert_eq!(
            channel_seats_used(&db.fetch_channel_seats(CHANNEL).await.unwrap(), at(2)),
            1
        );
    });
}

/// F-1 counter-test: a re-seat after the cooldown ended is a new slot use
/// and starts unstamped, so with no keys received since, its next unseat
/// frees at once. Control: keep the stamp once the cooldown has ended.
#[tokio::test]
async fn a_reseat_after_the_cooldown_ended_starts_unstamped() {
    database_test!(|db| async move {
        setup(&db, 2).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        edit_seat(&db, CHANNEL, USER_B, |seat| {
            seat.keys_received_at = Some(at(0))
        })
        .await;

        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(2, &[USER_A]),
            true,
            at(1),
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(seat.cooldown_until, Some(at(1 + SEAT_COOLDOWN_DAYS)));

        let expired = at(1 + SEAT_COOLDOWN_DAYS + 1);
        assert!(!seat.is_cooling(expired));
        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B]),
                true,
                expired,
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_B]);
        assert_eq!(seat_of(&db, CHANNEL, USER_B).await.keys_received_at, None);

        let later = at(1 + SEAT_COOLDOWN_DAYS + 2);
        db.put_seat_list_unchecked(
            CHANNEL,
            &submit(4, &[USER_A]),
            true,
            later,
            Some(SEAT_PUT_REASON),
        )
        .await
        .unwrap();
        let seat = seat_of(&db, CHANNEL, USER_B).await;
        assert_eq!(
            seat.release_cause,
            Some(SeatReleaseCause::DeviceNeverJoined)
        );
        assert_eq!(seat.cooldown_until, None);
        assert_eq!(
            channel_seats_used(&db.fetch_channel_seats(CHANNEL).await.unwrap(), later),
            1
        );
    });
}

/// F-1, pure: a seat that cooled on the `text_group_user_ids` fallback alone
/// (no stamp) and is re-seated while cooling gets its release time as the
/// stamp, so its next release cools even once a Remove commit took the user
/// out of every Text group. Control: keep the stamp without that fallback.
#[test]
fn a_cooling_reseat_of_a_fallback_release_stamps_the_release_time() {
    let mut seat = active_seats(&[USER_B]).remove(0);
    seat.release(at(1), SeatReleaseCause::OwnerUnseat, true)
        .unwrap();
    assert_eq!(seat.keys_received_at, None);
    assert!(seat.is_cooling(at(2)));

    seat.reactivate(at(2));
    assert_eq!(seat.keys_received_at, Some(at(1)));
    seat.release(at(3), SeatReleaseCause::OwnerUnseat, false)
        .unwrap();
    assert_eq!(seat.release_cause, Some(SeatReleaseCause::OwnerUnseat));
    assert_eq!(seat.cooldown_until, Some(at(3 + SEAT_COOLDOWN_DAYS)));
}

// --- 6.1 Text create: the generation cap and the creator rule ---------------

/// CHANNEL's stored v1 list (version 1, seats A and B), signed by A's first
/// device
fn stored_text_list() -> SeatList {
    SeatList {
        id: CHANNEL.to_string(),
        version: 1,
        body: body_with(1, 1_790_812_800_000, &[USER_A, USER_B]),
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        signature: signature(1),
        handovers: vec![],
        updated_at: at(0),
        authority: None,
        handover_floor: 0,
    }
}

/// `prepare_text_group` of a creator-only group by `creator` at
/// `generation`, against [`stored_text_list`]
fn prepare_by(
    creator: &MlsMemberDevice,
    generation: u32,
    rule: &TextGroupCreator,
) -> revolt_result::Result<MlsGroup> {
    prepare_text_group(&text_group(0x01, creator, generation), &stored_text_list(), rule, None)
}

/// S2-D33 (#204): one cap, 65535, on both the S1 and the v2 names; every
/// generation up to it is prepared, 65536 is refused. Control: cap at 63.
#[test]
fn prepare_text_group_caps_the_generation_at_65535() {
    assert_eq!(MAX_TEXT_GROUP_GENERATION, 65_535);
    assert_eq!(MAX_TEXT_GROUP_GENERATION_V2, MAX_TEXT_GROUP_GENERATION);

    let owner = device(USER_A, DEVICE_A);
    for generation in [0, 63, 64, 65_535] {
        let prepared = prepare_by(&owner, generation, &TextGroupCreator::SignerDevice).unwrap();
        assert_eq!(prepared.generation, Some(generation));
        assert_eq!(prepared.kind, MlsGroupKind::Text);
    }
    let error = prepare_by(&owner, 65_536, &TextGroupCreator::SignerDevice).unwrap_err();
    assert!(is_failed_validation(&error));
}

/// 6.1 (S2-D17d, #213), pure: under the rule only the list's signer device
/// creates; under the recovery exception another device of the signer USER
/// creates a successor, but never a first group, never from the lost device
/// itself, never for another user, and never once the list names a signer
/// device other than the lost one. Controls: drop each recovery condition.
#[test]
fn prepare_text_group_admits_another_signer_user_device_only_for_recovery() {
    let signer = device(USER_A, DEVICE_A);
    let other = device(USER_A, DEVICE_A2);
    let recovery = TextGroupCreator::SignerUserRecovery {
        lost_device_id: DEVICE_A.to_string(),
    };

    prepare_by(&signer, 0, &TextGroupCreator::SignerDevice).unwrap();
    prepare_by(&signer, 1, &TextGroupCreator::SignerDevice).unwrap();
    let error = prepare_by(&other, 1, &TextGroupCreator::SignerDevice).unwrap_err();
    assert!(is_failed_validation(&error), "another device under the rule");

    let prepared = prepare_by(&other, 1, &recovery).unwrap();
    assert_eq!(prepared.created_by, other);
    assert_eq!(prepared.members, vec![other.clone()]);
    assert_eq!(prepared.member_added.len(), 1);
    assert_eq!(prepared.member_added[0].device_id, DEVICE_A2);
    assert_eq!(prepared.member_added[0].epoch, 0);
    assert_eq!(prepared.signer_lost, None);

    let stale = TextGroupCreator::SignerUserRecovery {
        lost_device_id: DEVICE_C.to_string(),
    };
    for (case, creator, generation, rule) in [
        ("a first group", &other, 0, &recovery),
        ("the lost device itself", &signer, 1, &recovery),
        ("another user", &device(USER_B, DEVICE_B), 1, &recovery),
        ("the list names another signer device", &other, 1, &stale),
    ] {
        let error = prepare_by(creator, generation, rule).unwrap_err();
        assert!(is_failed_validation(&error), "{case}: {error:?}");
    }
}

/// 6.1 (S2-D17d, #213) through both drivers: a recovery successor by another
/// device of the signer user lands and carries `signer_lost` over; the same
/// create under the signer-device rule, and a recovery once a list naming
/// another signer device has landed, are refused and write nothing.
/// Control: the drivers ignore `creator` (always the signer-device rule).
#[tokio::test]
async fn a_recovery_successor_by_a_signer_user_device_lands_through_both_drivers() {
    database_test!(|db| async move {
        let first = protected_with_group(&db, &[USER_A, USER_B], vec![device(USER_A, DEVICE_A)])
            .await;
        edit_group(&db, &first, |group| {
            group.signer_lost = Some(lost(DEVICE_A, 0))
        })
        .await;
        let recovery = TextGroupCreator::SignerUserRecovery {
            lost_device_id: DEVICE_A.to_string(),
        };

        // Under the rule another device of the owner is refused
        let successor = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
        let error = db
            .create_text_mls_group(&successor, Some(&first))
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));
        assert_eq!(open_group(&db, CHANNEL).await.id, first);

        assert_eq!(
            db.create_text_mls_group_as(&successor, Some(&first), &recovery)
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Created
        );
        let stored = open_group(&db, CHANNEL).await;
        assert_eq!(stored.id, successor.id);
        assert_eq!(stored.created_by, device(USER_A, DEVICE_A2));
        assert_eq!(stored.signer_lost, Some(lost(DEVICE_A, 0)));
        assert_eq!(stored.member_added.len(), 1);
        assert_eq!(stored.member_added[0].device_id, DEVICE_A2);

        // A list naming another signer device landed after the route's
        // reads: the recovery premise is stale
        let mut row = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
        let moved = submit_by(DEVICE_A2, 2, &[USER_A, USER_B]);
        row.version = 2;
        row.body = moved.body;
        row.signature = moved.signature;
        row.signer_device_id = DEVICE_A2.to_string();
        replace_seat_list(&db, &row).await;

        let stale = text_group(0xee, &device(USER_A, DEVICE_C), 2);
        let error = db
            .create_text_mls_group_as(&stale, Some(&successor.id), &recovery)
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error));
        assert_eq!(open_group(&db, CHANNEL).await.id, successor.id);

        // The new signer device creates it under the rule
        let next = text_group(0xee, &device(USER_A, DEVICE_A2), 2);
        assert_eq!(
            db.create_text_mls_group(&next, Some(&successor.id))
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Created
        );
    });
}

// ---------------------------------------------------------------------------
// S4 (4.1.1 "S4", 4.3 "S4", 7.2 "S4", 2.5 "S4", 2.8; doc 11 "Backend,
// protect" at the driver level): the boundary, protect with history, the
// wipe write, the visibility of epoch 0, the history links in the cascade
// ---------------------------------------------------------------------------

/// The 5.9 `boundary_message_id` and its `boundary_ulid_time` vector
const TV4_BOUNDARY_MESSAGE_ID: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W0";
const TV4_BOUNDARY_ULID_TIME: u64 = 1_728_694_555_269;

/// `at(0)` in unix milliseconds: every S4 list here is issued then unless
/// a test says otherwise
const AT0_MS: i64 = 1_790_812_800_000;

/// Both flags on: a v2 genesis, a boundary and `wiped` are accepted
const S4_ON: SeatListFlags = SeatListFlags {
    formats_v2: true,
    history_setting: true,
    recovery_signer_rule: true,
};

/// `history_setting` turned back off on a v2 deployment (fix round F1)
const S4_HISTORY_OFF: SeatListFlags = SeatListFlags {
    formats_v2: true,
    history_setting: false,
    recovery_signer_rule: true,
};

tokio::task_local! {
    /// What `SeatListFlags::read` answers inside `with_flags`
    static SEAT_LIST_FLAGS: SeatListFlags;
}

/// Called by `SeatListFlags::read` (`ops.rs`, `#[cfg(test)]` only)
pub(super) fn seat_list_flags_override() -> Option<SeatListFlags> {
    SEAT_LIST_FLAGS.try_with(|flags| *flags).ok()
}

/// Run `test` with the drivers reading `flags` instead of the configuration.
/// Task-local, so the tests running beside it keep the test configuration
/// (the configuration cannot be overwritten per test in this crate).
async fn with_flags<F: std::future::Future>(flags: SeatListFlags, test: F) -> F::Output {
    SEAT_LIST_FLAGS.scope(flags, test).await
}

/// A message id timed `offset_ms` after `at(0)`; `salt` orders ids of the
/// same millisecond
fn message_id_at(offset_ms: i64, salt: u128) -> String {
    ulid::Ulid::from_parts((AT0_MS + offset_ms) as u64, salt).to_string()
}

fn plaintext(id: &str) -> Message {
    Message {
        id: id.to_string(),
        channel: CHANNEL.to_string(),
        author: USER_B.to_string(),
        content: Some("before protect".to_string()),
        ..Default::default()
    }
}

/// v2 lines with `boundary` and `pre_history` (salt `GROUP_SALT`, visible)
fn s4_lines(boundary: Option<impl AsRef<str>>, pre_history: SeatListPreHistory) -> SeatListV2Lines {
    SeatListV2Lines {
        history_boundary: boundary.map(|boundary| boundary.as_ref().to_string()),
        pre_history,
        ..v2_lines(GROUP_SALT)
    }
}

/// A v2 list of `channel_id` by A on `DEVICE_A`, issued at `issued_at`
fn s4_submit_in(
    channel_id: &str,
    version: i64,
    seats: &[&str],
    lines: SeatListV2Lines,
    issued_at: i64,
) -> SeatListSubmission {
    SeatListSubmission {
        body: SeatListBody {
            channel_id: channel_id.to_string(),
            version,
            device_cap: 5,
            issued_at,
            signer_user_id: USER_A.to_string(),
            signer_device_id: DEVICE_A.to_string(),
            seats: seats.iter().map(|seat| seat.to_string()).collect(),
            v2: Some(lines),
        }
        .build()
        .unwrap(),
        signature: signature(version),
        signer_device_id: DEVICE_A.to_string(),
        handover: None,
        authority: None,
    }
}

fn s4_submit(version: i64, seats: &[&str], lines: SeatListV2Lines) -> SeatListSubmission {
    s4_submit_in(CHANNEL, version, seats, lines, AT0_MS)
}

fn s4_body(version: i64, seats: &[&str], lines: SeatListV2Lines) -> SeatListBody {
    SeatListBody::parse(&s4_submit(version, seats, lines).body).unwrap()
}

/// The planner as a driver calls it, with the S4 inputs
fn plan_s4(
    kind: SeatListWriteKind,
    submission: &SeatListSubmission,
    stored: Option<&SeatList>,
    seats: &[ChannelSeat],
    text_group: Option<&MlsGroup>,
    history_setting: bool,
) -> revolt_result::Result<SeatListWriteDecision> {
    let entitlement = entitlement(100);
    plan_seat_list_write(&SeatListWriteInput {
        kind,
        channel_id: CHANNEL,
        submission,
        stored,
        entitlement: Some(&entitlement),
        seats,
        text_group,
        allow_claims: kind != SeatListWriteKind::Wipe,
        server_slots: false,
        formats_v2: true,
        history_setting,
        wipe_history: None,
        text_group_users: &BTreeSet::new(),
        removal_reason: Some(SEAT_PUT_REASON),
        recovery_signer_rule: true,
        caller: None,
        now: at(1),
    })
}

fn requested(boundary: &str, at_time: Timestamp) -> ProtectedHistory {
    ProtectedHistory {
        boundary: boundary.to_string(),
        wipe: HistoryWipe::Requested {
            at: at_time,
            by: USER_A.to_string(),
        },
    }
}

fn kept_history(boundary: &str) -> ProtectedHistory {
    ProtectedHistory {
        boundary: boundary.to_string(),
        wipe: HistoryWipe::None,
    }
}

// --- pure ---------------------------------------------------------------------

#[test]
fn ulid_time_matches_the_5_9_boundary_vector() {
    assert_eq!(
        ulid_time(TV4_BOUNDARY_MESSAGE_ID).unwrap(),
        TV4_BOUNDARY_ULID_TIME
    );
    // The ulid crate agrees wherever the id is canonical
    for id in [TV4_BOUNDARY_MESSAGE_ID, CHANNEL, USER_A, CID] {
        assert_eq!(
            ulid_time(id).unwrap(),
            ulid::Ulid::from_string(id).unwrap().timestamp_ms(),
            "{id}"
        );
    }
    assert_eq!(ulid_time("00000000000000000000000000").unwrap(), 0);
    assert_eq!(
        ulid_time("7ZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap(),
        (1u64 << 48) - 1
    );
}

/// Fix F15: only an uppercase canonical Crockford ULID whose first
/// character is `0` to `7`
#[test]
fn ulid_time_refuses_every_non_canonical_spelling() {
    let lowercase = TV4_BOUNDARY_MESSAGE_ID.to_lowercase();
    for (case, id) in [
        ("lowercase", lowercase.as_str()),
        ("I", "01J9Z3K4MI6P7Q8R9S0T1V2W00"),
        ("L", "01J9Z3K4ML6P7Q8R9S0T1V2W00"),
        ("O", "01J9Z3K4MO6P7Q8R9S0T1V2W00"),
        ("U", "01J9Z3K4MU6P7Q8R9S0T1V2W00"),
        ("first character 8", "81J9Z3K4M5N6P7Q8R9S0T1V2W0"),
        ("first character Z", "Z1J9Z3K4M5N6P7Q8R9S0T1V2W0"),
        ("25 characters", "01J9Z3K4M5N6P7Q8R9S0T1V2W"),
        ("27 characters", "01J9Z3K4M5N6P7Q8R9S0T1V2W00"),
        ("empty", ""),
    ] {
        assert_refused(ulid_time(id), "malformed ULID", case);
    }
}

/// 4.1.1 "S4" / 4.3 "S4" step 1: every parser refuses `ulid_time(B) >
/// issued_at` and a non-canonical boundary as malformed
#[test]
fn a_v2_body_refuses_a_boundary_later_than_its_issued_at() {
    let lines = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Kept);
    let issued = |issued_at: i64| SeatListBody {
        channel_id: CHANNEL.to_string(),
        version: 1,
        device_cap: 5,
        issued_at,
        signer_user_id: USER_A.to_string(),
        signer_device_id: DEVICE_A.to_string(),
        seats: vec![USER_A.to_string()],
        v2: Some(lines.clone()),
    };
    let at_boundary = TV4_BOUNDARY_ULID_TIME as i64;
    let body = issued(at_boundary).build().unwrap();
    assert!(SeatListBody::parse(&body).is_ok());
    assert_refused(
        issued(at_boundary - 1).build(),
        "history_boundary is later than issued_at",
        "issued 1 ms before B",
    );
    assert_refused(
        SeatListBody::parse(&with_line(
            &body,
            "history_boundary",
            "81J9Z3K4M5N6P7Q8R9S0T1V2W0",
        )),
        "seat list history_boundary",
        "a first character above 7",
    );
}

/// 4.3 "S4" step 4c on the seat PUT with `history_setting` on: the boundary
/// stays, `kept -> wiped` is the wipe write's alone, `wiped` never goes back
#[test]
fn step4c_with_history_setting_a_put_keeps_the_boundary_and_never_wipes() {
    let put = SeatListWriteKind::Put;
    let kept = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Kept);
    let wiped = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Wiped);
    let stored = stored_v2(kept.clone());

    assert!(
        check_seat_list_history_lines(put, &next_v2(kept.clone()), Some(&stored), true).is_ok()
    );
    for (case, lines, needle) in [
        (
            "another boundary",
            s4_lines(Some(CID), SeatListPreHistory::Kept),
            "history_boundary is immutable",
        ),
        (
            "boundary dropped",
            v2_lines(GROUP_SALT),
            "history_boundary is immutable",
        ),
        (
            "kept to wiped",
            wiped.clone(),
            "only through the history wipe",
        ),
    ] {
        assert_refused(
            check_seat_list_history_lines(put, &next_v2(lines), Some(&stored), true),
            needle,
            case,
        );
    }

    let stored_wiped = stored_v2(wiped.clone());
    assert!(
        check_seat_list_history_lines(put, &next_v2(wiped.clone()), Some(&stored_wiped), true)
            .is_ok()
    );
    assert_refused(
        check_seat_list_history_lines(put, &next_v2(kept.clone()), Some(&stored_wiped), true),
        "cannot go from wiped to kept",
        "wiped to kept",
    );

    // The v1 predecessor has no boundary
    let v1 = stored_row(&submit(1, &[USER_A]));
    assert_refused(
        check_seat_list_history_lines(put, &next_v2(kept), Some(&v1), true),
        "history_boundary is immutable",
        "a boundary over v1",
    );
    // A genesis may set both
    assert!(
        check_seat_list_history_lines(SeatListWriteKind::Protect, &next_v2(wiped), None, true)
            .is_ok()
    );
}

/// 4.1.1 "S4" with `history_setting` off (fix round F1, the H1 ruling):
/// only what would introduce history is refused: a genesis carrying a
/// boundary or `wiped`, the wipe write, and `kept -> wiped`
#[test]
fn step4c_without_history_setting_refuses_what_would_introduce_history() {
    let kept = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Kept);
    let wiped = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Wiped);
    let stored = stored_v2(kept.clone());

    for (case, lines, needle) in [
        (
            "a boundary genesis",
            kept.clone(),
            "history_boundary is refused until S4",
        ),
        (
            "a wiped genesis",
            wiped.clone(),
            "pre_history wiped is refused until S4",
        ),
    ] {
        assert_refused(
            check_seat_list_history_lines(
                SeatListWriteKind::Protect,
                &next_v2(lines.clone()),
                None,
                false,
            ),
            needle,
            case,
        );
        // S2's entry point (the route) is the flag-off call
        assert_refused(
            check_seat_list_v2_lines(&next_v2(lines), None),
            needle,
            case,
        );
    }

    assert_refused(
        check_seat_list_history_lines(
            SeatListWriteKind::Wipe,
            &next_v2(wiped.clone()),
            Some(&stored),
            false,
        ),
        "pre_history wiped is refused until S4",
        "the wipe write",
    );

    assert_refused(
        check_seat_list_history_lines(
            SeatListWriteKind::Put,
            &next_v2(wiped.clone()),
            Some(&stored),
            false,
        ),
        "only through the history wipe",
        "kept to wiped",
    );
    assert_refused(
        check_seat_list_v2_lines(&next_v2(wiped), Some(&stored)),
        "only through the history wipe",
        "kept to wiped, S2 entry point",
    );
}

/// Fix round F1 (the H1 wedge): with `history_setting` off a seat PUT that
/// carries the stored boundary and `pre_history` unchanged passes, on a
/// `kept` channel and on a `wiped` one, and the planner lands a
/// removal-only list without touching `protected_history`
#[test]
fn step4c_without_history_setting_a_put_carrying_the_stored_history_lines_passes() {
    for pre_history in [SeatListPreHistory::Kept, SeatListPreHistory::Wiped] {
        let case = format!("{pre_history:?}");
        let lines = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), pre_history);

        let stored = stored_v2(lines.clone());
        assert!(
            check_seat_list_history_lines(
                SeatListWriteKind::Put,
                &next_v2(lines.clone()),
                Some(&stored),
                false,
            )
            .is_ok(),
            "{case}"
        );
        assert!(
            check_seat_list_v2_lines(&next_v2(lines.clone()), Some(&stored)).is_ok(),
            "{case}: S2 entry point"
        );

        // The planner as both drivers call it: B is removed
        let stored = stored_row(&s4_submit(1, &[USER_A, USER_B], lines.clone()));
        let removal = s4_submit(2, &[USER_A], lines);
        let planned = applied(
            plan_s4(
                SeatListWriteKind::Put,
                &removal,
                Some(&stored),
                &active_seats(&[USER_A, USER_B]),
                None,
                false,
            )
            .unwrap(),
        );
        assert_eq!(planned.row.body, removal.body, "{case}");
        assert_eq!(planned.released, vec![USER_B.to_string()], "{case}");
        assert!(planned.claimed.is_empty(), "{case}");
        assert_eq!(planned.protected_history, None, "{case}");
    }
}

/// Fix round F1: with `history_setting` off the immutable and one-way lines
/// still hold on the seat PUT: the boundary is neither changed, dropped nor
/// added, the salt stays, and `wiped` never goes back to `kept`
#[test]
fn step4c_without_history_setting_a_put_still_keeps_the_immutable_lines() {
    let put = |body: &SeatListBody, stored: &SeatList| {
        check_seat_list_history_lines(SeatListWriteKind::Put, body, Some(stored), false)
    };
    let kept = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Kept);
    let wiped = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Wiped);

    let stored = stored_v2(kept.clone());
    for (case, lines, needle) in [
        (
            "another boundary",
            s4_lines(Some(CID), SeatListPreHistory::Kept),
            "history_boundary is immutable",
        ),
        (
            "boundary dropped",
            v2_lines(GROUP_SALT),
            "history_boundary is immutable",
        ),
        (
            "another salt",
            SeatListV2Lines {
                group_salt: "5".repeat(64),
                ..kept.clone()
            },
            "group_salt is immutable",
        ),
    ] {
        assert_refused(put(&next_v2(lines), &stored), needle, case);
    }

    let stored_wiped = stored_v2(wiped.clone());
    for (case, lines, needle) in [
        (
            "wiped to kept",
            kept.clone(),
            "cannot go from wiped to kept",
        ),
        (
            "wiped, another boundary",
            s4_lines(Some(CID), SeatListPreHistory::Wiped),
            "history_boundary is immutable",
        ),
    ] {
        assert_refused(put(&next_v2(lines), &stored_wiped), needle, case);
    }

    // A boundary the stored list never had
    let v1 = stored_row(&submit(1, &[USER_A]));
    assert_refused(
        put(&next_v2(kept.clone()), &v1),
        "history_boundary is immutable",
        "a boundary over v1",
    );
    assert_refused(
        put(&next_v2(kept), &stored_v2(v2_lines(GROUP_SALT))),
        "history_boundary is immutable",
        "a boundary over a v2 list without one",
    );
}

/// 4.3 "S4": the wipe list moves `pre_history` and nothing else but
/// `version`, `issued_at` and the signer lines
#[test]
fn step4c_the_wipe_list_changes_only_pre_history() {
    let wipe = |body: &SeatListBody, stored: &SeatList| {
        check_seat_list_history_lines(SeatListWriteKind::Wipe, body, Some(stored), true)
    };
    let kept = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Kept);
    let wiped = s4_lines(Some(TV4_BOUNDARY_MESSAGE_ID), SeatListPreHistory::Wiped);
    let stored = stored_v2(kept.clone());

    assert!(wipe(&next_v2(wiped.clone()), &stored).is_ok());
    let by_other_device =
        SeatListBody::parse(&v2_body_by(DEVICE_A2, 2, &[USER_A], wiped.clone())).unwrap();
    assert!(wipe(&by_other_device, &stored).is_ok());
    assert_refused(
        wipe(&next_v2(kept.clone()), &stored),
        "must set pre_history wiped",
        "kept again",
    );

    let mut device_cap = next_v2(wiped.clone());
    device_cap.device_cap = 4;
    for (case, body) in [
        (
            "seats",
            SeatListBody::parse(&v2_body(2, &[USER_A, USER_B], wiped.clone())).unwrap(),
        ),
        ("device_cap", device_cap),
        (
            "history",
            next_v2(SeatListV2Lines {
                history: SeatListHistory::Hidden,
                ..wiped.clone()
            }),
        ),
        (
            "group_salt",
            next_v2(SeatListV2Lines {
                group_salt: "5".repeat(64),
                ..wiped.clone()
            }),
        ),
        (
            "authority",
            next_v2(SeatListV2Lines {
                authority_sha256: Some("6".repeat(64)),
                ..wiped.clone()
            }),
        ),
        (
            "boundary",
            next_v2(s4_lines(Some(CID), SeatListPreHistory::Wiped)),
        ),
    ] {
        assert_refused(wipe(&body, &stored), "changes only pre_history", case);
    }

    assert_refused(
        wipe(&next_v2(wiped.clone()), &stored_v2(wiped.clone())),
        "already wiped",
        "a second wipe",
    );
    assert_refused(
        wipe(&next_v2(wiped.clone()), &stored_row(&submit(1, &[USER_A]))),
        "needs a v2 seat list",
        "over a v1 list",
    );
    assert_refused(
        wipe(&next_v2(wiped), &stored_v2(v2_lines(GROUP_SALT))),
        "changes only pre_history",
        "a channel without a boundary",
    );
}

/// 4.3 "S4" protect: the flag, owner-only, the request flag, the wipe state
/// from the signed line
#[test]
fn a_protect_genesis_with_a_boundary_follows_the_s4_rules() {
    let now = at(0);
    let b = TV4_BOUNDARY_MESSAGE_ID;
    let kept = s4_body(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept));
    let wiped = s4_body(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));

    for flag in [None, Some(false)] {
        assert_eq!(
            check_protect_genesis_history(&kept, true, flag, now).unwrap(),
            Some(kept_history(b))
        );
    }
    for flag in [None, Some(true)] {
        assert_eq!(
            check_protect_genesis_history(&wiped, true, flag, now).unwrap(),
            Some(requested(b, now))
        );
    }
    assert_refused(
        check_protect_genesis_history(&kept, true, Some(true), now),
        "disagrees",
        "kept signed, wipe asked",
    );
    assert_refused(
        check_protect_genesis_history(&wiped, true, Some(false), now),
        "disagrees",
        "wiped signed, keep asked",
    );

    // Without a boundary there is nothing to write, and nothing to wipe
    let empty = s4_body(1, &[USER_A], v2_lines(GROUP_SALT));
    let v1 = SeatListBody::parse(&submit(1, &[USER_A]).body).unwrap();
    for body in [&empty, &v1] {
        assert_eq!(
            check_protect_genesis_history(body, true, None, now).unwrap(),
            None
        );
        assert_eq!(
            check_protect_genesis_history(body, false, Some(false), now).unwrap(),
            None
        );
        assert_refused(
            check_protect_genesis_history(body, true, Some(true), now),
            "disagrees",
            "no boundary, wipe asked",
        );
    }

    assert_refused(
        check_protect_genesis_history(&kept, false, None, now),
        "refused until S4",
        "history_setting off",
    );
    let seats_others = s4_body(
        1,
        &[USER_A, USER_B],
        s4_lines(Some(b), SeatListPreHistory::Kept),
    );
    assert_refused(
        check_protect_genesis_history(&seats_others, true, None, now),
        "seats only its signer",
        "a boundary genesis seating B",
    );
}

/// 4.3 "S4" (#283 (e)): `ulid_time(B) <= now + 2 min` by the server's clock
#[test]
fn a_protect_boundary_may_be_at_most_2_minutes_after_the_server_clock() {
    let skew = MAX_BOUNDARY_CLOCK_SKEW_MS as i64;
    let genesis = |offset: i64| {
        let b = message_id_at(offset, 1);
        let lines = s4_lines(Some(&b), SeatListPreHistory::Kept);
        SeatListBody::parse(&s4_submit_in(CHANNEL, 1, &[USER_A], lines, AT0_MS + offset).body)
            .unwrap()
    };
    assert!(check_protect_genesis_history(&genesis(skew), true, None, at(0)).is_ok());
    assert_refused(
        check_protect_genesis_history(&genesis(skew + 1), true, None, at(0)),
        "in the future",
        "2 min + 1 ms",
    );
}

/// 4.3 "S4" (S4-PA-6): the wipe write is a seat-list write with the group
/// hash, no seat change, and the `Requested` wipe; N3 first
#[test]
fn the_wipe_write_plans_a_list_and_a_requested_wipe_and_claims_nothing() {
    let b = TV4_BOUNDARY_MESSAGE_ID;
    let stored = stored_row(&s4_submit(
        1,
        &[USER_A, USER_B],
        s4_lines(Some(b), SeatListPreHistory::Kept),
    ));
    let seats = active_seats(&[USER_A, USER_B]);
    let wipe = s4_submit(
        2,
        &[USER_A, USER_B],
        s4_lines(Some(b), SeatListPreHistory::Wiped),
    );

    let planned = applied(
        plan_s4(
            SeatListWriteKind::Wipe,
            &wipe,
            Some(&stored),
            &seats,
            None,
            true,
        )
        .unwrap(),
    );
    assert_eq!(planned.row.version, 2);
    assert_eq!(planned.protected_history, Some(requested(b, at(1))));
    assert!(planned.claimed.is_empty() && planned.released.is_empty());
    assert!(planned.seat_rows.is_empty());
    assert_eq!(
        planned.seat_list_ad_sha256,
        planned.row.commit_ad_sha256().unwrap()
    );

    // N3: the same bytes once they landed
    assert!(matches!(
        plan_s4(
            SeatListWriteKind::Wipe,
            &wipe,
            Some(&stored_row(&wipe)),
            &seats,
            None,
            true
        ),
        Ok(SeatListWriteDecision::Unchanged(_))
    ));

    // A seat the wipe would reactivate (the signer's own, released)
    let mut released = seats.clone();
    released[0]
        .release(at(0), SeatReleaseCause::OwnerUnseat, false)
        .unwrap();
    assert_refused(
        plan_s4(
            SeatListWriteKind::Wipe,
            &wipe,
            Some(&stored),
            &released,
            None,
            true,
        ),
        "changes no seat",
        "the signer's released seat",
    );

    // 5b applies: the signer device must hold a leaf in the open group
    let mut group = text_group(0x5b, &device(USER_B, DEVICE_B), 0);
    group.kind = MlsGroupKind::Text;
    assert_refused(
        plan_s4(
            SeatListWriteKind::Wipe,
            &wipe,
            Some(&stored),
            &seats,
            Some(&group),
            true,
        ),
        "holds no leaf",
        "signer without a leaf",
    );

    assert_refused(
        plan_s4(
            SeatListWriteKind::Wipe,
            &wipe,
            Some(&stored),
            &seats,
            None,
            false,
        ),
        "refused until S4",
        "history_setting off",
    );
    // A seat PUT writes no `protected_history`
    let put = s4_submit(2, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept));
    assert_eq!(
        applied(
            plan_s4(
                SeatListWriteKind::Put,
                &put,
                Some(&stored),
                &seats,
                None,
                true
            )
            .unwrap()
        )
        .protected_history,
        None
    );
}

/// 2.5 "S4" (fix F3): the visibility of epoch 0 comes from the bound list
#[test]
fn prepare_text_group_records_the_visibility_of_epoch_0() {
    let owner = device(USER_A, DEVICE_A);
    let group = text_group(0x41, &owner, 0);
    let hidden = SeatListV2Lines {
        history: SeatListHistory::Hidden,
        ..v2_lines(GROUP_SALT)
    };
    for (case, submission, expected) in [
        (
            "v2 visible",
            s4_submit(1, &[USER_A], v2_lines(GROUP_SALT)),
            true,
        ),
        ("v2 hidden", s4_submit(1, &[USER_A], hidden), false),
        ("v1", submit(1, &[USER_A]), false),
    ] {
        let list = stored_row(&submission);
        assert_eq!(
            seat_list_history_visible(&SeatListBody::parse(&list.body).unwrap()),
            expected,
            "{case}"
        );
        let prepared = prepare_text_group(&group, &list, &TextGroupCreator::SignerDevice, None)
            .unwrap();
        assert_eq!(prepared.history_visible_at_create, Some(expected), "{case}");
    }
}

/// 7.2 "S4": a boundary lifts only the `last_message_id` rule
#[test]
fn a_boundary_lifts_only_the_last_message_id_rule() {
    let b = TV4_BOUNDARY_MESSAGE_ID;
    let busy = text_channel(Some(b.to_string()));
    assert!(is_invalid_operation(
        &check_channel_protectable(Some(&busy), None).unwrap_err()
    ));
    assert!(check_channel_protectable(Some(&busy), Some(b)).is_ok());
    assert!(check_channel_protectable(Some(&text_channel(None)), None).is_ok());

    let mut protected = text_channel(None);
    if let Channel::TextChannel {
        protected: flag, ..
    } = &mut protected
    {
        *flag = true;
    }
    assert!(is_invalid_operation(
        &check_channel_protectable(Some(&protected), Some(b)).unwrap_err()
    ));

    // The wipe's channel: protected with this boundary; written only over
    // `HistoryWipe::None`
    if let Channel::TextChannel {
        protected_history, ..
    } = &mut protected
    {
        *protected_history = Some(Box::new(kept_history(b)));
    }
    assert!(check_channel_wipeable(Some(&protected), b).unwrap());
    assert!(is_invalid_operation(
        &check_channel_wipeable(Some(&protected), CID).unwrap_err()
    ));
    if let Channel::TextChannel {
        protected_history: Some(history),
        ..
    } = &mut protected
    {
        history.wipe = HistoryWipe::Done {
            at: at(0),
            count: 3,
        };
    }
    assert!(!check_channel_wipeable(Some(&protected), b).unwrap());
    assert!(is_invalid_operation(
        &check_channel_wipeable(Some(&busy), b).unwrap_err()
    ));
}

/// 8.6 (owner decision 2026-11-26): a launch keeps every protect refusal but
/// the emptiness rule, so a channel with history launches
#[test]
fn a_launch_takes_a_channel_with_history() {
    assert!(matches!(
        check_channel_launchable(None).unwrap_err().error_type,
        ErrorType::NotFound
    ));
    let busy = text_channel(Some(TV4_BOUNDARY_MESSAGE_ID.to_string()));
    assert!(check_channel_launchable(Some(&busy)).is_ok());
    assert!(check_channel_launchable(Some(&text_channel(None))).is_ok());

    let mut protected = text_channel(None);
    if let Channel::TextChannel {
        protected: flag, ..
    } = &mut protected
    {
        *flag = true;
    }
    assert!(is_invalid_operation(
        &check_channel_launchable(Some(&protected)).unwrap_err()
    ));

    let mut voice_channel = text_channel(None);
    if let Channel::TextChannel { voice, .. } = &mut voice_channel {
        *voice = Some(Default::default());
    }
    assert!(is_invalid_operation(
        &check_channel_launchable(Some(&voice_channel)).unwrap_err()
    ));

    for (flag, launchable) in [(Some(true), false), (Some(false), true), (None, true)] {
        let mut channel = text_channel(None);
        if let Channel::TextChannel { announcement, .. } = &mut channel {
            *announcement = flag;
        }
        assert_eq!(
            check_channel_launchable(Some(&channel)).is_ok(),
            launchable,
            "announcement {flag:?}"
        );
        if !launchable {
            assert!(is_invalid_operation(
                &check_channel_launchable(Some(&channel)).unwrap_err()
            ));
        }
    }

    for channel in [
        Channel::SavedMessages {
            id: CHANNEL.to_string(),
            user: USER_A.to_string(),
        },
        Channel::DirectMessage {
            id: CHANNEL.to_string(),
            active: true,
            recipients: vec![USER_A.to_string(), USER_B.to_string()],
            last_message_id: None,
        },
    ] {
        assert!(is_invalid_operation(
            &check_channel_launchable(Some(&channel)).unwrap_err()
        ));
    }
}

// --- drivers (REFERENCE and MONGODB) ------------------------------------------

/// `setup` for a channel that already holds plaintext messages, timed
/// `offsets` ms after `at(0)` (oldest first), and says so in
/// `last_message_id`. Returns their ids, oldest first.
async fn busy_setup(db: &Database, offsets: &[i64]) -> Vec<String> {
    server_ready(db).await;
    let ids: Vec<String> = offsets
        .iter()
        .enumerate()
        .map(|(n, offset)| message_id_at(*offset, n as u128 + 1))
        .collect();
    db.insert_channel(&text_channel(ids.last().cloned()))
        .await
        .unwrap();
    db.upsert_channel_entitlement(&entitlement(10), at(0))
        .await
        .unwrap();
    for id in &ids {
        db.insert_message(&plaintext(id)).await.unwrap();
    }
    ids
}

/// A message row written straight into the collection: no validation and
/// no protect hold
async fn raw_insert_message(db: &Database, message: &Message) {
    match db {
        Database::Reference(reference) => {
            reference
                .messages
                .lock()
                .await
                .insert(message.id.clone(), message.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<Message>("messages")
                .insert_one(message)
                .await
                .unwrap();
        }
    }
}

/// A plaintext send as delta makes it: `insert_message`, which holds the
/// channel after its insert (`hold_channel_unprotected`, R15)
async fn held_send(db: &Database, message: &Message) {
    let _ = db.insert_message(message).await;
}

async fn protected_history_of(db: &Database) -> Option<ProtectedHistory> {
    match db.fetch_channel(CHANNEL).await.unwrap() {
        Channel::TextChannel {
            protected_history, ..
        } => protected_history.map(|history| *history),
        other => panic!("not a text channel: {other:?}"),
    }
}

/// Mongo's `txn_serial` of the server document (protect's owner claim);
/// `None` under REFERENCE or when never written
async fn server_serial(db: &Database) -> Option<i64> {
    match db {
        Database::Reference(_) => None,
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>("servers")
            .find_one(doc! { "_id": SERVER })
            .await
            .unwrap()
            .and_then(|row| row.get_i64("txn_serial").ok()),
    }
}

/// Protect wrote nothing: no list, no seat, the channel unprotected and
/// without `protected_history`
async fn assert_not_protected(db: &Database, case: &str) {
    assert!(
        db.fetch_seat_list(CHANNEL).await.unwrap().is_none(),
        "{case}: a list landed"
    );
    assert!(
        db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty(),
        "{case}: a seat was claimed"
    );
    assert!(
        !db.fetch_channel(CHANNEL).await.unwrap().is_protected(),
        "{case}: the channel is protected"
    );
    assert_eq!(
        protected_history_of(db).await,
        None,
        "{case}: protected_history written"
    );
}

fn is_history_moved(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::ProtectHistoryMoved)
}

/// Doc 11 "Backend, protect": B = the newest message succeeds, on a channel
/// whose `last_message_id` is set, and writes `protected_history` with the
/// flag
#[tokio::test]
async fn s4_protect_with_the_newest_message_as_boundary_lands_with_its_history() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-3_000, -2_000, -1_000]).await;
            let newest = ids.last().unwrap();
            let genesis = s4_submit(
                1,
                &[USER_A],
                s4_lines(Some(newest), SeatListPreHistory::Kept),
            );

            let outcome = db.protect_channel(CHANNEL, &genesis, at(0)).await.unwrap();
            assert!(!outcome.unchanged);
            assert_eq!(outcome.claimed, vec![USER_A.to_string()]);
            assert!(db.fetch_channel(CHANNEL).await.unwrap().is_protected());
            assert_eq!(protected_history_of(&db).await, Some(kept_history(newest)));
            assert_eq!(
                db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().body,
                genesis.body
            );

            // The retry of the same bytes is the stored success (N3)
            let again = db
                .protect_channel_with_wipe(CHANNEL, &genesis, Some(false), at(0))
                .await
                .unwrap();
            assert!(again.unchanged);
        })
        .await;
    });
}

/// 4.3 "S4": a wiped genesis requests the wipe in the protect transaction,
/// from the SIGNED line
#[tokio::test]
async fn s4_a_wiped_genesis_requests_the_wipe_with_the_flag() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-2_000, -1_000]).await;
            let newest = ids.last().unwrap();
            let genesis = s4_submit(
                1,
                &[USER_A],
                s4_lines(Some(newest), SeatListPreHistory::Wiped),
            );
            db.protect_channel(CHANNEL, &genesis, at(0)).await.unwrap();
            assert_eq!(
                protected_history_of(&db).await,
                Some(requested(newest, at(0)))
            );
        })
        .await;
    });
}

/// Doc 11 "Backend, protect": a row newer than B gives
/// `ProtectHistoryMoved` with nothing written, and only after the N3 check
#[tokio::test]
async fn s4_a_message_newer_than_the_boundary_is_protect_history_moved_and_nothing_is_written() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-3_000, -2_000, -1_000]).await;
            let serial = server_serial(&db).await;
            for (case, boundary) in [("oldest", &ids[0]), ("middle", &ids[1])] {
                let genesis = s4_submit(
                    1,
                    &[USER_A],
                    s4_lines(Some(boundary), SeatListPreHistory::Wiped),
                );
                let error = db
                    .protect_channel(CHANNEL, &genesis, at(0))
                    .await
                    .unwrap_err();
                assert!(is_history_moved(&error), "{case}: {error:?}");
                assert_not_protected(&db, case).await;
                assert_eq!(
                    server_serial(&db).await,
                    serial,
                    "{case}: the owner claim was written"
                );
            }

            // Once the newest B landed, a later row does not turn the
            // retry of the same bytes into `ProtectHistoryMoved`
            let genesis = s4_submit(
                1,
                &[USER_A],
                s4_lines(Some(&ids[2]), SeatListPreHistory::Kept),
            );
            db.protect_channel(CHANNEL, &genesis, at(0)).await.unwrap();
            raw_insert_message(&db, &plaintext(&message_id_at(-500, 9))).await;
            assert!(
                db.protect_channel(CHANNEL, &genesis, at(0))
                    .await
                    .unwrap()
                    .unchanged
            );
        })
        .await;
    });
}

/// Doc 11 "Backend, protect": a future B is refused at the server's parse
/// and by the server's clock
#[tokio::test]
async fn s4_protect_refuses_a_boundary_in_the_future() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            setup(&db, 10).await;
            let skew = MAX_BOUNDARY_CLOCK_SKEW_MS as i64;
            let far = message_id_at(skew + 1, 1);
            let genesis = s4_submit_in(
                CHANNEL,
                1,
                &[USER_A],
                s4_lines(Some(&far), SeatListPreHistory::Kept),
                AT0_MS + skew + 1,
            );
            let error = db
                .protect_channel(CHANNEL, &genesis, at(0))
                .await
                .unwrap_err();
            assert!(is_failed_validation(&error), "{error:?}");
            assert_not_protected(&db, "future boundary").await;

            let near = message_id_at(skew, 2);
            let genesis = s4_submit_in(
                CHANNEL,
                1,
                &[USER_A],
                s4_lines(Some(&near), SeatListPreHistory::Kept),
                AT0_MS + skew,
            );
            db.protect_channel(CHANNEL, &genesis, at(0)).await.unwrap();
            assert_eq!(protected_history_of(&db).await, Some(kept_history(&near)));
        })
        .await;
    });
}

/// Doc 11 "Backend, protect": a v1 genesis or an empty boundary on a
/// non-empty channel stays the S1 refusal; a boundary genesis seating
/// anyone but the owner, a `wipe_history` flag against the signed line and
/// a boundary with `history_setting` off are refused, writing nothing
#[tokio::test]
async fn s4_protect_refuses_every_other_genesis_on_a_busy_channel() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let newest = &ids[0];

            let empty = s4_submit(1, &[USER_A], v2_lines(GROUP_SALT));
            let error = db
                .protect_channel(CHANNEL, &empty, at(0))
                .await
                .unwrap_err();
            assert!(is_invalid_operation(&error), "empty boundary: {error:?}");
            with_flags(
                SeatListFlags {
                    formats_v2: false,
                    history_setting: true,
                    recovery_signer_rule: true,
                },
                async {
                    let error = db
                        .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
                        .await
                        .unwrap_err();
                    assert!(is_invalid_operation(&error), "v1 genesis: {error:?}");
                },
            )
            .await;

            let seating_b = s4_submit(
                1,
                &[USER_A, USER_B],
                s4_lines(Some(newest), SeatListPreHistory::Kept),
            );
            let error = db
                .protect_channel(CHANNEL, &seating_b, at(0))
                .await
                .unwrap_err();
            assert!(is_failed_validation(&error), "seating B: {error:?}");

            for (case, pre_history, flag) in [
                ("kept, wipe asked", SeatListPreHistory::Kept, true),
                ("wiped, keep asked", SeatListPreHistory::Wiped, false),
            ] {
                let genesis = s4_submit(1, &[USER_A], s4_lines(Some(newest), pre_history));
                let error = db
                    .protect_channel_with_wipe(CHANNEL, &genesis, Some(flag), at(0))
                    .await
                    .unwrap_err();
                assert!(is_failed_validation(&error), "{case}: {error:?}");
            }

            with_flags(
                SeatListFlags {
                    formats_v2: true,
                    history_setting: false,
                    recovery_signer_rule: true,
                },
                async {
                    let genesis = s4_submit(
                        1,
                        &[USER_A],
                        s4_lines(Some(newest), SeatListPreHistory::Kept),
                    );
                    let error = db
                        .protect_channel(CHANNEL, &genesis, at(0))
                        .await
                        .unwrap_err();
                    assert!(
                        is_failed_validation(&error),
                        "history_setting off: {error:?}"
                    );
                },
            )
            .await;

            assert_not_protected(&db, "every refused genesis").await;
        })
        .await;
    });
}

/// The drivers read the configuration unless a test scopes other flags
#[tokio::test]
async fn s4_seat_list_flags_come_from_the_configuration() {
    let config = revolt_config::config().await;
    assert_eq!(
        SeatListFlags::read().await,
        SeatListFlags {
            formats_v2: config.features.protected_channels.formats_v2,
            history_setting: config.features.protected_channels.history_setting,
            recovery_signer_rule: config.features.protected_channels.recovery_signer_rule,
        }
    );
    assert_eq!(with_flags(S4_ON, SeatListFlags::read()).await, S4_ON);
}

/// Doc 11 "Backend, protect": a seat PUT changing the boundary, dropping
/// it, or moving `kept -> wiped` is refused; `wiped -> kept` too. With
/// `history_setting` off see
/// `s4_without_history_setting_a_boundary_channel_still_takes_seat_puts`
#[tokio::test]
async fn s4_a_seat_put_keeps_the_boundary_and_never_moves_pre_history() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept)),
                at(0),
            )
            .await
            .unwrap();
            let grown = s4_submit(
                2,
                &[USER_A, USER_B],
                s4_lines(Some(b), SeatListPreHistory::Kept),
            );
            db.put_seat_list_unchecked(CHANNEL, &grown, true, at(1), Some(SEAT_PUT_REASON))
                .await
                .unwrap();

            for (case, lines) in [
                (
                    "another boundary",
                    s4_lines(Some(&message_id_at(-2_000, 7)), SeatListPreHistory::Kept),
                ),
                ("no boundary", v2_lines(GROUP_SALT)),
                (
                    "kept to wiped",
                    s4_lines(Some(b), SeatListPreHistory::Wiped),
                ),
            ] {
                let error = db
                    .put_seat_list_unchecked(
                        CHANNEL,
                        &s4_submit(3, &[USER_A, USER_B], lines),
                        true,
                        at(2),
                        Some(SEAT_PUT_REASON),
                    )
                    .await
                    .unwrap_err();
                assert!(is_failed_validation(&error), "{case}: {error:?}");
                assert_eq!(
                    db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
                    2,
                    "{case}"
                );
            }
            assert_eq!(protected_history_of(&db).await, Some(kept_history(b)));
        })
        .await;
    });
}

/// Fix round F1 (the H1 wedge), end to end: with `history_setting` turned
/// back off, a channel protected with a boundary while it was on still
/// takes a seat PUT carrying the stored history lines unchanged (here a
/// removal); `kept -> wiped`, a changed or dropped boundary and the wipe
/// write stay refused, writing nothing
#[tokio::test]
async fn s4_without_history_setting_a_boundary_channel_still_takes_seat_puts() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept)),
                at(0),
            )
            .await
            .unwrap();
            db.put_seat_list_unchecked(
                CHANNEL,
                &s4_submit(
                    2,
                    &[USER_A, USER_B],
                    s4_lines(Some(b), SeatListPreHistory::Kept),
                ),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();

            with_flags(S4_HISTORY_OFF, async {
                let removal = s4_submit(3, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept));
                let outcome = db
                    .put_seat_list_unchecked(CHANNEL, &removal, true, at(2), Some(SEAT_PUT_REASON))
                    .await
                    .unwrap();
                assert!(!outcome.unchanged);
                assert_eq!(outcome.released, vec![USER_B.to_string()]);
                let row = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
                assert_eq!(row.body, removal.body);

                for (case, lines) in [
                    (
                        "kept to wiped",
                        s4_lines(Some(b), SeatListPreHistory::Wiped),
                    ),
                    (
                        "another boundary",
                        s4_lines(Some(&message_id_at(-2_000, 7)), SeatListPreHistory::Kept),
                    ),
                    ("no boundary", v2_lines(GROUP_SALT)),
                ] {
                    let error = db
                        .put_seat_list_unchecked(
                            CHANNEL,
                            &s4_submit(4, &[USER_A], lines),
                            true,
                            at(3),
                            Some(SEAT_PUT_REASON),
                        )
                        .await
                        .unwrap_err();
                    assert!(is_failed_validation(&error), "{case}: {error:?}");
                    assert_eq!(
                        db.fetch_seat_list(CHANNEL).await.unwrap().unwrap(),
                        row,
                        "{case}"
                    );
                }

                let wipe = s4_submit(4, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));
                let error = db
                    .request_history_wipe_unchecked(CHANNEL, &wipe, at(3))
                    .await
                    .unwrap_err();
                assert!(is_failed_validation(&error), "the wipe write: {error:?}");
                assert_eq!(db.fetch_seat_list(CHANNEL).await.unwrap().unwrap(), row);
            })
            .await;
            assert_eq!(protected_history_of(&db).await, Some(kept_history(b)));
        })
        .await;
    });
}

/// Fix round F1, end to end on a `wiped` channel: with `history_setting`
/// off a seat PUT that stays `wiped` with the stored boundary lands, and
/// `wiped -> kept` stays refused; the requested wipe is left as it was
#[tokio::test]
async fn s4_without_history_setting_a_wiped_channel_still_takes_seat_puts() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped)),
                at(0),
            )
            .await
            .unwrap();
            db.put_seat_list_unchecked(
                CHANNEL,
                &s4_submit(
                    2,
                    &[USER_A, USER_B],
                    s4_lines(Some(b), SeatListPreHistory::Wiped),
                ),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();

            with_flags(S4_HISTORY_OFF, async {
                let removal = s4_submit(3, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));
                let outcome = db
                    .put_seat_list_unchecked(CHANNEL, &removal, true, at(2), Some(SEAT_PUT_REASON))
                    .await
                    .unwrap();
                assert!(!outcome.unchanged);
                assert_eq!(outcome.released, vec![USER_B.to_string()]);
                let row = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
                assert_eq!(row.body, removal.body);

                let back = s4_submit(4, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept));
                let error = db
                    .put_seat_list_unchecked(CHANNEL, &back, true, at(3), Some(SEAT_PUT_REASON))
                    .await
                    .unwrap_err();
                assert!(is_failed_validation(&error), "wiped to kept: {error:?}");
                assert_eq!(db.fetch_seat_list(CHANNEL).await.unwrap().unwrap(), row);
            })
            .await;
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(0))));
        })
        .await;
    });
}

#[tokio::test]
async fn s4_a_wiped_channel_never_goes_back_to_kept() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped)),
                at(0),
            )
            .await
            .unwrap();
            let back = s4_submit(2, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept));
            let error = db
                .put_seat_list_unchecked(CHANNEL, &back, true, at(1), Some(SEAT_PUT_REASON))
                .await
                .unwrap_err();
            assert!(is_failed_validation(&error), "{error:?}");
            let still = s4_submit(2, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));
            db.put_seat_list_unchecked(CHANNEL, &still, true, at(1), Some(SEAT_PUT_REASON))
                .await
                .unwrap();
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(0))));
        })
        .await;
    });
}

/// Doc 11 "Backend, wipe" at the driver level: the wipe write moves the
/// open group's `seat_list_ad_sha256` with the list (without it the next
/// commit embedding the list wedges), requests the wipe once, and is
/// idempotent
#[tokio::test]
async fn s4_the_wipe_write_updates_the_group_hash_and_requests_the_wipe_once() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            let owner = device(USER_A, DEVICE_A);
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept)),
                at(0),
            )
            .await
            .unwrap();
            db.create_text_mls_group(&text_group(0x5e, &owner, 0), None)
                .await
                .unwrap();
            let genesis_hash = open_group(&db, CHANNEL).await.seat_list_ad_sha256;

            let wipe = s4_submit(2, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));
            let outcome = db
                .request_history_wipe_unchecked(CHANNEL, &wipe, at(1))
                .await
                .unwrap();
            assert!(!outcome.unchanged);
            assert!(outcome.claimed.is_empty() && outcome.released.is_empty());
            let row = db.fetch_seat_list(CHANNEL).await.unwrap().unwrap();
            assert_eq!(row.body, wipe.body);
            let hash = open_group(&db, CHANNEL).await.seat_list_ad_sha256;
            assert_eq!(
                hash,
                Some(row.commit_ad_sha256().unwrap()),
                "the wipe left the group's AD hash on the old list"
            );
            assert_ne!(hash, genesis_hash);
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(1))));

            // Idempotent: the same bytes are the stored success; nothing moves
            let again = db
                .request_history_wipe_unchecked(CHANNEL, &wipe, at(2))
                .await
                .unwrap();
            assert!(again.unchanged);
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(1))));
            assert_eq!(db.fetch_seat_list(CHANNEL).await.unwrap().unwrap(), row);

            // A further wipe list is refused (already wiped)
            let further = s4_submit(3, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));
            let error = db
                .request_history_wipe_unchecked(CHANNEL, &further, at(2))
                .await
                .unwrap_err();
            assert!(is_failed_validation(&error), "{error:?}");
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(1))));
        })
        .await;
    });
}

/// The wipe write needs `history_setting`, and never rewrites a wipe that
/// already moved on (`Done` stays `Done`, 2.1 "S4")
#[tokio::test]
async fn s4_the_wipe_write_needs_the_flag_and_never_rewrites_a_later_state() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Kept)),
                at(0),
            )
            .await
            .unwrap();
            let wipe = s4_submit(2, &[USER_A], s4_lines(Some(b), SeatListPreHistory::Wiped));

            with_flags(
                SeatListFlags {
                    formats_v2: true,
                    history_setting: false,
                    recovery_signer_rule: true,
                },
                async {
                    let error = db
                        .request_history_wipe_unchecked(CHANNEL, &wipe, at(1))
                        .await
                        .unwrap_err();
                    assert!(is_failed_validation(&error), "{error:?}");
                },
            )
            .await;
            assert_eq!(
                db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
                1
            );

            let done = ProtectedHistory {
                boundary: b.clone(),
                wipe: HistoryWipe::Done {
                    at: at(0),
                    count: 3,
                },
            };
            db.update_channel(
                CHANNEL,
                &PartialChannel {
                    protected_history: Some(Box::new(done.clone())),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();
            db.request_history_wipe_unchecked(CHANNEL, &wipe, at(1))
                .await
                .unwrap();
            assert_eq!(
                db.fetch_seat_list(CHANNEL).await.unwrap().unwrap().version,
                2
            );
            assert_eq!(protected_history_of(&db).await, Some(done));
        })
        .await;
    });
}

/// What the Mongo protect runs after its message probe (test-only, see
/// `run_protect_probe_hook`), one per channel id, so tests that set one for
/// different channels never replace or clear each other's
static PROTECT_PROBE_HOOK: std::sync::Mutex<Vec<(String, TextCreateHook)>> =
    std::sync::Mutex::new(Vec::new());

/// Set (`Some`) or clear (`None`) the probe hook of `channel_id`
fn set_protect_probe_hook(channel_id: &str, hook: Option<TextCreateHook>) {
    let mut hooks = PROTECT_PROBE_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    hooks.retain(|(id, _)| id != channel_id);
    if let Some(hook) = hook {
        hooks.push((channel_id.to_string(), hook));
    }
}

/// Called by the Mongo protect (`ops/mongodb.rs`, `#[cfg(test)]` only)
/// inside every transaction attempt, after its message probe read
pub(super) async fn run_protect_probe_hook(channel_id: &str) {
    let hook = PROTECT_PROBE_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(id, _)| id == channel_id)
        .map(|(_, hook)| hook.clone());
    if let Some(hook) = hook {
        hook().await;
    }
}

/// Doc 11 "Backend, protect" (R15 "S4"): a plaintext send racing protect
/// never leaves a plaintext row above B in a protected channel. MONGODB
/// only (under REFERENCE protect holds the `messages` lock throughout).
/// The sender is deterministic: it sends once, after the first attempt's
/// probe read. Its hold write-conflicts protect's flag write, and the retry
/// reads the row and answers `ProtectHistoryMoved`. Control: the send
/// without the hold, and protect commits over the row.
#[tokio::test]
async fn s4_a_send_racing_protect_never_leaves_plaintext_above_the_boundary() {
    database_test!(|db| async move {
        let Database::MongoDb(_) = &db else {
            return;
        };
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-2_000]).await;
            let boundary = ids[0].clone();
            let racer = plaintext(&message_id_at(-1_000, 42));

            let fired = std::sync::Arc::new(AtomicI64::new(0));
            let hook: TextCreateHook = {
                let (db, racer, fired) = (db.clone(), racer.clone(), fired.clone());
                std::sync::Arc::new(move || {
                    let (db, racer, fired) = (db.clone(), racer.clone(), fired.clone());
                    Box::pin(async move {
                        if fired.fetch_add(1, SeqCst) == 0 {
                            held_send(&db, &racer).await;
                        }
                    })
                })
            };
            set_protect_probe_hook(CHANNEL, Some(hook));
            let genesis = s4_submit(
                1,
                &[USER_A],
                s4_lines(Some(&boundary), SeatListPreHistory::Kept),
            );
            let protected = db.protect_channel(CHANNEL, &genesis, at(0)).await;
            set_protect_probe_hook(CHANNEL, None);

            assert!(
                fired.load(SeqCst) >= 1,
                "the hook never ran: the test proves nothing"
            );
            let channel_protected = db.fetch_channel(CHANNEL).await.unwrap().is_protected();
            let racer_stored = db.fetch_message(&racer.id).await.is_ok();
            assert!(
                !(channel_protected && racer_stored),
                "plaintext {} above the boundary {boundary} in a protected channel",
                racer.id
            );
            assert!(
                matches!(&protected, Err(error) if is_history_moved(error)),
                "{protected:?}"
            );
            assert!(racer_stored);
        })
        .await;
    });
}

/// How long the slow protect's first attempt waits before the send: more
/// than `TRANSACTION_RETRY_BUDGET` (10 s, `ops/mongodb.rs`)
const SLOW_FIRST_ATTEMPT: std::time::Duration = std::time::Duration::from_secs(11);

/// Final audit FB4: the race above, on its own channel, with a first
/// attempt that outlasts the retry budget before the send. The first
/// attempt still gets its one retry, which reads the row and answers
/// `ProtectHistoryMoved`. MONGODB only. Control: the budget counting the
/// first attempt, and protect answers `DatabaseError`.
#[tokio::test]
async fn s4_a_send_racing_a_slow_protect_still_gets_one_retry() {
    database_test!(|db| async move {
        let Database::MongoDb(_) = &db else {
            return;
        };
        with_flags(S4_ON, async {
            let channel_id = race_channel(9_801);
            server_ready(&db).await;
            let boundary = message_id_at(-2_000, 1);
            let mut channel = text_channel(Some(boundary.clone()));
            if let Channel::TextChannel { id, .. } = &mut channel {
                *id = channel_id.clone();
            }
            db.insert_channel(&channel).await.unwrap();
            let mut grant = entitlement(10);
            grant.channel_id = channel_id.clone();
            db.upsert_channel_entitlement(&grant, at(0)).await.unwrap();
            let in_channel = |id: &str| Message {
                channel: channel_id.clone(),
                ..plaintext(id)
            };
            db.insert_message(&in_channel(&boundary)).await.unwrap();
            let racer = in_channel(&message_id_at(-1_000, 42));

            let fired = std::sync::Arc::new(AtomicI64::new(0));
            let hook: TextCreateHook = {
                let (db, racer, fired) = (db.clone(), racer.clone(), fired.clone());
                std::sync::Arc::new(move || {
                    let (db, racer, fired) = (db.clone(), racer.clone(), fired.clone());
                    Box::pin(async move {
                        if fired.fetch_add(1, SeqCst) == 0 {
                            tokio::time::sleep(SLOW_FIRST_ATTEMPT).await;
                            held_send(&db, &racer).await;
                        }
                    })
                })
            };
            set_protect_probe_hook(&channel_id, Some(hook));
            let genesis = s4_submit_in(
                &channel_id,
                1,
                &[USER_A],
                s4_lines(Some(&boundary), SeatListPreHistory::Kept),
                AT0_MS,
            );
            let started = std::time::Instant::now();
            let protected = db.protect_channel(&channel_id, &genesis, at(0)).await;
            let took = started.elapsed();
            set_protect_probe_hook(&channel_id, None);

            assert!(
                fired.load(SeqCst) >= 1,
                "the hook never ran: the test proves nothing"
            );
            assert!(
                took >= SLOW_FIRST_ATTEMPT,
                "the first attempt was not slow ({took:?}): the test proves nothing"
            );
            let channel_protected = db.fetch_channel(&channel_id).await.unwrap().is_protected();
            let racer_stored = db.fetch_message(&racer.id).await.is_ok();
            assert!(
                !(channel_protected && racer_stored),
                "plaintext {} above the boundary {boundary} in a protected channel",
                racer.id
            );
            assert!(
                matches!(&protected, Err(error) if is_history_moved(error)),
                "{protected:?}"
            );
            assert!(racer_stored);
        })
        .await;
    });
}

/// 2.5 "S4" (fix F3): every Text create records the visibility of epoch 0
/// from the list it binds, through both drivers (a first group and a
/// successor; a v1 channel)
#[tokio::test]
async fn s4_every_text_create_records_the_visibility_of_epoch_0() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            setup(&db, 10).await;
            let owner = device(USER_A, DEVICE_A);
            db.protect_channel(
                CHANNEL,
                &s4_submit(1, &[USER_A], v2_lines(GROUP_SALT)),
                at(0),
            )
            .await
            .unwrap();
            let first = text_group(0x61, &owner, 0);
            db.create_text_mls_group(&first, None).await.unwrap();
            assert_eq!(
                db.fetch_mls_group(&first.id)
                    .await
                    .unwrap()
                    .history_visible_at_create,
                Some(true)
            );

            let hidden = SeatListV2Lines {
                history: SeatListHistory::Hidden,
                ..v2_lines(GROUP_SALT)
            };
            db.put_seat_list_unchecked(CHANNEL, &s4_submit(2, &[USER_A], hidden), true, at(1), None)
                .await
                .unwrap();
            let successor = text_group(0x62, &owner, 1);
            db.create_text_mls_group(&successor, Some(&first.id))
                .await
                .unwrap();
            assert_eq!(
                db.fetch_mls_group(&successor.id)
                    .await
                    .unwrap()
                    .history_visible_at_create,
                Some(false)
            );

            let v1_channel = race_channel(9_601);
            protectable_in(&db, &v1_channel, SERVER, 10).await;
            with_flags(
                SeatListFlags {
                    formats_v2: false,
                    history_setting: true,
                    recovery_signer_rule: true,
                },
                db.protect_channel(&v1_channel, &submit_in(&v1_channel, 1, &[USER_A]), at(0)),
            )
            .await
            .unwrap();
            let mut v1_group = text_group(0x63, &owner, 0);
            v1_group.channel_id = v1_channel.clone();
            db.create_text_mls_group(&v1_group, None).await.unwrap();
            assert_eq!(
                db.fetch_mls_group(&v1_group.id)
                    .await
                    .unwrap()
                    .history_visible_at_create,
                Some(false)
            );
        })
        .await;
    });
}

fn history_link(group_id: &str, epoch: i64, writer: &str) -> MlsHistoryLink {
    MlsHistoryLink {
        id: MlsHistoryLink::composite_id(group_id, epoch, writer),
        group_id: group_id.to_string(),
        epoch,
        prev_group_id: group_id.to_string(),
        prev_epoch: epoch - 1,
        nonce: "A".repeat(32),
        ciphertext: "B".repeat(24),
        writer_user_id: writer.to_string(),
        writer_device_id: DEVICE_A.to_string(),
        signature: signature(epoch),
        size: 17,
        created_at: at(0),
    }
}

/// History links written straight into the collection (the link PUT is
/// another lane's)
async fn insert_history_links(db: &Database, links: &[MlsHistoryLink]) {
    match db {
        Database::Reference(reference) => {
            let mut stored = reference.mls_history_links.lock().await;
            for link in links {
                stored.insert(link.id.clone(), link.clone());
            }
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            for link in links {
                mongo
                    .col::<MlsHistoryLink>("mls_history_links")
                    .insert_one(link)
                    .await
                    .unwrap();
            }
        }
    }
}

async fn history_link_ids(db: &Database) -> BTreeSet<String> {
    match db {
        Database::Reference(reference) => reference
            .mls_history_links
            .lock()
            .await
            .keys()
            .cloned()
            .collect(),
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>("mls_history_links")
            .distinct("_id", doc! {})
            .await
            .unwrap()
            .into_iter()
            .map(|id| id.as_str().unwrap().to_string())
            .collect(),
    }
}

/// 2.8: the delete cascade removes every history link held by every Text
/// group of the channel, open or closed, on both drivers, and no other
#[tokio::test]
async fn s4_the_delete_cascade_removes_the_history_links_of_every_text_group() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        let owner = device(USER_A, DEVICE_A);
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let first = text_group(0xd1, &owner, 0);
        db.create_text_mls_group(&first, None).await.unwrap();
        let successor = text_group(0xd2, &owner, 1);
        db.create_text_mls_group(&successor, Some(&first.id))
            .await
            .unwrap();

        let other_channel = race_channel(9_701);
        protected_in(&db, &other_channel, 10).await;
        let mut other = text_group(0xd3, &owner, 0);
        other.channel_id = other_channel.clone();
        db.create_text_mls_group(&other, None).await.unwrap();

        let kept = history_link(&other.id, 1, USER_A);
        insert_history_links(
            &db,
            &[
                history_link(&first.id, 1, USER_A),
                history_link(&successor.id, 0, USER_A),
                history_link(&successor.id, 2, USER_B),
                kept.clone(),
            ],
        )
        .await;
        assert_eq!(history_link_ids(&db).await.len(), 4);

        db.delete_protected_channel_data(CHANNEL).await.unwrap();

        assert_eq!(
            history_link_ids(&db).await,
            BTreeSet::from([kept.id.clone()]),
            "the cascade left a link of the deleted channel, or took another channel's"
        );
    });
}

/// A fresh reservation of `size` bytes in `channel_id`, by A's device
fn channel_blob(channel_id: &str, size: i64) -> crate::ProtectedChannelBlob {
    let id = ulid::Ulid::new().to_string();
    crate::ProtectedChannelBlob {
        path: crate::ProtectedChannelBlob::object_path(channel_id, &id),
        id,
        channel_id: channel_id.to_string(),
        server_id: SERVER.to_string(),
        uploader_user_id: USER_A.to_string(),
        uploader_device_id: DEVICE_A.to_string(),
        size,
        bucket_id: "attachments".to_string(),
        chunked: false,
        state: crate::ProtectedBlobState::Reserved,
        message_id: None,
        deleted_reason: None,
        held: false,
        reserved_until: None,
        created_at: at(0),
        updated_at: at(0),
        pool: None,
    }
}

/// A blob of `size` bytes in `channel_id`, left `Reserved`; its id
async fn reserved_blob(db: &Database, channel_id: &str, size: i64) -> String {
    let blob = channel_blob(channel_id, size);
    db.insert_protected_blob_reserved(&blob, 1_000_000, 100)
        .await
        .unwrap();
    blob.id
}

/// A blob left `Uploaded`; its id
async fn uploaded_blob(db: &Database, channel_id: &str, size: i64) -> String {
    let id = reserved_blob(db, channel_id, size).await;
    db.mark_protected_blob_uploaded(&id).await.unwrap();
    id
}

/// A blob `Attached` to a message id of its own; its id
async fn attached_blob(db: &Database, channel_id: &str, size: i64) -> String {
    let id = uploaded_blob(db, channel_id, size).await;
    let message_id = ulid::Ulid::new().to_string();
    db.claim_protected_blobs(channel_id, USER_A, DEVICE_A, &message_id, &[id.clone()])
        .await
        .unwrap();
    id
}

async fn blob_row(db: &Database, channel_id: &str, id: &str) -> crate::ProtectedChannelBlob {
    db.fetch_protected_blob(channel_id, id).await.unwrap()
}

/// S9 sets `held`; there is no driver method for it yet, so write it directly
async fn set_blob_held(db: &Database, id: &str) {
    match db {
        Database::Reference(reference) => {
            reference
                .protected_channel_blobs
                .lock()
                .await
                .get_mut(id)
                .unwrap()
                .held = true;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<bson::Document>("protected_channel_blobs")
                .update_one(doc! { "_id": id }, doc! { "$set": { "held": true } })
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

async fn assert_channel_deleted(db: &Database, channel_id: &str, id: &str, case: &str) {
    let row = blob_row(db, channel_id, id).await;
    assert_eq!(
        (row.state, row.deleted_reason),
        (
            crate::ProtectedBlobState::Deleted,
            Some(crate::ProtectedBlobDeletedReason::ChannelDeleted)
        ),
        "{case}"
    );
}

/// S3 (7.7.5): the delete cascade marks the channel's live blobs
/// `ChannelDeleted` and releases their bytes; a held blob and another
/// channel's blobs stay; a second run changes nothing. Control: the mark
/// given another channel id.
#[tokio::test]
async fn s3_the_delete_cascade_marks_the_channels_blobs_channel_deleted() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let other_channel = race_channel(9_801);
        protected_in(&db, &other_channel, 10).await;

        let reserved = reserved_blob(&db, CHANNEL, 7).await;
        let uploaded = uploaded_blob(&db, CHANNEL, 300).await;
        let attached = attached_blob(&db, CHANNEL, 50).await;
        let held = attached_blob(&db, CHANNEL, 20).await;
        set_blob_held(&db, &held).await;
        let held_before = blob_row(&db, CHANNEL, &held).await;
        assert_eq!(held_before.state, crate::ProtectedBlobState::Attached);

        let elsewhere = [
            reserved_blob(&db, &other_channel, 1).await,
            uploaded_blob(&db, &other_channel, 2).await,
            attached_blob(&db, &other_channel, 3).await,
        ];
        let mut elsewhere_before = Vec::new();
        for id in &elsewhere {
            elsewhere_before.push(blob_row(&db, &other_channel, id).await);
        }
        let other_storage = db.fetch_protected_storage(&other_channel).await.unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (370, 7));

        db.delete_protected_channel_data(CHANNEL).await.unwrap();

        let gone = [
            ("reserved", &reserved),
            ("uploaded", &uploaded),
            ("attached", &attached),
        ];
        for (case, id) in gone {
            assert_channel_deleted(&db, CHANNEL, id, case).await;
        }
        assert_eq!(blob_row(&db, CHANNEL, &held).await, held_before);
        // The record stays and counts the held blob alone
        let released = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((released.used, released.reserved), (20, 0));

        for (id, before) in elsewhere.iter().zip(&elsewhere_before) {
            assert_eq!(&blob_row(&db, &other_channel, id).await, before);
        }
        assert_eq!(
            db.fetch_protected_storage(&other_channel).await.unwrap(),
            other_storage
        );

        // The second run moves nothing and releases nothing
        let mut marked = Vec::new();
        for (_, id) in gone {
            marked.push(blob_row(&db, CHANNEL, id).await);
        }
        db.delete_protected_channel_data(CHANNEL).await.unwrap();
        for ((case, id), before) in gone.iter().zip(&marked) {
            assert_eq!(&blob_row(&db, CHANNEL, id).await, before, "{case}");
        }
        assert_eq!(blob_row(&db, CHANNEL, &held).await, held_before);
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            released
        );
    });
}

/// S3 (7.7.5): `Channel::delete` and `Server::delete` both reach the mark.
/// The server delete reaches it for a channel in `server.channels` without
/// an entitlement and for an entitled channel missing from that list.
#[tokio::test]
async fn s3_channel_delete_and_server_delete_mark_the_channels_blobs() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap();
        let (entitled, listed) = (race_channel(9_802), race_channel(9_803));
        protected_in(&db, &entitled, 10).await;
        let mut channel = text_channel(None);
        if let Channel::TextChannel { id, .. } = &mut channel {
            *id = listed.clone();
        }
        db.insert_channel(&channel).await.unwrap();

        let first = attached_blob(&db, CHANNEL, 50).await;
        let second = attached_blob(&db, &entitled, 60).await;
        let third = uploaded_blob(&db, &listed, 70).await;

        db.fetch_channel(CHANNEL)
            .await
            .unwrap()
            .delete(&db)
            .await
            .expect("channel delete");
        assert_channel_deleted(&db, CHANNEL, &first, "channel delete").await;
        assert_eq!(
            blob_row(&db, &entitled, &second).await.state,
            crate::ProtectedBlobState::Attached
        );
        assert_eq!(
            blob_row(&db, &listed, &third).await.state,
            crate::ProtectedBlobState::Uploaded
        );

        db.update_server(
            SERVER,
            &crate::PartialServer {
                channels: Some(vec![listed.clone()]),
                ..Default::default()
            },
            vec![],
        )
        .await
        .unwrap();
        db.fetch_server(SERVER)
            .await
            .unwrap()
            .delete(&db)
            .await
            .expect("server delete");
        assert_channel_deleted(&db, &entitled, &second, "entitled, unlisted").await;
        assert_channel_deleted(&db, &listed, &third, "listed, not entitled").await;
    });
}

/// S3: a cascade that fails leaves the channel in place, so it marks no
/// blob; the retry does. MONGODB only: Reference cannot hold an undecodable
/// row, so under REFERENCE this test asserts nothing. Control: the mark moved
/// before the cascade transaction.
#[tokio::test]
async fn s3_a_failed_delete_cascade_marks_no_blob() {
    database_test!(|db| async move {
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            setup(&db, 10).await;
            let attached = attached_blob(&db, CHANNEL, 50).await;
            let before = blob_row(&db, CHANNEL, &attached).await;
            let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();

            // A Text group of the channel that cannot decode
            let corrupt = "ee".repeat(32);
            let groups = mongo.col::<bson::Document>("mls_groups");
            groups
                .insert_one(doc! { "_id": &corrupt, "channel_id": CHANNEL, "kind": "Text" })
                .await
                .unwrap();

            let error = db
                .fetch_channel(CHANNEL)
                .await
                .unwrap()
                .delete(&db)
                .await
                .expect_err("the cascade must fail");
            assert!(
                matches!(error.error_type, ErrorType::DatabaseError { .. }),
                "{error:?}"
            );
            db.fetch_channel(CHANNEL).await.expect("the channel stays");
            assert_eq!(blob_row(&db, CHANNEL, &attached).await, before);
            assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

            groups.delete_one(doc! { "_id": &corrupt }).await.unwrap();
            db.fetch_channel(CHANNEL)
                .await
                .unwrap()
                .delete(&db)
                .await
                .expect("the retry");
            assert_channel_deleted(&db, CHANNEL, &attached, "retry").await;
        }
    });
}

// ---------------------------------------------------------------------------
// The signer continuity rule, the handover floor, the v1 clear of
// `signer_lost` and the returning signer's own clear
// ---------------------------------------------------------------------------

use crate::{
    handover_target_of, seat_list_signed_by_key, signer_continuity, E2EEIdentity, E2EESignedKey,
    SeatListCaller, SeatListWriteOutcome,
};

/// One of A's devices with a real identity key, so the lists and statements
/// it signs verify (every other fixture in this file signs with
/// [`signature`], which verifies under no key)
#[derive(Clone, Copy)]
struct KeyedDevice {
    id: &'static str,
    seed: &'static str,
}

const KA: KeyedDevice = KeyedDevice {
    id: DEVICE_A,
    seed: OWNER_SEED,
};
const KA2: KeyedDevice = KeyedDevice {
    id: DEVICE_A2,
    seed: NEW_OWNER_SEED,
};
const KC: KeyedDevice = KeyedDevice {
    id: DEVICE_C,
    seed: EXTRA1_SEED,
};
/// `KA`'s device id registered again under another key
const KA_REKEYED: KeyedDevice = KeyedDevice {
    id: DEVICE_A,
    seed: EXTRA2_SEED,
};
/// `KA2`'s device id registered again under another key
const KA2_REKEYED: KeyedDevice = KeyedDevice {
    id: DEVICE_A2,
    seed: EXTRA2_SEED,
};

/// The seats of every list of the driver cases below: nobody is ever
/// claimed or released by them
const BOTH: &[&str] = &[USER_A, USER_B];

impl KeyedDevice {
    fn key(&self) -> String {
        identity_key_of(self.seed)
    }

    fn signed(&self, body: String) -> SeatListSubmission {
        SeatListSubmission {
            signature: sign_b64(self.seed, &body),
            body,
            signer_device_id: self.id.to_string(),
            handover: None,
            authority: None,
        }
    }

    /// A v1 list of `channel_id` signed by this device
    fn list_in(&self, channel_id: &str, version: i64, seats: &[&str]) -> SeatListSubmission {
        let mut body = SeatListBody::parse(&submit_in(channel_id, version, seats).body).unwrap();
        body.signer_device_id = self.id.to_string();
        self.signed(body.build().unwrap())
    }

    /// A v1 list of CHANNEL signed by this device
    fn list(&self, version: i64, seats: &[&str]) -> SeatListSubmission {
        self.list_in(CHANNEL, version, seats)
    }

    /// A v2 list of CHANNEL signed by this device, naming and carrying
    /// `authority`
    fn list_v2(
        &self,
        version: i64,
        lines: SeatListV2Lines,
        authority: Option<&SignedAuthority>,
    ) -> SeatListSubmission {
        let lines = SeatListV2Lines {
            authority_sha256: authority.map(|authority| ChannelAuthority::sha256(&authority.body)),
            ..lines
        };
        SeatListSubmission {
            authority: authority.cloned(),
            ..self.signed(v2_body_by(self.id, version, &[USER_A], lines))
        }
    }

    /// This device's statement moving the ownership key of CHANNEL to `to`
    fn handover(&self, to: &KeyedDevice) -> SignedHandover {
        self.handover_in(CHANNEL, to)
    }

    /// This device's statement moving the ownership key of `channel_id` to
    /// `to`
    fn handover_in(&self, channel_id: &str, to: &KeyedDevice) -> SignedHandover {
        let body = format!(
            "sloga-owner-handover-v1\nv:1\nchannel_id:{channel_id}\nfrom_user_id:{USER_A}\nfrom_device_id:{}\nfrom_identity_key:{}\nto_user_id:{USER_A}\nto_device_id:{}\nto_identity_key:{}\nissued_at:1790812800000",
            self.id,
            self.key(),
            to.id,
            to.key()
        );
        SignedHandover {
            signature: sign_b64(self.seed, &body),
            body,
        }
    }

    /// `list` carrying this device's statement to `to`
    fn moving_to(&self, to: &KeyedDevice, mut list: SeatListSubmission) -> SeatListSubmission {
        list.handover = Some(self.handover(to));
        list
    }

    /// What the route reads from the directory for a request from this
    /// device while `registered` are the account's registered devices
    fn caller(&self, registered: &[KeyedDevice]) -> SeatListCaller {
        SeatListCaller {
            device_key: self.key(),
            devices: registered
                .iter()
                .map(|device| (device.id.to_string(), device.key()))
                .collect(),
        }
    }
}

/// An authority of CHANNEL signed by `signer`, listing `devices`
fn authority_of(
    version: i64,
    signer: &KeyedDevice,
    devices: &[KeyedDevice],
    prev: Option<&SignedAuthority>,
) -> SignedAuthority {
    let mut authority = test_authority(
        version,
        signer.id,
        prev.map(|prev| ChannelAuthority::sha256(&prev.body)),
    );
    let mut entries: Vec<(String, String)> = devices
        .iter()
        .map(|device| (device.id.to_string(), device.key()))
        .collect();
    entries.sort();
    authority.owner_devices = entries
        .iter()
        .map(|(id, key)| owner_device(id, key))
        .collect();
    signed_authority(&authority)
}

fn is_not_owner(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::NotOwner)
}

/// The whole text of the refusal a list gets while its signer device holds
/// no leaf in the open Text group. Clients match on this exact text, so it
/// is compared in full here and may not be reworded.
const NO_LEAF_REFUSAL: &str = "seat list signer device holds no leaf";

/// [`assert_refused`] on the whole refusal text
fn assert_refused_exactly<T: std::fmt::Debug>(
    result: revolt_result::Result<T>,
    text: &str,
    case: &str,
) {
    match result {
        Err(error) => match error.error_type {
            ErrorType::FailedValidation { error } => {
                assert_eq!(error, text, "{case}: the refusal text")
            }
            other => panic!("{case}: expected FailedValidation, got {other:?}"),
        },
        Ok(value) => panic!("{case}: expected a refusal, got {value:?}"),
    }
}

/// The planner as a driver calls it for a write over `stored`: seats A only,
/// `history_setting` on
#[derive(Clone, Copy)]
struct RuleRun<'a> {
    kind: SeatListWriteKind,
    stored: &'a SeatList,
    text_group: Option<&'a MlsGroup>,
    rule: bool,
    /// The channel is one of a Protected server
    server_scope: bool,
    formats_v2: bool,
}

/// A PUT over `stored` with the rule on, `formats_v2` on and no open group
fn put_over(stored: &SeatList) -> RuleRun<'_> {
    RuleRun {
        kind: SeatListWriteKind::Put,
        stored,
        text_group: None,
        rule: true,
        server_scope: false,
        formats_v2: true,
    }
}

fn wipe_over(stored: &SeatList) -> RuleRun<'_> {
    RuleRun {
        kind: SeatListWriteKind::Wipe,
        ..put_over(stored)
    }
}

impl RuleRun<'_> {
    fn plan(
        &self,
        submission: &SeatListSubmission,
        caller: Option<&SeatListCaller>,
    ) -> revolt_result::Result<SeatListWriteDecision> {
        let entitlement = ChannelEntitlement {
            server_scope: self.server_scope,
            ..entitlement(100)
        };
        plan_seat_list_write(&SeatListWriteInput {
            kind: self.kind,
            channel_id: CHANNEL,
            submission,
            stored: Some(self.stored),
            entitlement: Some(&entitlement),
            seats: &active_seats(&[USER_A]),
            text_group: self.text_group,
            allow_claims: self.kind != SeatListWriteKind::Wipe,
            server_slots: false,
            formats_v2: self.formats_v2,
            history_setting: true,
            wipe_history: None,
            text_group_users: &BTreeSet::new(),
            removal_reason: Some(SEAT_PUT_REASON),
            recovery_signer_rule: self.rule,
            caller,
            now: at(1),
        })
    }

    fn lands(&self, submission: &SeatListSubmission, caller: &SeatListCaller) -> SeatListWritePlan {
        applied(self.plan(submission, Some(caller)).unwrap())
    }

    fn refuses(&self, submission: &SeatListSubmission, caller: &SeatListCaller, case: &str) {
        match self.plan(submission, Some(caller)) {
            Err(error) => assert!(is_not_owner(&error), "{case}: {error:?}"),
            Ok(decision) => panic!("{case}: expected NotOwner, got {decision:?}"),
        }
    }
}

/// An open Text group of CHANNEL holding A's `members`, whose `signer_lost`
/// names A's `lost_device`
fn marked_group(members: &[&str], lost_device: &str) -> MlsGroup {
    let mut group = text_group(0x07, &device(USER_A, DEVICE_A), 0);
    group.kind = MlsGroupKind::Text;
    group.members = members.iter().map(|id| device(USER_A, id)).collect();
    group.signer_lost = Some(lost(lost_device, 0));
    group
}

/// The fixtures themselves: a statement built here parses, and a list is
/// tied to the key that signed it and to no other
#[test]
fn a_stored_list_is_tied_to_the_key_its_signature_verifies_under() {
    let statement = HandoverBody::parse(&KA.handover(&KA2).body).unwrap();
    assert_eq!(statement.channel_id, CHANNEL);
    assert_eq!(statement.from_device_id, DEVICE_A);
    assert_eq!(statement.from_identity_key, OWNER_IDENTITY_KEY);
    assert_eq!(statement.to_device_id, DEVICE_A2);
    assert_eq!(statement.to_identity_key, NEW_OWNER_IDENTITY_KEY);

    let stored = stored_row(&KA.list(1, &[USER_A]));
    assert!(seat_list_signed_by_key(&stored, &KA.key()));
    assert!(!seat_list_signed_by_key(&stored, &KA2.key()));
    assert!(!seat_list_signed_by_key(&stored, ""));
    assert!(!seat_list_signed_by_key(&stored, "not a key"));
    // A signature that is 64 bytes of base64 but no signature
    assert!(!seat_list_signed_by_key(
        &stored_row(&submit(1, &[USER_A])),
        &KA.key()
    ));
    // The same signature over other bytes
    let mut edited = stored.clone();
    edited.body = KA.list(2, &[USER_A]).body;
    assert!(!seat_list_signed_by_key(&edited, &KA.key()));
}

/// Rule (a): the stored signer device lands the next list, matched by its
/// device id AND by the key the stored list verifies under. The same device
/// id registered under another key is refused, and it is not "lost" either,
/// so the recovery gives it nothing. With the flag off it lands as before
/// and the floor is still worked out. Control: match (a) by device id alone.
#[test]
fn continuity_a_admits_the_stored_signer_device_only_under_the_key_that_signed() {
    let mut stored = stored_row(&KA.list(1, &[USER_A]));
    // An earlier move from A2 to A left one statement in the chain
    stored.handovers = vec![KA2.handover(&KA)];
    let rekeyed = KA_REKEYED.caller(&[KA_REKEYED, KA2]);

    for formats_v2 in [true, false] {
        let run = RuleRun {
            formats_v2,
            ..put_over(&stored)
        };
        let plan = run.lands(&KA.list(2, &[USER_A]), &KA.caller(&[KA, KA2]));
        assert_eq!(plan.row.handover_floor, 0, "the signer's own list");
        assert_eq!(plan.row.handovers, stored.handovers);

        run.refuses(
            &KA_REKEYED.list(2, &[USER_A]),
            &rekeyed,
            "the signer's device id under another key",
        );

        let off = RuleRun { rule: false, ..run };
        assert_eq!(
            off.lands(&KA_REKEYED.list(2, &[USER_A]), &rekeyed)
                .row
                .handover_floor,
            1,
            "flag off: it lands, and the floor is still set"
        );
        assert_eq!(
            off.lands(&KA.list(2, &[USER_A]), &KA.caller(&[KA]))
                .row
                .handover_floor,
            0
        );
    }
}

/// Rule (b): a device the STORED authority lists lands, by id and key. The
/// listed key under another device id, the listed id under another key, a
/// key only the SUBMITTED authority lists and a handover target under a
/// stored authority are all refused while the signer is alive. Controls:
/// match (b) by key alone, by id alone, or read the submitted authority.
#[test]
fn continuity_b_admits_a_device_the_stored_authority_lists_by_id_and_key() {
    let first = authority_of(1, &KA, &[KA, KA2], None);
    let mut stored = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&first)));
    // Under an authority the chain admits nobody
    stored.handovers = vec![KA.handover(&KC)];
    let everyone = [KA, KA2, KC];

    for formats_v2 in [true, false] {
        let run = RuleRun {
            formats_v2,
            ..put_over(&stored)
        };
        let plan = run.lands(
            &KA2.list_v2(2, v2_lines(GROUP_SALT), Some(&first)),
            &KA2.caller(&everyone),
        );
        assert_eq!(plan.row.signer_device_id, DEVICE_A2);
        assert_eq!(
            plan.row.handover_floor, 1,
            "a listed device's list sets the floor"
        );

        let borrowed = SeatListCaller {
            device_key: KA2.key(),
            ..KC.caller(&everyone)
        };
        run.refuses(
            &KC.list_v2(2, v2_lines(GROUP_SALT), Some(&first)),
            &borrowed,
            "a listed key under another device id",
        );
        run.refuses(
            &KA2_REKEYED.list_v2(2, v2_lines(GROUP_SALT), Some(&first)),
            &KA2_REKEYED.caller(&[KA, KA2_REKEYED, KC]),
            "a listed device id under another key",
        );
        let widened = authority_of(2, &KC, &[KA, KA2, KC], Some(&first));
        run.refuses(
            &KC.list_v2(2, v2_lines(GROUP_SALT), Some(&widened)),
            &KC.caller(&everyone),
            "a key only the submitted authority lists",
        );
        run.refuses(
            &KC.list_v2(2, v2_lines(GROUP_SALT), Some(&first)),
            &KC.caller(&everyone),
            "a handover target under a stored authority",
        );
    }
}

/// Rule (c): with no stored authority, the device the LAST stored statement
/// names lands its first list with no statement of its own, flag on and
/// off, and also once the old signer is no longer registered (it is then
/// still (c), tried before the recovery, so no floor is set). Only the id
/// or only the key matching, the target of an earlier statement, a
/// statement from a key the stored list does not verify under, one at or
/// below the floor and one that does not parse are refused. Controls: read
/// any statement of the chain; ignore the floor; match by id alone.
#[test]
fn continuity_c_admits_the_target_of_the_last_stored_handover() {
    let mut stored = stored_row(&KA.list(1, &[USER_A]));
    stored.handovers = vec![KA.handover(&KA2)];
    let everyone = [KA, KA2, KC];

    for formats_v2 in [true, false] {
        for rule in [true, false] {
            let run = RuleRun {
                formats_v2,
                rule,
                ..put_over(&stored)
            };
            let plan = run.lands(&KA2.list(2, &[USER_A]), &KA2.caller(&everyone));
            assert_eq!(plan.row.signer_device_id, DEVICE_A2);
            assert_eq!(plan.row.handover_floor, 0, "the target's list sets no floor");
            assert_eq!(plan.row.handovers, stored.handovers);

            assert_eq!(
                run.lands(&KA2.list(2, &[USER_A]), &KA2.caller(&[KA2]))
                    .row
                    .handover_floor,
                0,
                "the old signer is no longer registered: still the target, not a recovery"
            );
        }
    }

    let run = put_over(&stored);
    run.refuses(
        &KA2_REKEYED.list(2, &[USER_A]),
        &KA2_REKEYED.caller(&[KA, KA2_REKEYED, KC]),
        "the target's device id under another key",
    );
    let borrowed = SeatListCaller {
        device_key: KA2.key(),
        ..KC.caller(&everyone)
    };
    run.refuses(
        &KC.list(2, &[USER_A]),
        &borrowed,
        "the target's key under another device id",
    );
    run.refuses(
        &KC.list(2, &[USER_A]),
        &KC.caller(&everyone),
        "neither the signer nor the target",
    );

    let mut twice = stored.clone();
    twice.handovers.push(KA.handover(&KC));
    put_over(&twice).refuses(
        &KA2.list(2, &[USER_A]),
        &KA2.caller(&everyone),
        "the target of an earlier statement",
    );
    put_over(&twice).lands(&KC.list(2, &[USER_A]), &KC.caller(&everyone));

    let mut other_key = stored.clone();
    other_key.handovers = vec![KA_REKEYED.handover(&KA2)];
    put_over(&other_key).refuses(
        &KA2.list(2, &[USER_A]),
        &KA2.caller(&everyone),
        "a statement from a key the stored list does not verify under",
    );

    let mut floored = stored.clone();
    floored.handover_floor = 1;
    put_over(&floored).refuses(
        &KA2.list(2, &[USER_A]),
        &KA2.caller(&everyone),
        "a statement at the floor",
    );

    let mut unparsed = stored.clone();
    unparsed.handovers = vec![SignedHandover {
        body: "handover".to_string(),
        signature: signature(1),
    }];
    put_over(&unparsed).refuses(
        &KA2.list(2, &[USER_A]),
        &KA2.caller(&everyone),
        "a statement that does not parse",
    );
}

/// Rule (d): another registered device of the account lands a list only
/// while the stored signer is lost: not registered, or named by the open
/// group's `signer_lost`. The signer registered and unmarked, registered
/// under another key, or a mark naming some other device, is not lost. A
/// recovery sets the floor to the stored chain's length. Controls: treat
/// any mark as lost; treat a re-keyed signer id as lost; drop the refusal.
#[test]
fn continuity_d_admits_another_device_only_while_the_stored_signer_is_lost() {
    let mut stored = stored_row(&KA.list(1, &[USER_A]));
    stored.handovers = vec![KA2.handover(&KA)];

    for formats_v2 in [true, false] {
        let run = RuleRun {
            formats_v2,
            ..put_over(&stored)
        };
        run.refuses(
            &KA2.list(2, &[USER_A]),
            &KA2.caller(&[KA, KA2]),
            "the signer is registered and unmarked",
        );
        run.refuses(
            &KA2.list(2, &[USER_A]),
            &KA2.caller(&[KA_REKEYED, KA2]),
            "the signer's device id is registered under another key",
        );

        let plan = run.lands(&KA2.list(2, &[USER_A]), &KA2.caller(&[KA2]));
        assert_eq!(plan.row.signer_device_id, DEVICE_A2);
        assert_eq!(
            plan.row.handover_floor, 1,
            "a recovery sets the floor to the stored chain's length"
        );
        assert_eq!(plan.row.handovers, stored.handovers);
    }

    // Still registered, but the open group's mark names it
    let marked = marked_group(&[DEVICE_A, DEVICE_A2], DEVICE_A);
    let plan = RuleRun {
        text_group: Some(&marked),
        ..put_over(&stored)
    }
    .lands(&KA2.list(2, &[USER_A]), &KA2.caller(&[KA, KA2]));
    assert!(plan.clear_signer_lost);
    assert_eq!(plan.row.handover_floor, 1);

    let other_mark = marked_group(&[DEVICE_A, DEVICE_A2], DEVICE_C);
    RuleRun {
        text_group: Some(&other_mark),
        ..put_over(&stored)
    }
    .refuses(
        &KA2.list(2, &[USER_A]),
        &KA2.caller(&[KA, KA2]),
        "a mark that names another device",
    );
}

/// The byte-identical retry of the stored list is answered before the rule,
/// whatever the caller's directory facts are, and whatever floor the row
/// carries (the floor is no part of the comparison). Control: run the rule
/// first.
#[test]
fn continuity_answers_the_byte_identical_retry_first() {
    let list = KA.list(1, &[USER_A]);
    let mut stored = stored_row(&list);
    stored.handovers = vec![KA2.handover(&KA)];
    stored.handover_floor = 1;
    for caller in [
        KA_REKEYED.caller(&[KA_REKEYED]),
        KA.caller(&[]),
        KC.caller(&[KA, KC]),
    ] {
        assert!(matches!(
            put_over(&stored).plan(&list, Some(&caller)),
            Ok(SeatListWriteDecision::Unchanged(_))
        ));
    }
}

/// The rule binds only the stored list's signer user: a list signed by
/// another user (a new owner after an ownership transfer) lands as before,
/// flag on and off, whatever the stored chain says. It sets the floor, so
/// the old owner's statement admits nobody afterwards. Control: bind every
/// caller.
#[test]
fn continuity_does_not_bind_a_new_owner() {
    let mut stored = stored_row(&KA.list(1, &[USER_A]));
    stored.handovers = vec![KA.handover(&KA2)];

    let mut body =
        SeatListBody::parse(&body_with(2, 1_790_812_800_000, &[USER_A, USER_B])).unwrap();
    body.signer_user_id = USER_B.to_string();
    body.signer_device_id = DEVICE_B.to_string();
    let body = body.build().unwrap();
    let list = SeatListSubmission {
        signature: sign_b64(MEMBER_SEED, &body),
        body,
        signer_device_id: DEVICE_B.to_string(),
        handover: None,
        authority: None,
    };
    let caller = SeatListCaller {
        device_key: identity_key_of(MEMBER_SEED),
        devices: vec![(DEVICE_B.to_string(), identity_key_of(MEMBER_SEED))],
    };

    for rule in [true, false] {
        let plan = RuleRun {
            rule,
            ..put_over(&stored)
        }
        .lands(&list, &caller);
        assert_eq!(plan.row.signer_user_id, USER_B);
        assert_eq!(plan.row.handover_floor, 1);
    }

    // Nothing of the rule holds for another user's device, even one that
    // names the stored signer's device id and key
    let continuity = signer_continuity(&stored, None, USER_B, DEVICE_A, &KA.caller(&[KA]));
    assert!(!continuity.stored_signer && !continuity.listed && !continuity.handover_target);
    assert!(!continuity.signer_lost && !continuity.admits_text_create());
}

/// On the wipe: the stored signer device (a), a listed device (b) and the
/// target of the last handover (c) land it; the recovery (d) never does,
/// though the same device lands a PUT. With the flag off the wipe lands as
/// before. Control: admit (d) for every kind.
#[test]
fn continuity_on_the_wipe_admits_a_b_and_c_but_never_the_recovery() {
    let b = TV4_BOUNDARY_MESSAGE_ID;
    let kept = || s4_lines(Some(b), SeatListPreHistory::Kept);
    let wiped = || s4_lines(Some(b), SeatListPreHistory::Wiped);
    let everyone = [KA, KA2, KC];

    let stored = stored_row(&KA.list_v2(1, kept(), None));
    let plan = wipe_over(&stored).lands(&KA.list_v2(2, wiped(), None), &KA.caller(&everyone));
    assert_eq!(plan.protected_history, Some(requested(b, at(1))));

    let mut moved = stored.clone();
    moved.handovers = vec![KA.handover(&KA2)];
    wipe_over(&moved).lands(&KA2.list_v2(2, wiped(), None), &KA2.caller(&everyone));

    let authority = authority_of(1, &KA, &[KA, KA2], None);
    let listed = stored_row(&KA.list_v2(1, kept(), Some(&authority)));
    wipe_over(&listed).lands(
        &KA2.list_v2(2, wiped(), Some(&authority)),
        &KA2.caller(&everyone),
    );

    // The signer is no longer registered: a recovery, which a wipe never is
    let gone = KA2.caller(&[KA2]);
    wipe_over(&stored).refuses(
        &KA2.list_v2(2, wiped(), None),
        &gone,
        "a recovery by the wipe",
    );
    put_over(&stored).lands(&KA2.list_v2(2, kept(), None), &gone);
    RuleRun {
        rule: false,
        ..wipe_over(&stored)
    }
    .lands(&KA2.list_v2(2, wiped(), None), &gone);
}

/// The closure of (d): while the stored authority lists a registered device
/// of the account other than the lost signer, under its registered key,
/// that device recovers through (b) and no unlisted device may. It opens
/// when that device is removed, is not closed by the listed id registered
/// under another key, and is never closed by the lost signer's own entry.
/// Controls: drop the closure; close on the id alone; count the signer.
#[test]
fn the_recovery_is_closed_while_another_listed_device_is_registered() {
    let first = authority_of(1, &KA, &[KA, KA2], None);
    let stored = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&first)));
    let run = put_over(&stored);
    // C recovers with an authority that lists only itself
    let recovery = authority_of(2, &KC, &[KC], Some(&first));
    let list = KC.list_v2(2, v2_lines(GROUP_SALT), Some(&recovery));

    run.refuses(
        &list,
        &KC.caller(&[KA2, KC]),
        "another listed device is registered",
    );
    run.lands(&list, &KC.caller(&[KC]));
    run.lands(&list, &KC.caller(&[KA2_REKEYED, KC]));
    // The listed device itself recovers
    run.lands(
        &KA2.list_v2(2, v2_lines(GROUP_SALT), Some(&first)),
        &KA2.caller(&[KA2, KC]),
    );

    // The only listed device is the lost signer: nothing closes it, whether
    // the signer is unregistered or registered and marked
    let only_signer = authority_of(1, &KA, &[KA], None);
    let stored = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&only_signer)));
    let recovery = authority_of(2, &KC, &[KC], Some(&only_signer));
    let list = KC.list_v2(2, v2_lines(GROUP_SALT), Some(&recovery));
    put_over(&stored).lands(&list, &KC.caller(&[KC]));
    let marked = marked_group(&[DEVICE_A, DEVICE_C], DEVICE_A);
    let plan = RuleRun {
        text_group: Some(&marked),
        ..put_over(&stored)
    }
    .lands(&list, &KC.caller(&[KA, KC]));
    assert!(plan.clear_signer_lost);
}

/// While the open group carries `signer_lost`: a v1 list from another
/// device over a stored v1 list clears it, flag on and off, and queues the
/// lost leaf; a v1 list from the lost device itself is still refused; a v2
/// list over the stored v1 list, and a v2 list over a v2 list, still need
/// the authority change that omits the lost device. Controls: clear for a
/// v2 list too; clear for the lost device.
#[test]
fn a_v1_list_from_another_device_clears_signer_lost_over_a_stored_v1_list() {
    let stored = stored_row(&KA.list(1, &[USER_A]));
    let group = marked_group(&[DEVICE_A, DEVICE_A2], DEVICE_A);
    let registered = [KA, KA2];

    for formats_v2 in [true, false] {
        for rule in [true, false] {
            let run = RuleRun {
                formats_v2,
                rule,
                text_group: Some(&group),
                ..put_over(&stored)
            };
            let plan = run.lands(&KA2.list(2, &[USER_A]), &KA2.caller(&registered));
            assert!(plan.clear_signer_lost);
            assert_eq!(
                plan.pending_device_removals,
                Some(vec![pending_device(USER_A, DEVICE_A, 1)])
            );

            let error = run
                .plan(&KA.list(2, &[USER_A]), Some(&KA.caller(&registered)))
                .unwrap_err();
            assert!(is_resecuring(&error), "the lost device itself: {error:?}");
        }
    }

    // The upgrade to v2 is not a v1 recovery
    let run = RuleRun {
        text_group: Some(&group),
        ..put_over(&stored)
    };
    let error = run
        .plan(
            &KA2.list_v2(2, v2_lines(GROUP_SALT), None),
            Some(&KA2.caller(&registered)),
        )
        .unwrap_err();
    assert!(is_resecuring(&error), "v2 over v1, no authority: {error:?}");
    let upgrade = authority_of(1, &KA2, &[KA2], None);
    assert!(
        run.lands(
            &KA2.list_v2(2, v2_lines(GROUP_SALT), Some(&upgrade)),
            &KA2.caller(&registered)
        )
        .clear_signer_lost
    );

    // v2 over v2 is unchanged
    let first = authority_of(1, &KA, &[KA, KA2], None);
    let stored = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&first)));
    let run = RuleRun {
        text_group: Some(&group),
        ..put_over(&stored)
    };
    let error = run
        .plan(
            &KA2.list_v2(2, v2_lines(GROUP_SALT), Some(&first)),
            Some(&KA2.caller(&registered)),
        )
        .unwrap_err();
    assert!(is_resecuring(&error), "v2, unchanged authority: {error:?}");
    let recovery = authority_of(2, &KA2, &[KA2], Some(&first));
    assert!(
        run.lands(
            &KA2.list_v2(2, v2_lines(GROUP_SALT), Some(&recovery)),
            &KA2.caller(&registered)
        )
        .clear_signer_lost
    );
}

/// The handover floor in the planner: a list that is neither the stored
/// signer's nor the handover target's sets it to the length of the stored
/// chain BEFORE its own statement is appended, so that statement stays
/// usable; the same holds for a caller that read no directory (by device id
/// alone) and with the flag off; every other write copies the stored floor.
/// Controls: set it after the append; drop the copy.
#[test]
fn the_handover_floor_is_set_before_the_append_and_copied_by_every_other_write() {
    // A handed over to A2, A2 published, A2 is lost: A recovers and hands
    // over to C in the same list
    let mut stored = stored_row(&KA2.list(3, &[USER_A]));
    stored.handovers = vec![KA.handover(&KA2)];
    let recovery = KA.moving_to(&KC, KA.list(4, &[USER_A]));

    for rule in [true, false] {
        let run = RuleRun {
            rule,
            ..put_over(&stored)
        };
        for caller in [Some(KA.caller(&[KA, KC])), None] {
            let row = applied(run.plan(&recovery, caller.as_ref()).unwrap()).row;
            assert_eq!(row.handover_floor, 1);
            assert_eq!(row.handovers.len(), 2);
            assert_eq!(
                handover_target_of(&row).map(|statement| statement.to_device_id),
                Some(DEVICE_C.to_string()),
                "the statement the list carried is above the floor"
            );
        }
    }

    // Every later write of the signer copies it, with or without the facts
    let mut recovered = stored_row(&KA.list(4, &[USER_A]));
    recovered.handovers = stored.handovers.clone();
    recovered.handover_floor = 1;
    assert_eq!(handover_target_of(&recovered), None);
    for rule in [true, false] {
        let run = RuleRun {
            rule,
            ..put_over(&recovered)
        };
        for caller in [Some(KA.caller(&[KA, KA2])), None] {
            let row = applied(run.plan(&KA.list(5, &[USER_A]), caller.as_ref()).unwrap()).row;
            assert_eq!(row.handover_floor, 1, "copied forward");
            assert_eq!(handover_target_of(&row), None);
        }
    }
    put_over(&recovered).refuses(
        &KA2.list(5, &[USER_A]),
        &KA2.caller(&[KA, KA2]),
        "the old target after the recovery",
    );

    // A list the rule admits through (c) while the signer is also lost sets
    // no floor: (c) is tried before (d)
    let mut moved = stored_row(&KA.list(2, &[USER_A]));
    moved.handovers = vec![KA.handover(&KA2)];
    assert_eq!(
        put_over(&moved)
            .lands(&KA2.list(3, &[USER_A]), &KA2.caller(&[KA2]))
            .row
            .handover_floor,
        0
    );
}

/// The floor is stored only when set (an older row reads as 0), is no part
/// of what a commit is bound to, and is never served. Controls: serialize a
/// zero; add it to the AD; map it in the bridge.
#[test]
fn the_handover_floor_is_stored_only_when_set_and_never_leaves_the_server() {
    let old: SeatList = s1_round_trip(SEAT_LIST_S1);
    assert_eq!(old.handover_floor, 0);

    let mut row = stored_row(&KA.moving_to(&KA2, KA.list(1, &[USER_A])));
    row.handovers = vec![KA.handover(&KA2)];
    assert!(serde_json::to_value(&row)
        .unwrap()
        .get("handover_floor")
        .is_none());
    assert!(!bson::to_document(&row)
        .unwrap()
        .contains_key("handover_floor"));
    let ad = row.commit_ad().unwrap();
    let ad_sha256 = row.commit_ad_sha256().unwrap();

    row.handover_floor = 1;
    assert_eq!(serde_json::to_value(&row).unwrap()["handover_floor"], 1);
    let document = bson::to_document(&row).unwrap();
    assert!(document.contains_key("handover_floor"));
    assert_eq!(bson::from_document::<SeatList>(document).unwrap(), row);
    assert_eq!(row.commit_ad().unwrap(), ad);
    assert_eq!(row.commit_ad_sha256().unwrap(), ad_sha256);

    let served = serde_json::to_value(revolt_models::v0::ChannelSeatListInfo::from(row.clone()))
        .unwrap();
    assert!(served.get("handover_floor").is_none());
    assert_eq!(served["handovers"].as_array().unwrap().len(), 1);
    assert!(!served.to_string().contains("floor"));
}

/// Text group creation under the rule, on the same facts as the list write:
/// the signer device only under the key that signed; another device only
/// while the signer is lost, and then a listed device, or an unlisted one
/// while no other listed device is registered. A handover target is no
/// creator. Controls: admit the signer id under any key; drop the closure.
#[test]
fn a_text_create_follows_the_signer_continuity_rule() {
    let create = |stored: &SeatList,
                  mark: Option<&MlsSignerLost>,
                  device: &KeyedDevice,
                  registered: &[KeyedDevice]| {
        signer_continuity(stored, mark, USER_A, device.id, &device.caller(registered))
            .admits_text_create()
    };
    let mark = lost(DEVICE_A, 0);

    let mut v1 = stored_row(&KA.list(1, &[USER_A]));
    v1.handovers = vec![KA.handover(&KA2)];
    assert!(create(&v1, None, &KA, &[KA]));
    assert!(!create(&v1, None, &KA_REKEYED, &[KA_REKEYED, KA2]));
    assert!(
        !create(&v1, None, &KA2, &[KA, KA2]),
        "a handover target while the signer is alive"
    );
    assert!(create(&v1, None, &KA2, &[KA2]));
    assert!(create(&v1, Some(&mark), &KA2, &[KA, KA2]));
    assert!(create(&v1, None, &KC, &[KC]));

    let authority = authority_of(1, &KA, &[KA, KA2], None);
    let v2 = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&authority)));
    assert!(create(&v2, None, &KA, &[KA, KA2, KC]));
    assert!(
        !create(&v2, None, &KA2, &[KA, KA2, KC]),
        "a listed device while the signer is alive"
    );
    assert!(create(&v2, None, &KA2, &[KA2, KC]));
    assert!(create(&v2, Some(&mark), &KA2, &[KA, KA2, KC]));
    assert!(
        !create(&v2, None, &KC, &[KA2, KC]),
        "an unlisted device while a listed one is registered"
    );
    assert!(create(&v2, None, &KC, &[KC]));
    assert!(create(&v2, None, &KC, &[KA2_REKEYED, KC]));
    assert!(!create(&v2, None, &KA2_REKEYED, &[KA, KA2_REKEYED]));
}

/// `TextGroupCreator::SignerDeviceKey`, pure: the signer device creates
/// only when the bound list verifies under the key the route named
/// (`NotOwner` otherwise); another device is refused as under
/// `SignerDevice`. Control: ignore the key.
#[test]
fn prepare_text_group_checks_the_signer_device_key_against_the_bound_list() {
    let list = stored_row(&KA.list(1, &[USER_A, USER_B]));
    let prepare = |creator: &MlsMemberDevice, generation: u32, key: String| {
        prepare_text_group(
            &text_group(0x01, creator, generation),
            &list,
            &TextGroupCreator::SignerDeviceKey { identity_key: key },
            None,
        )
    };
    let signer = device(USER_A, DEVICE_A);

    for generation in [0, 1] {
        let prepared = prepare(&signer, generation, KA.key()).unwrap();
        assert_eq!(prepared.created_by, signer);
        assert_eq!(prepared.kind, MlsGroupKind::Text);

        let error = prepare(&signer, generation, KA_REKEYED.key()).unwrap_err();
        assert!(is_not_owner(&error), "{error:?}");
    }
    let error = prepare(&device(USER_A, DEVICE_A2), 1, KA2.key()).unwrap_err();
    assert!(is_failed_validation(&error), "{error:?}");
    let error = prepare(&device(USER_B, DEVICE_B), 1, KA.key()).unwrap_err();
    assert!(is_failed_validation(&error), "{error:?}");
}

// --- the same rules through both drivers -------------------------------------

const RULE_ON: SeatListFlags = SeatListFlags {
    formats_v2: false,
    history_setting: false,
    recovery_signer_rule: true,
};
const RULE_OFF: SeatListFlags = SeatListFlags {
    formats_v2: false,
    history_setting: false,
    recovery_signer_rule: false,
};
const RULE_ON_FORMATS_V2: SeatListFlags = SeatListFlags {
    formats_v2: true,
    history_setting: false,
    recovery_signer_rule: true,
};

/// CHANNEL protected by a genesis `KA` signed (seats A and B, cap 10)
async fn protected_by_ka(db: &Database) {
    setup(db, 10).await;
    db.protect_channel(CHANNEL, &KA.list(1, BOTH), at(0))
        .await
        .unwrap();
}

/// The PUT of `list` as the route makes it for a request from `device`
/// while `registered` are the account's registered devices
async fn put_as(
    db: &Database,
    list: &SeatListSubmission,
    device: &KeyedDevice,
    registered: &[KeyedDevice],
) -> revolt_result::Result<SeatListWriteOutcome> {
    db.put_seat_list_as(
        CHANNEL,
        list,
        true,
        at(1),
        Some(SEAT_PUT_REASON),
        Some(&device.caller(registered)),
    )
    .await
}

async fn stored_list(db: &Database) -> SeatList {
    db.fetch_seat_list(CHANNEL).await.unwrap().unwrap()
}

async fn assert_put_is_not_owner(
    db: &Database,
    list: &SeatListSubmission,
    device: &KeyedDevice,
    registered: &[KeyedDevice],
    case: &str,
) {
    let before = stored_list(db).await;
    match put_as(db, list, device, registered).await {
        Err(error) => assert!(is_not_owner(&error), "{case}: {error:?}"),
        Ok(outcome) => panic!("{case}: expected NotOwner, got {outcome:?}"),
    }
    assert_eq!(stored_list(db).await, before, "{case}: nothing is written");
}

/// A moves the ownership key to A2: A's list (version 2) with the
/// statement, then A2's first list (version 3) with none
async fn move_key_to_a2(db: &Database) {
    let outcome = put_as(db, &KA.moving_to(&KA2, KA.list(2, BOTH)), &KA, &[KA, KA2])
        .await
        .unwrap();
    assert_eq!(outcome.list.handovers.len(), 1);
    assert_eq!(outcome.list.handover_floor, 0);

    let outcome = put_as(db, &KA2.list(3, BOTH), &KA2, &[KA, KA2])
        .await
        .unwrap();
    assert!(!outcome.unchanged);
    assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
    assert_eq!(outcome.list.handovers.len(), 1);
    assert_eq!(outcome.list.handover_floor, 0);
}

async fn moving_the_ownership_key_completes(db: &Database) {
    protected_by_ka(db).await;
    the_key_move_completes(db).await;
}

/// [`moving_the_ownership_key_completes`] on a channel that is already
/// protected
async fn the_key_move_completes(db: &Database) {
    move_key_to_a2(db).await;
    let stored = stored_list(db).await;
    assert_eq!(stored.version, 3);
    assert_eq!(stored.signer_device_id, DEVICE_A2);
    assert_eq!(stored.handover_floor, 0);
}

/// Moving the ownership key still completes: A's list with the statement,
/// then the target's first list with none, admitted as the target of the
/// last stored handover. Control: drop rule (c).
#[tokio::test]
async fn moving_the_ownership_key_still_completes_through_the_last_handover() {
    database_test!(|db| async move {
        with_flags(RULE_ON, moving_the_ownership_key_completes(&db)).await;
    });
}

/// The same with `recovery_signer_rule` off
#[tokio::test]
async fn moving_the_ownership_key_still_completes_with_the_signer_rule_off() {
    database_test!(|db| async move {
        with_flags(RULE_OFF, moving_the_ownership_key_completes(&db)).await;
    });
}

/// The same with `formats_v2` on, on a channel protected before the flag
/// was turned on (a genesis must be v2 once it is on), which stays v1
#[tokio::test]
async fn moving_the_ownership_key_still_completes_with_formats_v2_on() {
    database_test!(|db| async move {
        with_flags(RULE_ON, protected_by_ka(&db)).await;
        with_flags(RULE_ON_FORMATS_V2, the_key_move_completes(&db)).await;
    });
}

/// The target's first list is admitted through the handover after the old
/// signer's session ended, and it is not a recovery: no floor is set.
/// Only the target's id, or only its key, is refused. Controls: need the
/// old signer registered; try the recovery before the handover.
#[tokio::test]
async fn a_moved_key_completes_after_the_old_signer_is_no_longer_registered() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            protected_by_ka(&db).await;
            put_as(&db, &KA.moving_to(&KA2, KA.list(2, BOTH)), &KA, &[KA, KA2])
                .await
                .unwrap();

            // The signer is alive here, so nothing but the handover admits
            assert_put_is_not_owner(
                &db,
                &KA2_REKEYED.list(3, BOTH),
                &KA2_REKEYED,
                &[KA, KA2_REKEYED],
                "the target's id under another key",
            )
            .await;
            assert_put_is_not_owner(
                &db,
                &KC.list(3, BOTH),
                &KC,
                &[KA, KA2, KC],
                "another device than the target",
            )
            .await;

            let outcome = put_as(&db, &KA2.list(3, BOTH), &KA2, &[KA2])
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
            assert_eq!(
                outcome.list.handover_floor, 0,
                "admitted as the handover target, not as a recovery"
            );
        })
        .await;
    });
}

/// A handed over to A2 and A2 published (version 3); A2 is lost and A
/// recovers with version 4, which sets the floor to the chain's length
async fn recovered_after_a_move(db: &Database) {
    protected_by_ka(db).await;
    recovered_after_a_move_in(db).await;
}

/// [`recovered_after_a_move`] on a channel that is already protected
async fn recovered_after_a_move_in(db: &Database) {
    move_key_to_a2(db).await;
    let outcome = put_as(db, &KA.list(4, BOTH), &KA, &[KA]).await.unwrap();
    assert_eq!(outcome.list.signer_device_id, DEVICE_A);
    assert_eq!(outcome.list.handovers.len(), 1);
    assert_eq!(outcome.list.handover_floor, 1);
    assert_eq!(stored_list(db).await.handover_floor, 1);
}

/// After the recovery the old statement "A hands over to A2" is still in
/// the chain. A2 registers again and its list is refused; a new move from A
/// to C then appends a statement above the floor, and C is admitted while
/// A2 stays out.
async fn the_stale_statement_admits_nobody(db: &Database) {
    let everyone = [KA, KA2, KC];
    assert_put_is_not_owner(
        db,
        &KA2.list(5, BOTH),
        &KA2,
        &[KA, KA2],
        "the old target registers again",
    )
    .await;

    let outcome = put_as(db, &KA.moving_to(&KC, KA.list(5, BOTH)), &KA, &everyone)
        .await
        .unwrap();
    assert_eq!(outcome.list.handovers.len(), 2);
    assert_eq!(outcome.list.handover_floor, 1, "the signer's own list");

    assert_put_is_not_owner(
        db,
        &KA2.list(6, BOTH),
        &KA2,
        &everyone,
        "the old target after the new move",
    )
    .await;
    let outcome = put_as(db, &KC.list(6, BOTH), &KC, &everyone)
        .await
        .unwrap();
    assert_eq!(outcome.list.signer_device_id, DEVICE_C);
    assert_eq!(outcome.list.handover_floor, 1);
}

/// The stale note: A hands over to A2, A2 is lost, A recovers, then A2
/// registers again and its list is refused, while a new move from A to C
/// afterwards works. Controls: never set the floor; ignore it in (c).
#[tokio::test]
async fn the_stale_handover_no_longer_admits_its_target_after_a_recovery() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            recovered_after_a_move(&db).await;
            the_stale_statement_admits_nobody(&db).await;
        })
        .await;
    });
}

/// The same with `formats_v2` on, on a channel protected before the flag
/// was turned on, which stays v1
#[tokio::test]
async fn the_stale_handover_no_longer_admits_its_target_with_formats_v2_on() {
    database_test!(|db| async move {
        with_flags(RULE_ON, protected_by_ka(&db)).await;
        with_flags(RULE_ON_FORMATS_V2, async {
            recovered_after_a_move_in(&db).await;
            the_stale_statement_admits_nobody(&db).await;
        })
        .await;
    });
}

/// The floor is set whether or not the rule is on: a recovery that landed
/// with `recovery_signer_rule` off, and one that landed through the write
/// that reads no directory, still stop the old target once the rule is on.
/// Control: set the floor only with the flag on.
#[tokio::test]
async fn a_recovery_made_with_the_signer_rule_off_still_sets_the_floor() {
    database_test!(|db| async move {
        with_flags(RULE_OFF, recovered_after_a_move(&db)).await;
        with_flags(RULE_ON, the_stale_statement_admits_nobody(&db)).await;
    });
}

#[tokio::test]
async fn a_recovery_made_without_directory_facts_still_sets_the_floor() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            protected_by_ka(&db).await;
            move_key_to_a2(&db).await;
            let outcome = db
                .put_seat_list_unchecked(CHANNEL, &KA.list(4, BOTH), true, at(1), Some(SEAT_PUT_REASON))
                .await
                .unwrap();
            assert_eq!(outcome.list.handover_floor, 1);
            the_stale_statement_admits_nobody(&db).await;
        })
        .await;
    });
}

/// The floor is carried forward by every later write, so the old target is
/// STILL refused after the recovering device's next ordinary lists, with
/// and without directory facts. Control: build the next row with floor 0.
#[tokio::test]
async fn the_handover_floor_is_carried_by_the_next_ordinary_list() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            recovered_after_a_move(&db).await;

            let outcome = put_as(&db, &KA.list(5, BOTH), &KA, &[KA, KA2])
                .await
                .unwrap();
            assert_eq!(outcome.list.handover_floor, 1);
            assert_eq!(stored_list(&db).await.handover_floor, 1);
            assert_put_is_not_owner(
                &db,
                &KA2.list(6, BOTH),
                &KA2,
                &[KA, KA2],
                "after the signer's next ordinary list",
            )
            .await;

            db.put_seat_list_unchecked(CHANNEL, &KA.list(6, BOTH), true, at(1), Some(SEAT_PUT_REASON))
                .await
                .unwrap();
            let stored = stored_list(&db).await;
            assert_eq!(stored.handover_floor, 1);
            assert_eq!(stored.handovers.len(), 1);
            assert_put_is_not_owner(
                &db,
                &KA2.list(7, BOTH),
                &KA2,
                &[KA, KA2],
                "after a list written without directory facts",
            )
            .await;
        })
        .await;
    });
}

/// A floor-setting list that carries its own statement keeps that statement
/// usable: the floor is the chain's length BEFORE the append. Control: set
/// the floor after the append.
#[tokio::test]
async fn a_floor_setting_list_that_carries_its_own_statement_keeps_it_usable() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            protected_by_ka(&db).await;
            move_key_to_a2(&db).await;

            // A2 is lost: A recovers and hands over to C in the same list
            let outcome = put_as(&db, &KA.moving_to(&KC, KA.list(4, BOTH)), &KA, &[KA, KC])
                .await
                .unwrap();
            assert_eq!(outcome.list.handovers.len(), 2);
            assert_eq!(outcome.list.handover_floor, 1);

            let outcome = put_as(&db, &KC.list(5, BOTH), &KC, &[KA, KC])
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_C);
            assert_eq!(outcome.list.handover_floor, 1);
        })
        .await;
    });
}

/// A hands over to A2 and then to C before A2 publishes: only the LAST
/// statement counts, so C is admitted and A2 gets `NotOwner`, before and
/// after C's list. Control: admit the target of any statement.
#[tokio::test]
async fn a_second_move_before_the_first_target_publishes_admits_only_the_later_target() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let everyone = [KA, KA2, KC];
            protected_by_ka(&db).await;
            put_as(&db, &KA.moving_to(&KA2, KA.list(2, BOTH)), &KA, &everyone)
                .await
                .unwrap();
            let outcome = put_as(&db, &KA.moving_to(&KC, KA.list(3, BOTH)), &KA, &everyone)
                .await
                .unwrap();
            assert_eq!(outcome.list.handovers.len(), 2);
            assert_eq!(outcome.list.handover_floor, 0);

            assert_put_is_not_owner(
                &db,
                &KA2.list(4, BOTH),
                &KA2,
                &everyone,
                "the first target, before the later one published",
            )
            .await;
            let outcome = put_as(&db, &KC.list(4, BOTH), &KC, &everyone)
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_C);
            assert_put_is_not_owner(
                &db,
                &KA2.list(5, BOTH),
                &KA2,
                &everyone,
                "the first target, after the later one published",
            )
            .await;
        })
        .await;
    });
}

/// A write is decided on the row stored when it runs, not on what its
/// request read earlier: A2 was the handover target when its request read
/// the list, A then moved on to C, and A2's write, carrying the same
/// directory facts, is refused. The two writes run one after the other
/// here, on both drivers; the write racing INSIDE the other's transaction
/// is `the_signer_rule_is_decided_on_the_row_the_write_reads`. Control:
/// decide on a row the caller hands in.
#[tokio::test]
async fn a_handover_target_superseded_before_its_write_is_refused() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let everyone = [KA, KA2, KC];
            protected_by_ka(&db).await;
            put_as(&db, &KA.moving_to(&KA2, KA.list(2, BOTH)), &KA, &everyone)
                .await
                .unwrap();

            let seen = stored_list(&db).await;
            let facts = KA2.caller(&everyone);
            assert!(
                signer_continuity(&seen, None, USER_A, DEVICE_A2, &facts).handover_target,
                "on the row the request read, A2 is the handover target"
            );

            put_as(&db, &KA.moving_to(&KC, KA.list(3, BOTH)), &KA, &everyone)
                .await
                .unwrap();
            let before = stored_list(&db).await;

            let error = db
                .put_seat_list_as(
                    CHANNEL,
                    &KA2.list(4, BOTH),
                    true,
                    at(1),
                    Some(SEAT_PUT_REASON),
                    Some(&facts),
                )
                .await
                .unwrap_err();
            assert!(is_not_owner(&error), "{error:?}");
            assert_eq!(stored_list(&db).await, before);
        })
        .await;
    });
}

/// The direct write with no open Text group: with the signer no longer
/// registered another device of the owner lands the next list, and only
/// then. Control: need an open group for (d).
#[tokio::test]
async fn a_recovery_list_lands_with_no_open_text_group() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            protected_by_ka(&db).await;
            assert!(db
                .fetch_seat_list_snapshot(CHANNEL)
                .await
                .unwrap()
                .text_group
                .is_none());

            assert_put_is_not_owner(
                &db,
                &KA2.list(2, BOTH),
                &KA2,
                &[KA, KA2],
                "the signer is registered",
            )
            .await;
            let outcome = put_as(&db, &KA2.list(2, BOTH), &KA2, &[KA2])
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
            assert!(!outcome.signer_lost_cleared);
        })
        .await;
    });
}

/// The history wipe through the drivers: a recovery is never a wipe. The
/// stored signer is no longer registered; another device's wipe list is
/// `NotOwner` and writes nothing, and the signer's own wipe then lands.
/// Control: admit (d) for the wipe.
#[tokio::test]
async fn a_wipe_by_another_device_is_refused_while_the_signer_is_lost() {
    database_test!(|db| async move {
        with_flags(S4_ON, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &KA.list_v2(1, s4_lines(Some(b), SeatListPreHistory::Kept), None),
                at(0),
            )
            .await
            .unwrap();
            let stored = stored_list(&db).await;
            let history = protected_history_of(&db).await;

            let wipe = KA2.list_v2(2, s4_lines(Some(b), SeatListPreHistory::Wiped), None);
            let error = db
                .request_history_wipe_as(CHANNEL, &wipe, at(1), Some(&KA2.caller(&[KA2])))
                .await
                .unwrap_err();
            assert!(is_not_owner(&error), "{error:?}");
            assert_eq!(stored_list(&db).await, stored);
            assert_eq!(protected_history_of(&db).await, history);

            let own = KA.list_v2(2, s4_lines(Some(b), SeatListPreHistory::Wiped), None);
            let outcome = db
                .request_history_wipe_as(CHANNEL, &own, at(1), Some(&KA.caller(&[KA])))
                .await
                .unwrap();
            assert!(!outcome.unchanged);
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(1))));
        })
        .await;
    });
}

/// With `recovery_signer_rule` off the same wipe from another device lands,
/// as it did before the rule existed
#[tokio::test]
async fn a_wipe_by_another_device_lands_with_the_signer_rule_off() {
    database_test!(|db| async move {
        let flags = SeatListFlags {
            recovery_signer_rule: false,
            ..S4_ON
        };
        with_flags(flags, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &KA.list_v2(1, s4_lines(Some(b), SeatListPreHistory::Kept), None),
                at(0),
            )
            .await
            .unwrap();

            let wipe = KA2.list_v2(2, s4_lines(Some(b), SeatListPreHistory::Wiped), None);
            let outcome = db
                .request_history_wipe_as(CHANNEL, &wipe, at(1), Some(&KA2.caller(&[KA2])))
                .await
                .unwrap();
            assert!(!outcome.unchanged);
            assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
        })
        .await;
    });
}

// --- v1: the mark clears with the recovery list ------------------------------

/// CHANNEL protected by `KA`, with its generation-0 Text group (created by
/// A's first device) holding A, A2 and B, marked lost for A's first device;
/// returns the group id
async fn marked_channel(db: &Database) -> String {
    protected_by_ka(db).await;
    let group = text_group(0xcc, &device(USER_A, DEVICE_A), 0);
    db.create_text_mls_group(&group, None).await.unwrap();
    set_group_members(
        db,
        &group.id,
        vec![
            device(USER_A, DEVICE_A),
            device(USER_A, DEVICE_A2),
            device(USER_B, DEVICE_B),
        ],
    )
    .await;
    edit_group(db, &group.id, |group| {
        group.signer_lost = Some(lost(DEVICE_A, 0))
    })
    .await;
    group.id
}

async fn a_v1_recovery_list_clears_signer_lost(db: &Database) {
    marked_channel(db).await;
    a_v1_recovery_list_clears_the_mark(db).await;
}

/// [`a_v1_recovery_list_clears_signer_lost`] on a channel that is already
/// protected and marked ([`marked_channel`])
async fn a_v1_recovery_list_clears_the_mark(db: &Database) {
    let before = open_group(db, CHANNEL).await;

    // The lost device itself is still refused, and writes nothing
    let error = put_as(db, &KA.list(2, BOTH), &KA, &[KA, KA2])
        .await
        .unwrap_err();
    assert!(is_resecuring(&error), "{error:?}");
    assert_eq!(stored_list(db).await.version, 1);
    assert_eq!(open_group(db, CHANNEL).await, before);

    let outcome = put_as(db, &KA2.list(2, BOTH), &KA2, &[KA, KA2])
        .await
        .unwrap();
    assert!(outcome.signer_lost_cleared);
    assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
    let group = open_group(db, CHANNEL).await;
    assert_eq!(group.signer_lost, None);
    assert_eq!(
        group.pending_device_removals,
        vec![pending_device(USER_A, DEVICE_A, 1)]
    );
}

/// On a v1 channel a v1 list from another device of the owner clears
/// `signer_lost` in its own write and queues the lost leaf; the lost device
/// itself is still refused. Control: keep the authority change as the only
/// way to clear.
#[tokio::test]
async fn a_v1_recovery_list_clears_signer_lost_through_both_drivers() {
    database_test!(|db| async move {
        with_flags(RULE_ON, a_v1_recovery_list_clears_signer_lost(&db)).await;
    });
}

/// The same with `recovery_signer_rule` off
#[tokio::test]
async fn a_v1_recovery_list_clears_signer_lost_with_the_signer_rule_off() {
    database_test!(|db| async move {
        with_flags(RULE_OFF, a_v1_recovery_list_clears_signer_lost(&db)).await;
    });
}

/// The same with `formats_v2` on, on a channel protected before the flag
/// was turned on, which stays v1
#[tokio::test]
async fn a_v1_recovery_list_clears_signer_lost_with_formats_v2_on() {
    database_test!(|db| async move {
        with_flags(RULE_ON, marked_channel(&db)).await;
        with_flags(RULE_ON_FORMATS_V2, a_v1_recovery_list_clears_the_mark(&db)).await;
    });
}

// --- Text group creation -----------------------------------------------------

/// `TextGroupCreator::SignerDeviceKey` through both drivers: the signer
/// device creates only under the key the stored list verifies under; under
/// another key the create is `NotOwner` and writes nothing. Control: the
/// drivers treat it as `SignerDevice`.
#[tokio::test]
async fn a_text_create_by_the_signer_device_needs_the_key_that_signed_the_list() {
    database_test!(|db| async move {
        protected_by_ka(&db).await;
        let group = text_group(0xcc, &device(USER_A, DEVICE_A), 0);

        let error = db
            .create_text_mls_group_as(
                &group,
                None,
                &TextGroupCreator::SignerDeviceKey {
                    identity_key: KA_REKEYED.key(),
                },
            )
            .await
            .unwrap_err();
        assert!(is_not_owner(&error), "{error:?}");
        assert!(db
            .fetch_seat_list_snapshot(CHANNEL)
            .await
            .unwrap()
            .text_group
            .is_none());

        assert_eq!(
            db.create_text_mls_group_as(
                &group,
                None,
                &TextGroupCreator::SignerDeviceKey {
                    identity_key: KA.key(),
                },
            )
            .await
            .unwrap(),
            MlsGroupCreateOutcome::Created
        );

        let successor = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
        let error = db
            .create_text_mls_group_as(
                &successor,
                Some(&group.id),
                &TextGroupCreator::SignerDeviceKey {
                    identity_key: KA2.key(),
                },
            )
            .await
            .unwrap_err();
        assert!(is_failed_validation(&error), "{error:?}");
        assert_eq!(open_group(&db, CHANNEL).await.id, group.id);
    });
}

// --- the returning signer clears its own mark --------------------------------

/// Store the identity row of `device` of `user_id` under its key, in place
/// of any row at its id: what a key publication leaves in the directory
async fn register(db: &Database, user_id: &str, device: &KeyedDevice) {
    db.delete_e2ee_device(user_id, device.id).await.unwrap();
    db.insert_e2ee_identity(&E2EEIdentity {
        id: E2EEIdentity::composite_id(user_id, device.id),
        user_id: user_id.to_string(),
        device_id: device.id.to_string(),
        protocol_version: 1,
        ed25519_key: device.key(),
        curve25519_key: "curve25519".to_string(),
        signature: "signature".to_string(),
        fallback_key: E2EESignedKey {
            key_id: "fallback0".to_string(),
            key: "key".to_string(),
            signature: "signature".to_string(),
        },
        previous_fallback_key: None,
        created_at: at(0),
        last_seen_at: at(0),
        last_session_id: "session".to_string(),
        features: 0,
        features_signature: None,
    })
    .await
    .unwrap();
}

/// Remove the identity row of `device` of `user_id`, which must exist
async fn unregister(db: &Database, user_id: &str, device: &KeyedDevice) {
    assert!(db.delete_e2ee_device(user_id, device.id).await.unwrap());
}

/// The clear alone, for A's `device` and its key, whatever the directory
/// holds
async fn clear_only(db: &Database, device: &KeyedDevice) -> Vec<String> {
    db.clear_returned_signer_lost(USER_A, device.id, &device.key())
        .await
        .unwrap()
}

/// What a key publication by A's `device` does: its identity row is stored
/// under its key, then the clear runs
async fn clear_for(db: &Database, device: &KeyedDevice) -> Vec<String> {
    register(db, USER_A, device).await;
    clear_only(db, device).await
}

async fn the_returning_signer_clears_its_mark(db: &Database) {
    let group_id = marked_channel(db).await;
    let before = open_group(db, CHANNEL).await;

    assert_eq!(clear_for(db, &KA).await, vec![CHANNEL.to_string()]);
    let group = open_group(db, CHANNEL).await;
    assert_eq!(group.signer_lost, None);
    assert_eq!(
        MlsGroup {
            signer_lost: before.signer_lost.clone(),
            ..group
        },
        before,
        "nothing but the mark changed"
    );
    assert_eq!(stored_list(db).await.version, 1);

    // Idempotent: with no marked group nothing is written
    let counters = write_counters(db, &group_id).await;
    assert!(clear_for(db, &KA).await.is_empty());
    assert_eq!(write_counters(db, &group_id).await, counters);

    // The signer writes its next list again
    put_as(db, &KA.list(2, BOTH), &KA, &[KA, KA2]).await.unwrap();
}

/// The device that signed the channel's list signs back in: its own
/// `signer_lost` is cleared, the group is otherwise untouched, a repeat
/// writes nothing, and the signer's next list lands. Control: clear nothing.
#[tokio::test]
async fn the_returning_signer_clears_its_own_signer_lost() {
    database_test!(|db| async move {
        with_flags(RULE_ON, the_returning_signer_clears_its_mark(&db)).await;
    });
}

/// The same with `recovery_signer_rule` off: the clear reads no flag
#[tokio::test]
async fn the_returning_signer_clears_its_own_signer_lost_with_the_signer_rule_off() {
    database_test!(|db| async move {
        with_flags(RULE_OFF, the_returning_signer_clears_its_mark(&db)).await;
    });
}

/// Condition 1 failing alone: the mark names another device. Then the mark
/// names this one and the clear happens. Control: clear any mark.
#[tokio::test]
async fn the_returning_signer_clears_nothing_when_the_mark_names_another_device() {
    database_test!(|db| async move {
        let group_id = marked_channel(&db).await;
        edit_group(&db, &group_id, |group| {
            group.signer_lost = Some(lost(DEVICE_A2, 0))
        })
        .await;

        assert!(clear_for(&db, &KA).await.is_empty());
        // The device the mark names did not sign the stored list
        assert!(clear_for(&db, &KA2).await.is_empty());
        assert_eq!(
            open_group(&db, CHANNEL).await.signer_lost,
            Some(lost(DEVICE_A2, 0))
        );

        edit_group(&db, &group_id, |group| {
            group.signer_lost = Some(lost(DEVICE_A, 0))
        })
        .await;
        assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
    });
}

/// Condition 2 failing alone: the published key is not the key the stored
/// list verifies under (another device registered under the signer's id).
/// Then the right key clears. Control: match the device id alone.
#[tokio::test]
async fn the_returning_signer_clears_nothing_under_another_key() {
    database_test!(|db| async move {
        marked_channel(&db).await;

        assert!(clear_for(&db, &KA_REKEYED).await.is_empty());
        assert_eq!(
            open_group(&db, CHANNEL).await.signer_lost,
            Some(lost(DEVICE_A, 0))
        );

        assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
    });
}

/// Condition 3 failing alone: the device holds no leaf in the marked group.
/// Then it holds one and the clear happens. Control: drop the leaf check.
#[tokio::test]
async fn the_returning_signer_clears_nothing_without_a_leaf_in_the_marked_group() {
    database_test!(|db| async move {
        let group_id = marked_channel(&db).await;
        set_group_members(
            &db,
            &group_id,
            vec![device(USER_A, DEVICE_A2), device(USER_B, DEVICE_B)],
        )
        .await;

        assert!(clear_for(&db, &KA).await.is_empty());
        assert_eq!(
            open_group(&db, CHANNEL).await.signer_lost,
            Some(lost(DEVICE_A, 0))
        );

        set_group_members(
            &db,
            &group_id,
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;
        assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
    });
}

/// Condition 4 failing alone: the mark came from releasing the signer's own
/// seat, so the signer user holds no active seat. Then the seat is active
/// again and the clear happens. Control: drop the seat check.
#[tokio::test]
async fn the_returning_signer_clears_nothing_when_its_seat_was_released() {
    database_test!(|db| async move {
        protected_by_ka(&db).await;
        let group = text_group(0xcc, &device(USER_A, DEVICE_A), 0);
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(
            &db,
            &group.id,
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;
        assert!(db
            .release_channel_seat(CHANNEL, USER_A, at(0), SeatReleaseCause::AccessLost, at(1))
            .await
            .unwrap());
        assert_eq!(
            open_group(&db, CHANNEL).await.signer_lost,
            Some(lost(DEVICE_A, 1))
        );

        assert!(clear_for(&db, &KA).await.is_empty());
        assert_eq!(
            open_group(&db, CHANNEL).await.signer_lost,
            Some(lost(DEVICE_A, 1))
        );

        edit_seat(&db, CHANNEL, USER_A, |seat| {
            seat.released_at = None;
            seat.cooldown_until = None;
            seat.release_cause = None;
        })
        .await;
        assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
    });
}

/// Every channel the device signs is covered by one call, and no other:
/// two channels it signed are cleared, a third whose list another device
/// signed keeps its mark, and a user with no seat clears nothing. Control:
/// stop after the first channel.
#[tokio::test]
async fn the_returning_signer_clears_every_channel_it_signs_and_no_other() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let channels: Vec<String> = (1..=3).map(race_channel).collect();
        for (index, channel_id) in channels.iter().enumerate() {
            protectable_in(&db, channel_id, SERVER, 10).await;
            let signer = if index == 2 { KA2 } else { KA };
            db.protect_channel(channel_id, &signer.list_in(channel_id, 1, &[USER_A]), at(0))
                .await
                .unwrap();
            let mut group = text_group(0xa0 + index as u8, &device(USER_A, signer.id), 0);
            group.channel_id = channel_id.clone();
            db.create_text_mls_group(&group, None).await.unwrap();
            set_group_members(
                &db,
                &group.id,
                vec![device(USER_A, DEVICE_A), device(USER_A, DEVICE_A2)],
            )
            .await;
            edit_group(&db, &group.id, |group| {
                group.signer_lost = Some(lost(DEVICE_A, 0))
            })
            .await;
        }

        register(&db, USER_C, &KC).await;
        assert!(db
            .clear_returned_signer_lost(USER_C, DEVICE_C, &KC.key())
            .await
            .unwrap()
            .is_empty());

        assert_eq!(clear_for(&db, &KA).await, channels[..2].to_vec());
        assert_eq!(open_group(&db, &channels[0]).await.signer_lost, None);
        assert_eq!(open_group(&db, &channels[1]).await.signer_lost, None);
        assert_eq!(
            open_group(&db, &channels[2]).await.signer_lost,
            Some(lost(DEVICE_A, 0))
        );
        assert!(clear_for(&db, &KA).await.is_empty());
    });
}

/// A recovery another device started is left to finish: its replacement
/// group does not hold the returning signer, so the mark stays there, and
/// that device's recovery list then lands and clears it. Control: clear
/// without the leaf.
#[tokio::test]
async fn the_returning_signer_leaves_a_recovery_in_progress_to_finish() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let first = marked_channel(&db).await;
            let successor = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
            db.create_text_mls_group_as(
                &successor,
                Some(&first),
                &TextGroupCreator::SignerUserRecovery {
                    lost_device_id: DEVICE_A.to_string(),
                },
            )
            .await
            .unwrap();

            assert!(clear_for(&db, &KA).await.is_empty());
            let group = open_group(&db, CHANNEL).await;
            assert_eq!(group.id, successor.id);
            assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 0)));

            let outcome = put_as(&db, &KA2.list(2, BOTH), &KA2, &[KA, KA2])
                .await
                .unwrap();
            assert!(outcome.signer_lost_cleared);
            assert_eq!(open_group(&db, CHANNEL).await.signer_lost, None);
        })
        .await;
    });
}

/// A recovery another device started and left: the returning signer creates
/// its own replacement group, the mark is carried into it, and its next
/// publication clears it. The other device holds no place in that group, so
/// its write is refused before and after the clear. Control: clear at the
/// create.
#[tokio::test]
async fn the_returning_signer_takes_over_a_recovery_another_device_left() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let first = marked_channel(&db).await;
            let abandoned = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
            db.create_text_mls_group_as(
                &abandoned,
                Some(&first),
                &TextGroupCreator::SignerUserRecovery {
                    lost_device_id: DEVICE_A.to_string(),
                },
            )
            .await
            .unwrap();
            assert!(clear_for(&db, &KA).await.is_empty());

            let own = text_group(0xee, &device(USER_A, DEVICE_A), 2);
            assert_eq!(
                db.create_text_mls_group_as(
                    &own,
                    Some(&abandoned.id),
                    &TextGroupCreator::SignerDeviceKey {
                        identity_key: KA.key(),
                    },
                )
                .await
                .unwrap(),
                MlsGroupCreateOutcome::Created
            );
            let group = open_group(&db, CHANNEL).await;
            assert_eq!(group.id, own.id);
            assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 0)));

            assert_refused_exactly(
                put_as(&db, &KA2.list(2, BOTH), &KA2, &[KA, KA2]).await,
                NO_LEAF_REFUSAL,
                "the other device, before the clear",
            );

            assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
            assert_eq!(open_group(&db, CHANNEL).await.signer_lost, None);

            assert_refused_exactly(
                put_as(&db, &KA2.list(2, BOTH), &KA2, &[KA, KA2]).await,
                NO_LEAF_REFUSAL,
                "the other device, after the clear",
            );
            assert_eq!(stored_list(&db).await.version, 1);

            put_as(&db, &KA.list(2, BOTH), &KA, &[KA, KA2])
                .await
                .unwrap();
        })
        .await;
    });
}

// --- rule (d) is for another device id ----------------------------------------

/// Rule (d) is for ANOTHER device than the stored signer's. A device
/// registered under the signer's id with another key, while the open
/// group's mark names that id, fails (a) and gets nothing from (d): the
/// answer is `NotOwner`, for the list write and for the group create. The
/// signer device under its own key passes the rule and is then refused as
/// the lost device (`ProtectedChannelResecuring`), as before; so is the
/// re-keyed one with the flag off. Control: drop the device id from (d).
#[test]
fn continuity_d_gives_nothing_to_the_signer_device_id_under_another_key() {
    let stored = stored_row(&KA.list(1, &[USER_A]));
    let marked = marked_group(&[DEVICE_A, DEVICE_A2], DEVICE_A);
    let run = RuleRun {
        text_group: Some(&marked),
        ..put_over(&stored)
    };
    let rekeyed = KA_REKEYED.caller(&[KA_REKEYED, KA2]);

    let continuity = signer_continuity(
        &stored,
        marked.signer_lost.as_ref(),
        USER_A,
        DEVICE_A,
        &rekeyed,
    );
    assert!(continuity.signer_lost, "the mark names the stored signer");
    assert!(!continuity.other_device);
    assert!(!continuity.stored_signer && !continuity.recovery_closed);
    assert!(!continuity.admits_write(SeatListWriteKind::Put));
    assert!(!continuity.admits_write(SeatListWriteKind::Wipe));
    assert!(!continuity.admits_text_create());

    // Another device of the account is the one (d) is for
    let other = signer_continuity(
        &stored,
        marked.signer_lost.as_ref(),
        USER_A,
        DEVICE_A2,
        &KA2.caller(&[KA_REKEYED, KA2]),
    );
    assert!(other.other_device && other.signer_lost);
    assert!(other.admits_write(SeatListWriteKind::Put));
    assert!(other.admits_text_create());

    for formats_v2 in [true, false] {
        RuleRun { formats_v2, ..run }.refuses(
            &KA_REKEYED.list(2, &[USER_A]),
            &rekeyed,
            "the signer's device id under another key, named by the mark",
        );
    }

    let error = run
        .plan(&KA.list(2, &[USER_A]), Some(&KA.caller(&[KA, KA2])))
        .unwrap_err();
    assert!(is_resecuring(&error), "the lost device itself: {error:?}");
    let error = RuleRun { rule: false, ..run }
        .plan(&KA_REKEYED.list(2, &[USER_A]), Some(&rekeyed))
        .unwrap_err();
    assert!(is_resecuring(&error), "with the flag off: {error:?}");
}

/// The same through both drivers: the exact answer is `NotOwner` and
/// nothing is written; with `recovery_signer_rule` off the list is refused
/// as the lost device's, as it was before the rule.
#[tokio::test]
async fn the_marked_signer_device_id_under_another_key_is_not_owner() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            marked_channel(&db).await;
            let before = open_group(&db, CHANNEL).await;
            assert_put_is_not_owner(
                &db,
                &KA_REKEYED.list(2, BOTH),
                &KA_REKEYED,
                &[KA_REKEYED, KA2],
                "the signer's device id under another key, named by the mark",
            )
            .await;
            assert_eq!(open_group(&db, CHANNEL).await, before);
        })
        .await;
        with_flags(RULE_OFF, async {
            let error = put_as(
                &db,
                &KA_REKEYED.list(2, BOTH),
                &KA_REKEYED,
                &[KA_REKEYED, KA2],
            )
            .await
            .unwrap_err();
            assert!(is_resecuring(&error), "{error:?}");
            assert_eq!(stored_list(&db).await.version, 1);
        })
        .await;
    });
}

// --- the handover is tried before the recovery, through the drivers ------------

/// Moving the ownership key still completes while the old signer is lost,
/// here both named by the open group's mark and no longer registered: the
/// target's first list is admitted as the handover target, which is tried
/// BEFORE the recovery, so it sets no floor; on a v1 channel it clears the
/// mark as any list from another device does. Control: try the recovery
/// before the handover.
#[tokio::test]
async fn moving_the_ownership_key_still_completes_while_the_old_signer_is_lost() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            protected_by_ka(&db).await;
            let group = text_group(0xcc, &device(USER_A, DEVICE_A), 0);
            db.create_text_mls_group(&group, None).await.unwrap();
            set_group_members(
                &db,
                &group.id,
                vec![
                    device(USER_A, DEVICE_A),
                    device(USER_A, DEVICE_A2),
                    device(USER_B, DEVICE_B),
                ],
            )
            .await;
            put_as(&db, &KA.moving_to(&KA2, KA.list(2, BOTH)), &KA, &[KA, KA2])
                .await
                .unwrap();
            edit_group(&db, &group.id, |group| {
                group.signer_lost = Some(lost(DEVICE_A, 0))
            })
            .await;

            let outcome = put_as(&db, &KA2.list(3, BOTH), &KA2, &[KA2]).await.unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
            assert_eq!(outcome.list.handovers.len(), 1);
            assert_eq!(
                outcome.list.handover_floor, 0,
                "admitted as the handover target, not as a recovery"
            );
            assert!(outcome.signer_lost_cleared);
            assert_eq!(stored_list(&db).await.handover_floor, 0);
            assert_eq!(open_group(&db, CHANNEL).await.signer_lost, None);
        })
        .await;
    });
}

// --- a new owner after an ownership transfer -----------------------------------

/// B's device with a real identity key: the new owner's
const KB: KeyedDevice = KeyedDevice {
    id: DEVICE_B,
    seed: MEMBER_SEED,
};

/// A v1 list of CHANNEL (seats A and B) signed by `user_id`'s `device`
fn list_of_user(user_id: &str, device: &KeyedDevice, version: i64) -> SeatListSubmission {
    let mut body = SeatListBody::parse(&body_with(version, 1_790_812_800_000, BOTH)).unwrap();
    body.signer_user_id = user_id.to_string();
    body.signer_device_id = device.id.to_string();
    device.signed(body.build().unwrap())
}

/// A handed over to A2 (the statement is stored, A2 has not published),
/// the server then changes hands by the raw owner write, and the new owner
/// B writes the channel's next list and the one after it
async fn a_new_owner_writes_the_next_lists(db: &Database) {
    protected_by_ka(db).await;
    put_as(db, &KA.moving_to(&KA2, KA.list(2, BOTH)), &KA, &[KA, KA2])
        .await
        .unwrap();
    transfer_owner(db, SERVER, USER_B).await;

    let outcome = put_as(db, &list_of_user(USER_B, &KB, 3), &KB, &[KB])
        .await
        .unwrap();
    assert!(!outcome.unchanged);
    assert_eq!(outcome.list.signer_user_id, USER_B);
    assert_eq!(outcome.list.signer_device_id, DEVICE_B);
    assert_eq!(outcome.list.handovers.len(), 1);
    assert_eq!(
        outcome.list.handover_floor, 1,
        "the old owner's statement is at the floor"
    );

    let outcome = put_as(db, &list_of_user(USER_B, &KB, 4), &KB, &[KB])
        .await
        .unwrap();
    assert_eq!(outcome.list.version, 4);
    assert_eq!(outcome.list.handover_floor, 1);
}

/// The rule binds only the stored list's signer user: a new owner's first
/// list after an ownership transfer lands as it did before the rule,
/// through both drivers, though the new owner is no device of the stored
/// signer, is listed nowhere and is named by no statement. From its own
/// list on the rule binds the new owner: another of its devices is refused
/// while its signer device is registered. Control: bind every caller.
#[tokio::test]
async fn a_new_owner_after_a_transfer_writes_the_next_list_as_before() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            a_new_owner_writes_the_next_lists(&db).await;
            assert_put_is_not_owner(
                &db,
                &list_of_user(USER_B, &KC, 5),
                &KC,
                &[KB, KC],
                "another device of the new owner while its signer is registered",
            )
            .await;
        })
        .await;
    });
}

/// The same with `recovery_signer_rule` off
#[tokio::test]
async fn a_new_owner_after_a_transfer_writes_the_next_list_with_the_signer_rule_off() {
    database_test!(|db| async move {
        with_flags(RULE_OFF, a_new_owner_writes_the_next_lists(&db)).await;
    });
}

// --- the stale statement after a recovery that writes an authority -------------

/// The stale note on a v2 channel that had no authority, where the recovery
/// writes one (authority version 1, naming only the recovering device): A
/// hands over to A2 and A2 publishes; A2 is lost and A recovers with the
/// list that carries the new authority, which sets the floor; A2 registers
/// again and its list is refused. A then lists C in the authority, C's list
/// lands as a listed device, and A2 stays out. Controls: never set the
/// floor and read the chain under an authority; admit an unlisted device
/// while the signer is registered.
#[tokio::test]
async fn the_stale_handover_stays_out_after_a_recovery_that_writes_an_authority() {
    database_test!(|db| async move {
        with_flags(RULE_ON_FORMATS_V2, async {
            let lines = || v2_lines(GROUP_SALT);
            let everyone = [KA, KA2, KC];
            setup(&db, 10).await;
            db.protect_channel(CHANNEL, &KA.list_v2(1, lines(), None), at(0))
                .await
                .unwrap();
            put_as(
                &db,
                &KA.moving_to(&KA2, KA.list_v2(2, lines(), None)),
                &KA,
                &[KA, KA2],
            )
            .await
            .unwrap();
            let outcome = put_as(&db, &KA2.list_v2(3, lines(), None), &KA2, &[KA, KA2])
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
            assert_eq!(outcome.list.handovers.len(), 1);
            assert_eq!(outcome.list.handover_floor, 0);

            // A2 is lost: A recovers, and its list writes the first authority
            let first = authority_of(1, &KA, &[KA], None);
            let outcome = put_as(&db, &KA.list_v2(4, lines(), Some(&first)), &KA, &[KA])
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_A);
            assert_eq!(outcome.list.authority, Some(first.clone()));
            assert_eq!(outcome.list.handovers.len(), 1);
            assert_eq!(outcome.list.handover_floor, 1);

            assert_put_is_not_owner(
                &db,
                &KA2.list_v2(5, lines(), Some(&first)),
                &KA2,
                &[KA, KA2],
                "the old target registers again",
            )
            .await;

            // A lists C; C then writes as a listed device
            let second = authority_of(2, &KA, &[KA, KC], Some(&first));
            let outcome = put_as(&db, &KA.list_v2(5, lines(), Some(&second)), &KA, &everyone)
                .await
                .unwrap();
            assert_eq!(outcome.list.handover_floor, 1, "the signer's own list");
            let outcome = put_as(&db, &KC.list_v2(6, lines(), Some(&second)), &KC, &everyone)
                .await
                .unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_C);
            assert_eq!(outcome.list.handover_floor, 1);

            assert_put_is_not_owner(
                &db,
                &KA2.list_v2(7, lines(), Some(&second)),
                &KA2,
                &everyone,
                "the old target after the authority listed another device",
            )
            .await;
        })
        .await;
    });
}

// --- a recovery create is decided again inside its transaction -----------------

/// `TextGroupCreator::SignerUserRecoveryAs`, pure: the recovery create is
/// decided again on the list and the superseded group handed in. It lands
/// while that group's mark names the stored signer, or the signer is not
/// registered; it is `NotOwner` once the mark is gone with the signer
/// registered, when the mark names another device, when the superseded
/// group is closed or absent, and for an unlisted device while the stored
/// authority lists another registered one. The older checks still answer
/// first, and plain `SignerUserRecovery` is not decided again. Control: skip
/// the second decision.
#[test]
fn prepare_text_group_decides_a_recovery_create_on_the_superseded_mark() {
    let list = stored_row(&KA.list(1, &[USER_A, USER_B]));
    let marked = marked_group(&[DEVICE_A, DEVICE_A2], DEVICE_A);
    let mut unmarked = marked.clone();
    unmarked.signer_lost = None;
    let mut closed = marked.clone();
    closed.open = false;
    let other_mark = marked_group(&[DEVICE_A, DEVICE_A2], DEVICE_C);

    let prepare = |list: &SeatList,
                   superseded: Option<&MlsGroup>,
                   creator: &KeyedDevice,
                   registered: &[KeyedDevice]| {
        prepare_text_group(
            &text_group(0x01, &device(USER_A, creator.id), 1),
            list,
            &TextGroupCreator::SignerUserRecoveryAs {
                lost_device_id: DEVICE_A.to_string(),
                caller: creator.caller(registered),
            },
            superseded,
        )
    };
    let refused = |result: revolt_result::Result<MlsGroup>, case: &str| match result {
        Err(error) => assert!(is_not_owner(&error), "{case}: {error:?}"),
        Ok(_) => panic!("{case}: expected NotOwner"),
    };

    let prepared = prepare(&list, Some(&marked), &KA2, &[KA, KA2]).unwrap();
    assert_eq!(prepared.created_by, device(USER_A, DEVICE_A2));
    assert_eq!(prepared.kind, MlsGroupKind::Text);
    prepare(&list, Some(&unmarked), &KA2, &[KA2]).unwrap();
    prepare(&list, None, &KA2, &[KA2]).unwrap();

    refused(
        prepare(&list, Some(&unmarked), &KA2, &[KA, KA2]),
        "the mark is gone and the signer is registered",
    );
    refused(
        prepare(&list, Some(&other_mark), &KA2, &[KA, KA2]),
        "the mark names another device",
    );
    refused(
        prepare(&list, Some(&closed), &KA2, &[KA, KA2]),
        "the superseded group is closed",
    );
    refused(
        prepare(&list, None, &KA2, &[KA, KA2]),
        "no superseded group",
    );

    let authority = authority_of(1, &KA, &[KA, KA2], None);
    let listed = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&authority)));
    prepare(&listed, Some(&marked), &KA2, &[KA, KA2, KC]).unwrap();
    refused(
        prepare(&listed, Some(&marked), &KC, &[KA, KA2, KC]),
        "an unlisted device while a listed one is registered",
    );
    prepare(&listed, Some(&marked), &KC, &[KA, KC]).unwrap();

    // The older checks answer first
    let error = prepare(&list, Some(&marked), &KA, &[KA, KA2]).unwrap_err();
    assert!(is_failed_validation(&error), "the lost device: {error:?}");
    let moved = stored_row(&KA2.list(2, &[USER_A, USER_B]));
    let error = prepare(&moved, Some(&marked), &KC, &[KC]).unwrap_err();
    assert!(is_failed_validation(&error), "another signer: {error:?}");

    // Plain `SignerUserRecovery` carries no facts and is not decided again
    prepare_text_group(
        &text_group(0x01, &device(USER_A, DEVICE_A2), 1),
        &list,
        &TextGroupCreator::SignerUserRecovery {
            lost_device_id: DEVICE_A.to_string(),
        },
        Some(&unmarked),
    )
    .unwrap();
}

/// The directory facts a recovery create carries were read while the mark
/// stood (the signer registered, lost by its mark). The signer then signed
/// back in and cleared the mark before the create's transaction: the
/// create is `NotOwner` on both drivers and the open group stays open.
/// Control: decide the create on the route's reads alone.
#[tokio::test]
async fn an_unlisted_device_cannot_create_the_successor_after_the_signer_came_back() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let first = marked_channel(&db).await;
            register(&db, USER_A, &KA).await;
            register(&db, USER_A, &KA2).await;
            let creator = TextGroupCreator::SignerUserRecoveryAs {
                lost_device_id: DEVICE_A.to_string(),
                caller: KA2.caller(&[KA, KA2]),
            };

            assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
            let before = open_group(&db, CHANNEL).await;

            let successor = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
            let error = db
                .create_text_mls_group_as(&successor, Some(&first), &creator)
                .await
                .unwrap_err();
            assert!(is_not_owner(&error), "{error:?}");
            let group = open_group(&db, CHANNEL).await;
            assert_eq!(group.id, first);
            assert_eq!(group, before, "nothing is written");
        })
        .await;
    });
}

/// The same create while the mark still stands lands on both drivers and
/// carries the mark into the successor.
#[tokio::test]
async fn a_recovery_create_lands_while_the_superseded_group_is_still_marked() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let first = marked_channel(&db).await;
            // Both devices are registered: the signer is lost by its mark
            register(&db, USER_A, &KA).await;
            register(&db, USER_A, &KA2).await;
            let successor = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
            assert_eq!(
                db.create_text_mls_group_as(
                    &successor,
                    Some(&first),
                    &TextGroupCreator::SignerUserRecoveryAs {
                        lost_device_id: DEVICE_A.to_string(),
                        caller: KA2.caller(&[KA, KA2]),
                    },
                )
                .await
                .unwrap(),
                MlsGroupCreateOutcome::Created
            );
            let group = open_group(&db, CHANNEL).await;
            assert_eq!(group.id, successor.id);
            assert_eq!(group.signer_lost, Some(lost(DEVICE_A, 0)));
        })
        .await;
    });
}

/// A clear that fails writes nothing and leaves the mark for the next
/// publication, which clears it. MONGODB only: the failure is a seat row of
/// the user whose `channel_id` cannot be read, which Reference cannot hold,
/// so under REFERENCE this test asserts nothing. Control: answer an
/// unreadable row with an empty result.
#[tokio::test]
async fn a_failed_clear_leaves_the_mark_for_the_next_publication() {
    database_test!(|db| async move {
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            marked_channel(&db).await;
            let before = open_group(&db, CHANNEL).await;
            let seats = mongo.col::<bson::Document>("channel_seats");
            seats
                .insert_one(doc! { "_id": "unreadable", "user_id": USER_A, "channel_id": 5_i32 })
                .await
                .unwrap();

            let error = db
                .clear_returned_signer_lost(USER_A, DEVICE_A, &KA.key())
                .await
                .unwrap_err();
            assert!(
                matches!(error.error_type, ErrorType::DatabaseError { .. }),
                "{error:?}"
            );
            assert_eq!(open_group(&db, CHANNEL).await, before);

            seats
                .delete_one(doc! { "_id": "unreadable" })
                .await
                .unwrap();
            assert_eq!(clear_for(&db, &KA).await, vec![CHANNEL.to_string()]);
            assert_eq!(open_group(&db, CHANNEL).await.signer_lost, None);
        }
    });
}

// --- the stored row is read inside the write's transaction ---------------------

/// What the Mongo seat-list write runs once an attempt has read the stored
/// row (test-only, see `run_seat_list_read_hook`), one per channel id, so
/// tests that set one for different channels never replace or clear each
/// other's
static SEAT_LIST_READ_HOOK: std::sync::Mutex<Vec<(String, TextCreateHook)>> =
    std::sync::Mutex::new(Vec::new());

/// Set (`Some`) or clear (`None`) the read hook of `channel_id`
fn set_seat_list_read_hook(channel_id: &str, hook: Option<TextCreateHook>) {
    let mut hooks = SEAT_LIST_READ_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    hooks.retain(|(id, _)| id != channel_id);
    if let Some(hook) = hook {
        hooks.push((channel_id.to_string(), hook));
    }
}

/// Called by the Mongo seat-list write (`ops/mongodb.rs`, `#[cfg(test)]`
/// only) inside every transaction attempt, once the attempt has read the
/// stored row and before it decides and writes
pub(super) async fn run_seat_list_read_hook(channel_id: &str) {
    let hook = SEAT_LIST_READ_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(id, _)| id == channel_id)
        .map(|(_, hook)| hook.clone());
    if let Some(hook) = hook {
        hook().await;
    }
}

/// The rule is decided on the row read INSIDE the write's transaction.
/// MONGODB only (under REFERENCE the write holds every lock it needs at
/// once, so nothing can change the row under it, and this test asserts
/// nothing there). A2 is the handover target on the stored row. Its write's
/// first attempt reads that row; the hook then raises the row's floor from
/// outside the transaction, as a recovery landing in between would; the
/// attempt, which admitted A2 on what it read, cannot write the row it
/// read and is retried; the retry reads the changed row and answers
/// `NotOwner`. Control: decide the rule once, before the transaction, and
/// A2's list lands.
#[tokio::test]
async fn the_signer_rule_is_decided_on_the_row_the_write_reads() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        with_flags(RULE_ON, async {
            let everyone = [KA, KA2, KC];
            let channel_id = race_channel(9_901);
            server_ready(&db).await;
            protectable_in(&db, &channel_id, SERVER, 10).await;
            db.protect_channel(&channel_id, &KA.list_in(&channel_id, 1, BOTH), at(0))
                .await
                .unwrap();
            let mut moving = KA.list_in(&channel_id, 2, BOTH);
            moving.handover = Some(KA.handover_in(&channel_id, &KA2));
            db.put_seat_list_as(
                &channel_id,
                &moving,
                true,
                at(1),
                Some(SEAT_PUT_REASON),
                Some(&KA.caller(&everyone)),
            )
            .await
            .unwrap();

            let seen = db.fetch_seat_list(&channel_id).await.unwrap().unwrap();
            let facts = KA2.caller(&everyone);
            assert!(
                signer_continuity(&seen, None, USER_A, DEVICE_A2, &facts).handover_target,
                "on the stored row, A2 is the handover target"
            );

            let fired = std::sync::Arc::new(AtomicI64::new(0));
            let hook: TextCreateHook = {
                let (mongo, channel_id, fired) = (mongo.clone(), channel_id.clone(), fired.clone());
                std::sync::Arc::new(move || {
                    let (mongo, channel_id, fired) =
                        (mongo.clone(), channel_id.clone(), fired.clone());
                    Box::pin(async move {
                        if fired.fetch_add(1, SeqCst) == 0 {
                            let result = mongo
                                .col::<bson::Document>("channel_seat_lists")
                                .update_one(
                                    doc! { "_id": &channel_id },
                                    doc! { "$set": { "handover_floor": 1_i64 } },
                                )
                                .await
                                .unwrap();
                            assert_eq!(result.modified_count, 1);
                        }
                    })
                })
            };
            set_seat_list_read_hook(&channel_id, Some(hook));
            let result = db
                .put_seat_list_as(
                    &channel_id,
                    &KA2.list_in(&channel_id, 3, BOTH),
                    true,
                    at(1),
                    Some(SEAT_PUT_REASON),
                    Some(&facts),
                )
                .await;
            set_seat_list_read_hook(&channel_id, None);

            let fired = fired.load(SeqCst);
            assert!(
                fired >= 2,
                "the attempt that read the row before the change was not retried \
                 ({fired} attempts): the test proves nothing"
            );
            match result {
                Err(error) => assert!(is_not_owner(&error), "{error:?}"),
                Ok(outcome) => panic!(
                    "the write landed on a row read before the change ({fired} attempts): \
                     {outcome:?}"
                ),
            }
            let stored = db.fetch_seat_list(&channel_id).await.unwrap().unwrap();
            assert_eq!(stored.version, 2);
            assert_eq!(stored.signer_device_id, DEVICE_A);
            assert_eq!(stored.handover_floor, 1);
        })
        .await;
    });
}

// --- the clear and the recovery create read the directory themselves -----------

/// The clear is for a device that is registered under the key it published,
/// read in the clear's own transaction: with no identity row, with a row at
/// the device id under another key, and after the row was removed again
/// (a session that ended while its publication was still running), nothing
/// is cleared. With the row in place the mark clears; a removal after that
/// marks the signer lost again. Control: clear without the registration
/// check.
#[tokio::test]
async fn the_returning_signer_clears_nothing_unless_it_is_still_registered() {
    database_test!(|db| async move {
        marked_channel(&db).await;
        let marked = Some(lost(DEVICE_A, 0));

        assert!(clear_only(&db, &KA).await.is_empty(), "never registered");
        assert_eq!(open_group(&db, CHANNEL).await.signer_lost, marked);

        register(&db, USER_A, &KA_REKEYED).await;
        assert!(
            clear_only(&db, &KA).await.is_empty(),
            "registered under another key"
        );
        assert_eq!(open_group(&db, CHANNEL).await.signer_lost, marked);

        register(&db, USER_A, &KA).await;
        unregister(&db, USER_A, &KA).await;
        assert!(clear_only(&db, &KA).await.is_empty(), "removed again");
        assert_eq!(open_group(&db, CHANNEL).await.signer_lost, marked);

        register(&db, USER_A, &KA).await;
        assert_eq!(clear_only(&db, &KA).await, vec![CHANNEL.to_string()]);
        assert_eq!(open_group(&db, CHANNEL).await.signer_lost, None);

        // A removal that lands after the clear: its marking step follows
        // the delete and sets the mark again
        unregister(&db, USER_A, &KA).await;
        assert_eq!(
            db.add_pending_device_removal(USER_A, DEVICE_A, at(2))
                .await
                .unwrap(),
            vec![CHANNEL.to_string()]
        );
        assert_eq!(
            open_group(&db, CHANNEL).await.signer_lost,
            Some(lost(DEVICE_A, 2))
        );
    });
}

/// What the Mongo sign-in clear runs once an attempt has claimed its
/// groups (its snapshot is fixed) and before it checks the device's
/// registration (test-only, see `run_returned_signer_hook`), one per
/// channel id
static RETURNED_SIGNER_HOOK: std::sync::Mutex<Vec<(String, TextCreateHook)>> =
    std::sync::Mutex::new(Vec::new());

/// Set (`Some`) or clear (`None`) the clear hook of `channel_id`
fn set_returned_signer_hook(channel_id: &str, hook: Option<TextCreateHook>) {
    let mut hooks = RETURNED_SIGNER_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    hooks.retain(|(id, _)| id != channel_id);
    if let Some(hook) = hook {
        hooks.push((channel_id.to_string(), hook));
    }
}

/// Called by the Mongo sign-in clear (`ops/mongodb.rs`, `#[cfg(test)]`
/// only) inside every transaction attempt, for the channels the attempt
/// was handed
pub(super) async fn run_returned_signer_hook(channel_ids: &[String]) {
    let hooks: Vec<TextCreateHook> = RETURNED_SIGNER_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|(id, _)| channel_ids.contains(id))
        .map(|(_, hook)| hook.clone())
        .collect();
    for hook in hooks {
        hook().await;
    }
}

/// A removal that races the clear. MONGODB only (under REFERENCE the clear
/// holds the identity lock from its check to its write, so nothing can
/// remove the row in between, and this test asserts nothing there). The
/// clear's first attempt fixes its snapshot with the device registered; the
/// hook then deletes the identity row from outside the transaction, as a
/// session ending in between would. The attempt cannot write the row it
/// saw and is retried; the retry finds no row and clears nothing, so the
/// mark the removal relies on is still there. Control: check the
/// registration with a read instead of a write, and the first attempt
/// clears the mark of a device that is gone.
#[tokio::test]
async fn a_removal_racing_the_clear_never_ends_with_the_mark_cleared() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        let channel_id = race_channel(9_902);
        server_ready(&db).await;
        protectable_in(&db, &channel_id, SERVER, 10).await;
        db.protect_channel(&channel_id, &KA.list_in(&channel_id, 1, BOTH), at(0))
            .await
            .unwrap();
        let mut group = text_group(0xce, &device(USER_A, DEVICE_A), 0);
        group.channel_id = channel_id.clone();
        db.create_text_mls_group(&group, None).await.unwrap();
        set_group_members(
            &db,
            &group.id,
            vec![device(USER_A, DEVICE_A), device(USER_B, DEVICE_B)],
        )
        .await;
        edit_group(&db, &group.id, |group| {
            group.signer_lost = Some(lost(DEVICE_A, 0))
        })
        .await;
        register(&db, USER_A, &KA).await;

        let fired = std::sync::Arc::new(AtomicI64::new(0));
        let hook: TextCreateHook = {
            let (mongo, fired) = (mongo.clone(), fired.clone());
            std::sync::Arc::new(move || {
                let (mongo, fired) = (mongo.clone(), fired.clone());
                Box::pin(async move {
                    if fired.fetch_add(1, SeqCst) == 0 {
                        let result = mongo
                            .col::<bson::Document>("e2ee_identity")
                            .delete_one(doc! {
                                "_id": E2EEIdentity::composite_id(USER_A, DEVICE_A)
                            })
                            .await
                            .unwrap();
                        assert_eq!(result.deleted_count, 1);
                    }
                })
            })
        };
        set_returned_signer_hook(&channel_id, Some(hook));
        let result = db
            .clear_returned_signer_lost(USER_A, DEVICE_A, &KA.key())
            .await;
        set_returned_signer_hook(&channel_id, None);

        let fired = fired.load(SeqCst);
        assert_eq!(
            open_group(&db, &channel_id).await.signer_lost,
            Some(lost(DEVICE_A, 0)),
            "the mark of a removed device was cleared ({fired} attempts)"
        );
        assert_eq!(result.unwrap(), Vec::<String>::new());
        assert!(
            fired >= 2,
            "the attempt that saw the row before the removal was not retried \
             ({fired} attempts): the test proves nothing"
        );
    });
}

/// A recovery create is decided on the creating user's devices as the
/// create itself reads them, on both drivers, never on the list the route
/// carried. The signer is lost by absence alone (no mark). The route read
/// the directory while it was gone and it registered again before the
/// create: `NotOwner`, nothing written. The other way round (the route
/// still saw the signer, which is gone at the create) the create lands.
/// Control: decide the create on the route's device list.
#[tokio::test]
async fn a_recovery_create_is_decided_on_the_devices_registered_at_the_create() {
    database_test!(|db| async move {
        with_flags(RULE_ON, async {
            let first = marked_channel(&db).await;
            edit_group(&db, &first, |group| group.signer_lost = None).await;
            register(&db, USER_A, &KA2).await;
            let successor = text_group(0xdd, &device(USER_A, DEVICE_A2), 1);
            let recovery = |registered: &[KeyedDevice]| TextGroupCreator::SignerUserRecoveryAs {
                lost_device_id: DEVICE_A.to_string(),
                caller: KA2.caller(registered),
            };

            register(&db, USER_A, &KA).await;
            let before = open_group(&db, CHANNEL).await;
            let error = match db
                .create_text_mls_group_as(&successor, Some(&first), &recovery(&[KA2]))
                .await
            {
                Err(error) => error,
                Ok(outcome) => panic!(
                    "the create was decided on the device list the route carried: {outcome:?}"
                ),
            };
            assert!(is_not_owner(&error), "{error:?}");
            assert_eq!(open_group(&db, CHANNEL).await, before, "nothing is written");

            unregister(&db, USER_A, &KA).await;
            assert_eq!(
                db.create_text_mls_group_as(&successor, Some(&first), &recovery(&[KA, KA2]))
                    .await
                    .unwrap(),
                MlsGroupCreateOutcome::Created
            );
            assert_eq!(open_group(&db, CHANNEL).await.id, successor.id);
        })
        .await;
    });
}

// --- no shipping code skips the rule -------------------------------------------

/// The two seat-list writes that hand the driver no directory facts
/// (`put_seat_list_unchecked`, `request_history_wipe_unchecked`) skip the
/// signer continuity rule, so nothing that ships may use them. Across the
/// workspace their names appear only in test code (a file that is a test
/// module from its first line, or an inline `#[cfg(test)]` module) and at
/// their definitions, which are compiled into no production build. The
/// forms that take the facts are called, outside test code, by the two
/// routes and by those definitions alone: a new caller is added to this
/// list on purpose, and must hand over what it read from the directory.
#[test]
fn no_shipping_code_writes_a_seat_list_without_the_directory_facts() {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("readable directory") {
            let path = entry.expect("directory entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_string();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    rust_sources(&path, out);
                }
            } else if name.ends_with(".rs") {
                out.push(path);
            }
        }
    }

    /// Whether byte `at` of `text` lies in an inline test module: one opens
    /// before it under `#[cfg(test)]`, and no line that is `}` alone (the
    /// end of a top-level item) comes in between
    fn in_test_module(text: &str, at: usize) -> bool {
        let before = &text[..at];
        [
            "#[cfg(test)]\nmod ",
            "#[cfg(test)]\npub mod ",
            "#[cfg(test)]\npub(crate) mod ",
            "#[cfg(test)]\npub(super) mod ",
        ]
        .iter()
        .filter_map(|open| before.rfind(open))
        .max()
        .is_some_and(|open| !before[open..].contains("\n}\n"))
    }

    /// How often `needle` occurs in `text` outside an inline test module
    fn shipping_count(text: &str, needle: &str) -> usize {
        text.match_indices(needle)
            .filter(|(at, _)| !in_test_module(text, *at))
            .count()
    }

    const UNCHECKED: [&str; 2] = ["put_seat_list_unchecked", "request_history_wipe_unchecked"];
    const CHECKED: [&str; 2] = [".put_seat_list_as(", ".request_history_wipe_as("];
    const OPS: &str = "core/database/src/models/protected_channels/ops.rs";
    // Test code from the first line: the file, the file that declares it as
    // a module, and that declaration
    const TEST_FILES: [(&str, &str, &str); 3] = [
        (
            "core/database/src/models/protected_channels/tests.rs",
            "core/database/src/models/protected_channels/mod.rs",
            "#[cfg(test)]\nmod tests;",
        ),
        (
            "core/database/src/models/mls/tests.rs",
            "core/database/src/models/mls/mod.rs",
            "#[cfg(test)]\nmod tests;",
        ),
        (
            "delta/src/util/test.rs",
            "delta/src/util/mod.rs",
            "#[cfg(test)]\npub mod test;",
        ),
    ];

    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_sources(&crates_dir, &mut files);
    assert!(
        files.len() > 300,
        "suspiciously small workspace scan ({} files)",
        files.len()
    );
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for path in &files {
        let rel = path
            .strip_prefix(&crates_dir)
            .expect("scanned under crates/")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(path)
            .expect("readable source")
            .replace("\r\n", "\n");
        texts.insert(rel, text);
    }

    for (file, module, declaration) in TEST_FILES {
        assert!(texts.contains_key(file), "the scan did not reach {file}");
        let module_text = texts
            .get(module)
            .unwrap_or_else(|| panic!("the scan did not reach {module}"));
        assert!(
            module_text.contains(declaration),
            "{module} no longer declares {file} as test code"
        );
    }

    // The definitions: spelled once each, behind the test-only gate
    let ops = texts
        .get(OPS)
        .unwrap_or_else(|| panic!("the scan did not reach {OPS}"));
    for name in UNCHECKED {
        assert_eq!(
            ops.matches(name).count(),
            1,
            "{name} is spelled once in {OPS}: at its definition"
        );
        let gated = format!("#[cfg(any(test, feature = \"test-teardown\"))]\n    async fn {name}(");
        assert!(
            ops.contains(&gated),
            "{name} must stay out of every production build"
        );
    }

    let mut unchecked_in_shipping = Vec::new();
    let mut checked_callers: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (rel, text) in &texts {
        if TEST_FILES.iter().any(|(file, _, _)| *file == rel.as_str()) {
            continue;
        }
        if rel != OPS && UNCHECKED.iter().any(|name| shipping_count(text, name) > 0) {
            unchecked_in_shipping.push(rel.clone());
        }
        let counts: Vec<usize> = CHECKED
            .iter()
            .map(|call| shipping_count(text, call))
            .collect();
        if counts.iter().any(|count| *count > 0) {
            checked_callers.insert(rel.clone(), counts);
        }
    }

    assert!(
        unchecked_in_shipping.is_empty(),
        "shipping code names a seat-list write that skips the signer rule: \
         {unchecked_in_shipping:?}"
    );
    let expected: BTreeMap<String, Vec<usize>> = [
        (OPS, vec![1, 1]),
        ("delta/src/routes/channels/seats_put.rs", vec![1, 0]),
        ("delta/src/routes/channels/history_wipe.rs", vec![0, 1]),
    ]
    .into_iter()
    .map(|(file, counts)| (file.to_string(), counts))
    .collect();
    assert_eq!(
        checked_callers, expected,
        "the callers of the seat-list writes outside test code (put, wipe)"
    );
}

/// The two test-only writes above are compiled in by the `test-teardown`
/// feature (and by `cfg(test)`), so that feature must reach no production
/// build. Across the workspace manifests it is named in exactly two kinds
/// of place: its definition, and `[dev-dependencies]` tables, which no
/// non-test build resolves. Named anywhere else (a `[dependencies]` table,
/// a default feature list, another feature that turns it on) it would put
/// those writes into a shipped binary, and this fails.
#[test]
fn no_production_build_turns_on_the_test_only_seat_list_writes() {
    use std::path::{Path, PathBuf};

    const FEATURE: &str = "test-teardown";
    const DEFINED_IN: &str = "crates/core/database/Cargo.toml";

    fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("readable directory") {
            let path = entry.expect("directory entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_string();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    manifests(&path, out);
                }
            } else if name == "Cargo.toml" {
                out.push(path);
            }
        }
    }

    /// Whether `table` (a TOML table header) holds dev-dependencies only
    fn is_dev_table(table: &str) -> bool {
        table == "[dev-dependencies]"
            || table.starts_with("[dev-dependencies.")
            || (table.starts_with("[target.")
                && (table.ends_with(".dev-dependencies]") || table.contains(".dev-dependencies.")))
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = vec![root.join("Cargo.toml")];
    manifests(&root.join("crates"), &mut files);
    assert!(
        files.len() > 10,
        "suspiciously small manifest scan ({} files)",
        files.len()
    );

    let mut definitions = 0;
    let mut dev_uses = 0;
    let mut elsewhere = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .expect("scanned under the workspace root")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(path).expect("readable manifest");
        let mut table = String::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            // A table header, with or without a comment after it
            let header = line.split('#').next().unwrap_or_default().trim();
            if header.starts_with('[') && header.ends_with(']') {
                table = header.to_string();
            }
            if !line.contains(FEATURE) {
                continue;
            }
            if is_dev_table(&table) {
                dev_uses += 1;
            } else if rel == DEFINED_IN
                && table == "[features]"
                && line.starts_with("test-teardown = [")
            {
                definitions += 1;
            } else {
                elsewhere.push(format!("{rel}:{} {table} {line}", index + 1));
            }
        }
    }

    assert_eq!(
        elsewhere,
        Vec::<String>::new(),
        "{FEATURE} is named outside its definition and the dev-dependencies"
    );
    assert_eq!(definitions, 1, "{FEATURE} is defined once, in {DEFINED_IN}");
    assert!(
        dev_uses >= 1,
        "no dev-dependency turns {FEATURE} on: the scan reads the wrong files"
    );
}

// ---------------------------------------------------------------------------
// Channels of a Protected server
// ---------------------------------------------------------------------------

use crate::models::prot::test_rows::{protect_server, scope_entitlement};

async fn active_seat_ids(db: &Database) -> Vec<String> {
    db.fetch_channel_seats(CHANNEL)
        .await
        .unwrap()
        .into_iter()
        .filter(|seat| seat.is_active())
        .map(|seat| seat.user_id)
        .collect()
}

/// Without an active grant of its Protected server a channel's list seats
/// nobody new, whatever else it changes: the answer is `InvalidOperation`,
/// never `SeatCapReached`. Lists that only remove people and identical
/// retries land. (With a grant, `server_protection/tests.rs`.) Control: drop
/// the `server_scope` test on the claims (the list with C in B's place
/// lands; the one adding C is `SeatCapReached`).
#[tokio::test]
async fn a_server_entitlement_adds_no_seat_but_every_other_list_lands() {
    database_test!(|db| async move {
        setup(&db, 2).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        scope_entitlement(&db, CHANNEL).await;
        let before = (
            db.fetch_seat_list(CHANNEL).await.unwrap(),
            db.fetch_channel_seats(CHANNEL).await.unwrap(),
        );

        for allow_claims in [true, false] {
            for seats in [&[USER_A, USER_B, USER_C][..], &[USER_A, USER_C][..]] {
                let error = db
                    .put_seat_list_unchecked(
                        CHANNEL,
                        &submit(2, seats),
                        allow_claims,
                        at(1),
                        Some(SEAT_PUT_REASON),
                    )
                    .await
                    .unwrap_err();
                assert!(is_invalid_operation(&error), "{seats:?}: {error:?}");
            }
        }
        assert_eq!(
            (
                db.fetch_seat_list(CHANNEL).await.unwrap(),
                db.fetch_channel_seats(CHANNEL).await.unwrap(),
            ),
            before
        );

        // B is removed; the retry of that list changes nothing
        let removal = submit(2, &[USER_A]);
        let outcome = db
            .put_seat_list_unchecked(CHANNEL, &removal, true, at(1), Some(SEAT_PUT_REASON))
            .await
            .unwrap();
        assert_eq!(outcome.released, vec![USER_B]);
        let retry = db
            .put_seat_list_unchecked(CHANNEL, &removal, true, at(1), None)
            .await
            .unwrap();
        assert!(retry.unchanged);
        assert_eq!(active_seat_ids(&db).await, vec![USER_A]);

        // B was seated before, and is still an addition
        let error = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(3, &[USER_A, USER_B]),
                true,
                at(2),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        assert_eq!(active_seat_ids(&db).await, vec![USER_A]);
    });
}

/// The signer's own released seat comes back with the next list, as in any
/// channel: the stored list names them, so nobody is added, and the owner can
/// still remove people. Control: refuse every claim (the owner is locked
/// out).
#[tokio::test]
async fn the_signers_own_seat_comes_back_in_a_protected_server() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        db.protect_channel(CHANNEL, &submit(1, &[USER_A, USER_B]), at(0))
            .await
            .unwrap();
        scope_entitlement(&db, CHANNEL).await;
        db.release_channel_seats_for_user(USER_A, Some(SERVER), at(1))
            .await
            .unwrap();
        assert_eq!(active_seat_ids(&db).await, vec![USER_B]);

        let outcome = db
            .put_seat_list_unchecked(
                CHANNEL,
                &submit(2, &[USER_A]),
                true,
                at(1),
                Some(SEAT_PUT_REASON),
            )
            .await
            .unwrap();
        assert_eq!(outcome.claimed, vec![USER_A]);
        assert_eq!(outcome.released, vec![USER_B]);
    });
}

/// A genesis list seats its owner, so a channel of a Protected server is not
/// protected on its own. Control: drop the `server_scope` test on the claims.
#[tokio::test]
async fn a_server_entitlement_protects_no_single_channel() {
    database_test!(|db| async move {
        setup(&db, 10).await;
        scope_entitlement(&db, CHANNEL).await;
        let error = db
            .protect_channel(CHANNEL, &submit(1, &[USER_A]), at(0))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        assert!(!db.fetch_channel(CHANNEL).await.unwrap().is_protected());
        assert!(db.fetch_seat_list(CHANNEL).await.unwrap().is_none());
        assert!(db.fetch_channel_seats(CHANNEL).await.unwrap().is_empty());
    });
}

/// With `recovery_signer_rule` off, a channel of a Protected server still
/// takes a list only from (a) the stored signer, (b) a listed device or (d)
/// another device once the signer is lost and no listed one is left; an
/// ordinary channel takes any device's. Control: read only the flag.
#[test]
fn a_server_entitlement_always_follows_the_signer_rule() {
    let v1 = stored_row(&KA.list(1, &[USER_A]));
    let list = KA2.list(2, &[USER_A]);
    let everyone = [KA, KA2, KC];
    let ordinary = RuleRun {
        rule: false,
        ..put_over(&v1)
    };
    let scoped = RuleRun {
        server_scope: true,
        ..ordinary
    };
    ordinary.lands(&list, &KA2.caller(&everyone));
    scoped.refuses(&list, &KA2.caller(&everyone), "the signer is registered");
    scoped.lands(&KA.list(2, &[USER_A]), &KA.caller(&everyone));
    scoped.lands(&list, &KA2.caller(&[KA2, KC]));

    let authority = authority_of(1, &KA, &[KA, KA2], None);
    let v2 = stored_row(&KA.list_v2(1, v2_lines(GROUP_SALT), Some(&authority)));
    let ordinary = RuleRun {
        rule: false,
        ..put_over(&v2)
    };
    let scoped = RuleRun {
        server_scope: true,
        ..ordinary
    };
    let unlisted = KC.list_v2(2, v2_lines(GROUP_SALT), Some(&authority));
    ordinary.lands(&unlisted, &KC.caller(&[KA2, KC]));
    scoped.refuses(
        &unlisted,
        &KC.caller(&[KA2, KC]),
        "the signer is lost and a listed device is left",
    );
    scoped.lands(&unlisted, &KC.caller(&[KC]));
    scoped.lands(
        &KA2.list_v2(2, v2_lines(GROUP_SALT), Some(&authority)),
        &KA2.caller(&everyone),
    );
}

/// The same rule through both drivers, with the flag off: another device's
/// list is `NotOwner` while the signer is registered and lands once it is
/// gone. Control: the driver hands the planner no entitlement.
#[tokio::test]
async fn a_protected_server_list_needs_the_signer_with_the_rule_off() {
    database_test!(|db| async move {
        with_flags(RULE_OFF, async {
            protected_by_ka(&db).await;
            scope_entitlement(&db, CHANNEL).await;
            assert_put_is_not_owner(
                &db,
                &KA2.list(2, BOTH),
                &KA2,
                &[KA, KA2],
                "the signer is registered",
            )
            .await;
            put_as(&db, &KA.list(2, BOTH), &KA, &[KA, KA2])
                .await
                .unwrap();
            let outcome = put_as(&db, &KA2.list(3, BOTH), &KA2, &[KA2]).await.unwrap();
            assert_eq!(outcome.list.signer_device_id, DEVICE_A2);
        })
        .await;
    });
}

/// And for the history wipe, which is never a recovery: with the flag off
/// another device's wipe is `NotOwner` and writes nothing, and the signer's
/// own lands. Control: the wipe hands the planner no entitlement.
#[tokio::test]
async fn a_protected_server_wipe_needs_the_signer_with_the_rule_off() {
    database_test!(|db| async move {
        let flags = SeatListFlags {
            recovery_signer_rule: false,
            ..S4_ON
        };
        with_flags(flags, async {
            let ids = busy_setup(&db, &[-1_000]).await;
            let b = &ids[0];
            db.protect_channel(
                CHANNEL,
                &KA.list_v2(1, s4_lines(Some(b), SeatListPreHistory::Kept), None),
                at(0),
            )
            .await
            .unwrap();
            scope_entitlement(&db, CHANNEL).await;
            let before = (stored_list(&db).await, protected_history_of(&db).await);

            let wipe = KA2.list_v2(2, s4_lines(Some(b), SeatListPreHistory::Wiped), None);
            let error = db
                .request_history_wipe_as(CHANNEL, &wipe, at(1), Some(&KA2.caller(&[KA2])))
                .await
                .unwrap_err();
            assert!(is_not_owner(&error), "{error:?}");
            assert_eq!(
                (stored_list(&db).await, protected_history_of(&db).await),
                before
            );

            let own = KA.list_v2(2, s4_lines(Some(b), SeatListPreHistory::Wiped), None);
            db.request_history_wipe_as(CHANNEL, &own, at(1), Some(&KA.caller(&[KA])))
                .await
                .unwrap();
            assert_eq!(protected_history_of(&db).await, Some(requested(b, at(1))));
        })
        .await;
    });
}

/// `SERVER` as a Protected server with a grant, and a channel its owner has
/// reserved the id of and not created yet
async fn reserved_channel(db: &Database) -> Channel {
    server_ready(db).await;
    protect_server(db, SERVER).await;
    db.upsert_server_grant(SERVER, 5, 4, "admin", at(0))
        .await
        .unwrap();
    let reservation = db.reserve_channel(SERVER, USER_A, at(0)).await.unwrap();
    let mut channel = text_channel(None);
    if let Channel::TextChannel { id, .. } = &mut channel {
        *id = reservation.id;
    }
    channel
}

/// A list of `channel_id` for its server's four devices, signed by the
/// owner's first one; v2 when it has `lines`
fn server_channel_list(
    channel_id: &str,
    version: i64,
    seats: &[&str],
    lines: Option<SeatListV2Lines>,
    authority: Option<&SignedAuthority>,
) -> SeatListSubmission {
    SeatListSubmission {
        body: SeatListBody {
            channel_id: channel_id.to_string(),
            version,
            device_cap: 4,
            issued_at: AT0_MS,
            signer_user_id: USER_A.to_string(),
            signer_device_id: DEVICE_A.to_string(),
            seats: seats.iter().map(|seat| seat.to_string()).collect(),
            v2: lines,
        }
        .build()
        .unwrap(),
        signature: signature(version),
        signer_device_id: DEVICE_A.to_string(),
        handover: None,
        authority: authority.cloned(),
    }
}

/// That nothing of a channel whose create was refused is there
async fn assert_nothing_created(db: &Database, channel_id: &str) {
    assert!(db.fetch_channel(channel_id).await.is_err());
    assert_eq!(db.fetch_seat_list(channel_id).await.unwrap(), None);
    assert_eq!(db.fetch_channel_seats(channel_id).await.unwrap(), vec![]);
    let entitlement = db.fetch_channel_entitlement(channel_id).await.unwrap();
    assert_eq!(entitlement, None);
    assert_eq!(db.fetch_server_slots(SERVER).await.unwrap(), vec![]);
}

/// A channel of a Protected server is created with the first list a current
/// app sends: a v2 one that names the owner's devices, while `formats_v2` is
/// on. The next list builds on it. Both drivers read the flag themselves.
/// Controls: a create that plans with `formats_v2` off refuses it; one that
/// plans with it always on takes it before its time; a list stored without
/// its authority fails the comparison.
#[tokio::test]
async fn a_channel_is_created_with_a_v2_list_and_the_owners_devices() {
    database_test!(|db| async move {
        let on = SeatListFlags {
            formats_v2: true,
            history_setting: false,
            recovery_signer_rule: false,
        };
        let off = SeatListFlags {
            formats_v2: false,
            ..on
        };
        let channel = reserved_channel(&db).await;
        let id = channel.id().to_string();
        let authority = signed_authority(&ChannelAuthorityBody {
            channel_id: id.clone(),
            ..test_authority(1, DEVICE_A, None)
        });
        let lines = Some(lines_naming(&authority));
        let two = [USER_A, USER_B];
        let first = server_channel_list(&id, 1, &two, lines.clone(), Some(&authority));

        // Each format only while the flag says so
        let v1 = server_channel_list(&id, 1, &two, None, None);
        for (flags, list, reason) in [
            (off, &first, "a v2 genesis list needs formats_v2"),
            (on, &v1, "a genesis list must be v2 while formats_v2 is on"),
        ] {
            let create = db.create_protected_channel(&channel, list, None, at(0));
            assert_refused_exactly(with_flags(flags, create).await, reason, "create");
            assert_nothing_created(&db, &id).await;
        }

        let create = db.create_protected_channel(&channel, &first, None, at(0));
        let outcome = with_flags(on, create).await.unwrap();
        assert_eq!(outcome.claimed, vec![USER_A, USER_B]);
        assert!(db.fetch_channel(&id).await.unwrap().is_protected());
        let stored = db.fetch_seat_list(&id).await.unwrap().unwrap();
        assert!(stored.is_v2());
        assert_eq!(stored.body, first.body);
        assert_eq!(stored.authority.as_ref(), Some(&authority));

        // The same bytes again, as after a lost answer
        let create = db.create_protected_channel(&channel, &first, None, at(0));
        assert!(with_flags(on, create).await.unwrap().unchanged);

        let three = [USER_A, USER_B, USER_C];
        let next = server_channel_list(&id, 2, &three, lines, Some(&authority));
        let put = db.put_seat_list_unchecked(&id, &next, true, at(0), Some(SEAT_PUT_REASON));
        assert_eq!(with_flags(on, put).await.unwrap().claimed, vec![USER_C]);
        let slots = db.fetch_server_slots(SERVER).await.unwrap();
        assert_eq!(slots.len(), 3);
        assert!(slots.iter().all(|slot| slot.channels == [id.clone()]));
    });
}

/// Create a channel whose first list has `lines`, with every flag on, so
/// that nothing but the rule for new channels refuses it
async fn refuses_first_lines(db: &Database, lines: SeatListV2Lines) {
    let channel = reserved_channel(db).await;
    let id = channel.id().to_string();
    let list = server_channel_list(&id, 1, &[USER_A], Some(lines), None);
    let create = db.create_protected_channel(&channel, &list, None, at(0));
    let error = with_flags(S4_ON, create).await.unwrap_err();
    assert!(is_invalid_operation(&error), "{error:?}");
    assert_nothing_created(db, &id).await;

    // The reservation is still there for a list without them
    let list = server_channel_list(&id, 1, &[USER_A], Some(v2_lines(GROUP_SALT)), None);
    let create = db.create_protected_channel(&channel, &list, None, at(0));
    with_flags(S4_ON, create).await.unwrap();
}

/// A new channel has no history, so its first list names no boundary.
/// Control: drop the check of `history_boundary`; the list lands
#[tokio::test]
async fn a_new_channel_starts_without_a_history_boundary() {
    database_test!(|db| async move {
        let lines = SeatListV2Lines {
            history_boundary: Some(message_id_at(-1_000, 1)),
            ..v2_lines(GROUP_SALT)
        };
        refuses_first_lines(&db, lines).await;
    });
}

/// Nor is there anything to wipe. Control: drop the whole check of the
/// history lines (a list that says `wiped` always names a boundary, so
/// either half of the check refuses this one)
#[tokio::test]
async fn a_new_channel_starts_without_a_wipe() {
    database_test!(|db| async move {
        let lines = SeatListV2Lines {
            history_boundary: Some(message_id_at(-1_000, 1)),
            pre_history: SeatListPreHistory::Wiped,
            ..v2_lines(GROUP_SALT)
        };
        refuses_first_lines(&db, lines).await;
    });
}

/// No channel of a Protected server gets an entitlement or another cap, on
/// the server row alone: the channel may have no row of its own. A row that
/// follows its server is neither written nor changed, whatever the server
/// row says, and is no unused grant. Controls: drop the server read; drop
/// the `server_scope` tests; drop `server_scope` from the unused grants.
#[tokio::test]
async fn a_protected_server_takes_no_channel_entitlement() {
    database_test!(|db| async move {
        setup(&db, 5).await;
        let ordinary = db.fetch_channel_entitlement(CHANNEL).await.unwrap();
        let other = race_channel(910);
        let grant = ChannelEntitlement {
            channel_id: other.clone(),
            ..entitlement(5)
        };

        // The rows say it, in a server that does not
        let error = db
            .upsert_channel_entitlement(
                &ChannelEntitlement {
                    server_scope: true,
                    ..grant.clone()
                },
                at(0),
            )
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        scope_entitlement(&db, CHANNEL).await;
        let scoped = db.fetch_channel_entitlement(CHANNEL).await.unwrap();
        assert_ne!(scoped, ordinary);
        let error = db
            .upsert_channel_entitlement(&entitlement(9), at(0))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        assert!(db
            .delete_unused_admin_grants(SERVER, "admin")
            .await
            .unwrap()
            .is_empty());
        assert_eq!(db.fetch_channel_entitlement(CHANNEL).await.unwrap(), scoped);

        // The server says it, for a channel with no row
        protect_server(&db, SERVER).await;
        let error = db
            .upsert_channel_entitlement(&grant, at(0))
            .await
            .unwrap_err();
        assert!(is_invalid_operation(&error), "{error:?}");
        assert!(db
            .fetch_channel_entitlement(&other)
            .await
            .unwrap()
            .is_none());
    });
}

/// The rows of several channels in one call: for each what the single reads
/// find, and an entry for a channel with nothing. On Mongo, a row that can't
/// be decoded is reported for its own channel and its own kind only.
/// Controls: match the join intents by anything but the group; leave a
/// channel with nothing out; drop an undecodable row as `fetch_channels`
/// does; the seats of one channel for another.
#[tokio::test]
async fn the_rows_of_many_channels_are_those_of_each() {
    database_test!(|db| async move {
        server_ready(&db).await;
        let (one, two, bare) = (race_channel(920), race_channel(921), race_channel(922));
        for id in [&one, &two] {
            protected_in(&db, id, 5).await;
        }
        let group = MlsGroup {
            channel_id: one.clone(),
            ..text_group(0xe1, &device(USER_A, DEVICE_A), 0)
        };
        db.create_text_mls_group(&group, None).await.unwrap();
        for group_id in [&group.id, &"e2".repeat(32)] {
            db.upsert_mls_join_intent(&crate::MlsJoinIntent {
                id: crate::MlsJoinIntent::composite_id(group_id, USER_B, DEVICE_B),
                group_id: group_id.clone(),
                user_id: USER_B.to_string(),
                device_id: DEVICE_B.to_string(),
                key_package_ref: "cmVm".to_string(),
                signature: signature(1),
                created_at: at(0),
                generation: None,
                issued_at: None,
                protocol: None,
            })
            .await
            .unwrap();
        }

        let ids = [one.clone(), two.clone(), bare.clone()];
        let rows = db.fetch_protected_channel_rows(&ids).await.unwrap();
        assert_eq!(rows.len(), 3);
        for id in [&one, &two] {
            let snapshot = db.fetch_seat_list_snapshot(id).await.unwrap();
            assert!(snapshot.list.is_some());
            assert_eq!(rows[id].list, Ok(snapshot.list), "{id}");
            assert_eq!(rows[id].text_group, Ok(snapshot.text_group), "{id}");
            let seats = db.fetch_channel_seats(id).await.unwrap();
            assert_eq!(seats.len(), 1);
            assert_eq!(rows[id].seats, seats, "{id}");
            assert!(rows[id].unreadable_seats.is_empty(), "{id}");
        }
        assert!(matches!(&rows[&one].text_group, Ok(Some(open)) if open.id == group.id));
        let intents = db.fetch_mls_join_intents_for_group(&group.id).await;
        let intents = intents.unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(rows[&one].join_intents, Ok(intents));
        assert_eq!(rows[&two].join_intents, Ok(vec![]));
        assert_eq!(rows[&bare], crate::ProtectedChannelRows::none());
        let nothing = db.fetch_protected_channel_rows(&[]).await.unwrap();
        assert!(nothing.is_empty());

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let unreadable = crate::UnreadableRow;
            for (collection, filter) in [
                ("channel_seat_lists", doc! { "_id": &two }),
                ("mls_groups", doc! { "_id": &group.id }),
                ("channel_seats", doc! { "channel_id": &two }),
            ] {
                // Each has a required field that is no document
                let field = match collection {
                    "channel_seat_lists" => "version",
                    "mls_groups" => "current_epoch",
                    _ => "user_id",
                };
                let written = mongo
                    .col::<bson::Document>(collection)
                    .update_one(filter, doc! { "$set": { field: { "not": "this" } } })
                    .await
                    .unwrap();
                assert_eq!(written.modified_count, 1, "{collection}");
            }
            let spoiled = db.fetch_protected_channel_rows(&ids).await.unwrap();
            assert_eq!(spoiled[&two].list, Err(unreadable));
            assert_eq!(spoiled[&two].seats, vec![]);
            assert_eq!(
                spoiled[&two].unreadable_seats,
                [ChannelSeat::composite_id(&two, USER_A)]
            );
            assert_eq!(spoiled[&two].text_group, Ok(None));
            assert_eq!(spoiled[&one].text_group, Err(unreadable));
            assert_eq!(spoiled[&one].list, rows[&one].list);
            assert_eq!(spoiled[&one].seats, rows[&one].seats);
            assert_eq!(spoiled[&bare], rows[&bare]);
        }
    });
}
