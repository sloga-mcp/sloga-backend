//! A Protected server under load: many devices are let into every text
//! channel at the same time, while a call is running, somebody joins it, and
//! private messages go to the busiest person.
//!
//! What is measured are the limits a request or an envelope can run into: the
//! request limits, the claims one person may make for another, and the two
//! mailboxes a device has. Everything goes through the routes. In one half of
//! the runs the seats are in the channels' first signed lists already, so
//! they start where the owner has just seated everybody. In the other half
//! (`seated_during_a_kick`) the owner seats them during the run, and removes
//! one of them from the server meanwhile.
//!
//! The small shape always runs. The largest one on offer, 25 people with 4
//! devices each in 10 text channels, takes minutes and is ignored. For both
//! drivers, `TEST_DB=MONGODB` and `TEST_DB=REFERENCE`:
//!
//! ```text
//! cargo test -p revolt-delta the_largest_server_seats_ten_people_at_once -- --ignored --nocapture
//! cargo test -p revolt-delta the_largest_server_seats_ten_people_during_a_kick -- --ignored --nocapture
//! ```
//!
//! The runs with a kick change the config, which works once per process: one
//! process per test, as everywhere in this crate.
//!
//! What a run sends is counted, and has to fit into the request limits as if
//! all of it came in one window (`World::assert_within_limits`), so a slow
//! machine doesn't change the result. Only a badly overloaded one can: seat
//! writes give up retrying after 10 seconds, and two tests need their
//! requests inside one limit window.
//!
//! "Control" says what has to be changed in the code for the test to fail.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use futures::channel::oneshot;
use futures::future::{join_all, FutureExt, Shared};
use iso8601_timestamp::{Duration, Timestamp};
use revolt_database::{
    mls_join_intent_payload, Channel, Database, E2EEContentType, E2EEEnvelope, E2EEMailbox,
    EnvelopeScope, MlsCommit, MlsCommitOutcome, MlsGroup, MlsGroupCreateOutcome, MlsGroupKind,
    MlsKeyPackage, MlsMemberDevice, PartialUser, RelationshipStatus, SeatList, SeatListBody,
    SeatListPreHistory, Server, Session, TextJoinPayload, User, E2EE_PROTOCOL_VERSION,
    MIN_TEXT_PROTOCOL_V2,
};
use revolt_models::v0;
use revolt_ratelimits::{ratelimiter::Ratelimiter, rocket::RatelimitStorage};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::LocalRequest;
use serde::Serialize;
use serde_json::{json, Value};
use ulid::Ulid;

use super::channels::protected_seat_validation::v2_fixtures::{authority, V2List, SALT};
use super::e2ee::MAX_QUEUE_DEPTH;
use super::mls::{MAX_CLAIMS_PER_TARGET_PER_MINUTE, MAX_TEXT_QUEUE_BYTES, MAX_TEXT_QUEUE_DEPTH};
use crate::util::test::{rt, TestE2EEDevice, TestHarness, FIXTURE_ISSUED_AT};

/// The size of one run
#[derive(Clone, Copy, Debug)]
struct Shape {
    people: usize,
    devices: usize,
    channels: usize,
    /// How many of `people` are let in during the run. The rest are in every
    /// text group already, with all their devices
    joining: usize,
}

impl Shape {
    /// The two sizes on offer
    fn slot_cap(&self) -> u32 {
        if self.people <= 10 {
            10
        } else {
            25
        }
    }
}

const SMALL: Shape = Shape {
    people: 6,
    devices: 2,
    channels: 3,
    joining: 3,
};

/// 100 devices in 10 channels
const LARGEST: Shape = Shape {
    people: 25,
    devices: 4,
    channels: 10,
    joining: 10,
};

/// Commits of the running call after the one that adds the joiner
const CALL_UPDATES: i64 = 4;

/// Private messages sent during a run, each to every device of one person
const PRIVATE_MESSAGES: usize = 5;

struct Device {
    device: TestE2EEDevice,
    /// The session the device is bound to
    session: Session,
}

impl Device {
    fn v0(&self) -> v0::MlsMemberDevice {
        v0::MlsMemberDevice {
            user_id: self.device.user_id.clone(),
            device_id: self.device.device_id.clone(),
        }
    }

    fn member(&self) -> MlsMemberDevice {
        MlsMemberDevice {
            user_id: self.device.user_id.clone(),
            device_id: self.device.device_id.clone(),
        }
    }
}

struct Person {
    user: User,
    devices: Vec<Device>,
}

/// A text channel of the server and its group
struct Text {
    channel_id: String,
    group_id: String,
    /// The owner's devices, as the lists of a `late_seats` world name them
    authority: Option<v0::SignedAuthority>,
}

struct World {
    harness: TestHarness,
    shape: Shape,
    /// The owner seats `joining` during the run, with v2 lists. Otherwise
    /// the first list of every channel, a v1 one, names them
    late_seats: bool,
    server_id: String,
    /// The owner first, the ones who are let in last
    people: Vec<Person>,
    texts: Vec<Text>,
    /// The group of the running call
    call_id: String,
    /// Every request bucket the answers named: how many requests went into
    /// it, and what it takes in one window
    buckets: Mutex<HashMap<String, (u64, u64)>>,
}

/// A status, the JSON body (`Null` when there is none), and what the answer
/// says about the request limit
struct Answer {
    status: Status,
    body: Value,
    limit: Option<u64>,
}

impl Answer {
    /// The request limiter refused it, not the route: the limiter's answer
    /// has no error type
    fn is_request_limit(&self) -> bool {
        self.status == Status::TooManyRequests && self.body.get("type").is_none()
    }

    /// The route refused it: too many claims
    fn is_claim_limit(&self) -> bool {
        self.status == Status::TooManyRequests && self.body["type"] == "InSlowmode"
    }
}

/// Mark the server as Protected and its channels as paid for by the server
async fn mark_protected(db: &Database, server_id: &str) {
    match db {
        Database::Reference(reference) => {
            reference
                .servers
                .lock()
                .await
                .get_mut(server_id)
                .expect("the server")
                .protected_mode = true;
            for entitlement in reference.channel_entitlements.lock().await.values_mut() {
                if entitlement.server_id == server_id {
                    entitlement.server_scope = true;
                }
            }
        }
        Database::MongoDb(mongo) => {
            use revolt_database::mongodb::bson::{doc, Document};

            let result = mongo
                .col::<Document>("servers")
                .update_one(
                    doc! { "_id": server_id },
                    doc! { "$set": { "protected_mode": true } },
                )
                .await
                .expect("the server write");
            assert_eq!(result.matched_count, 1);
            mongo
                .col::<Document>("channel_entitlements")
                .update_many(
                    doc! { "server_id": server_id },
                    doc! { "$set": { "server_scope": true } },
                )
                .await
                .expect("the entitlement write");
        }
    }
}

/// A Text commit framed as an app frames it: the MLS prefix for `group_id`
/// at `epoch - 1`, the bound data, then opaque bytes
fn framed_commit(group_id: &str, epoch: i64, ad: &[u8]) -> String {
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

/// `count` one-time packages for each of `devices`
async fn publish_packages(db: &Database, devices: &[&Device], count: usize) {
    let now = Timestamp::now_utc();
    let mut packages = Vec::new();
    for device in devices {
        for _ in 0..count {
            let key_package_ref = Ulid::new().to_string();
            packages.push(MlsKeyPackage {
                id: MlsKeyPackage::composite_id(
                    &device.device.user_id,
                    &device.device.device_id,
                    &key_package_ref,
                ),
                user_id: device.device.user_id.clone(),
                device_id: device.device.device_id.clone(),
                key_package_ref,
                key_package: STANDARD_NO_PAD.encode(b"opaque key package bytes"),
                mls_signature_key: STANDARD_NO_PAD.encode([7u8; 32]),
                binding_signature: STANDARD_NO_PAD.encode([7u8; 64]),
                last_resort: false,
                expires_at: now
                    .checked_add(Duration::days(30))
                    .expect("a timestamp in range"),
                created_at: now,
            });
        }
    }
    db.insert_mls_key_packages(&packages)
        .await
        .expect("the packages");
}

/// Switch Protected servers on. Once per process, before the harness
async fn protected_servers_on() {
    revolt_config::overwrite_config(|settings| {
        settings.features.e2ee_enabled = true;
        settings.features.media_e2ee_enabled = true;
        let protected = &mut settings.features.protected_channels;
        protected.servers = true;
        protected.enabled = true;
        protected.formats_v2 = true;
        protected.history_setting = true;
    })
    .await;
    let features = revolt_config::config().await.features;
    assert!(features.can_create_protected_servers());
}

impl World {
    /// Everybody has a seat in every text channel already
    async fn new(shape: Shape) -> World {
        World::build(shape, false).await
    }

    async fn build(shape: Shape, late_seats: bool) -> World {
        assert!(shape.joining < shape.people && shape.people * shape.devices <= 100);
        if late_seats {
            protected_servers_on().await;
        }
        let harness = TestHarness::new().await;

        let mut people = Vec::new();
        for person in 0..shape.people {
            let (account, session, mut user) = harness.new_user().await;
            user.update(
                &harness.db,
                PartialUser {
                    e2ee_enabled: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the encryption flag");

            // Every device has a login of its own, as real ones do: the
            // request limits are kept per login
            let mut devices = Vec::new();
            for device in 0..shape.devices {
                let session = if device == 0 {
                    session.clone()
                } else {
                    account
                        .create_session(&harness.db, String::new())
                        .await
                        .expect("`Session`")
                };
                let seed = (person * shape.devices + device) as u8;
                devices.push(Device {
                    device: harness.new_e2ee_device(&user, &session.id, seed).await,
                    session,
                });
            }
            people.push(Person { user, devices });
        }

        let owner = &people[0];
        let (server, _) = harness.new_server(&owner.user).await;
        for person in &people {
            harness.join_server(&server, &person.user).await;
        }

        let mut world = World {
            texts: Vec::new(),
            call_id: String::new(),
            buckets: Default::default(),
            server_id: server.id.clone(),
            harness,
            shape,
            late_seats,
            people,
        };
        for _ in 0..shape.channels {
            let text = world.new_text_channel(&server).await;
            world.texts.push(text);
        }
        mark_protected(world.db(), &server.id).await;
        let now = Timestamp::now_utc();
        if late_seats {
            world
                .db()
                .upsert_server_grant(
                    &server.id,
                    shape.slot_cap(),
                    shape.devices as u32,
                    "staff",
                    now,
                )
                .await
                .expect("the grant");
        }
        // The places in the server that go with those seats
        let repair = world
            .db()
            .repair_server_slots(&server.id, now)
            .await
            .expect("the slots");
        let seated = world.first_seats().len();
        assert_eq!((repair.repaired, repair.failed), (seated, 0));
        world.call_id = world.new_call(&server).await;

        // One package for each text channel and one for the call
        let joining: Vec<&Device> = world
            .joining()
            .iter()
            .flat_map(|person| &person.devices)
            .collect();
        publish_packages(world.db(), &joining, shape.channels + 1).await;
        world
    }

    fn db(&self) -> &Database {
        &self.harness.db
    }

    /// The people who are in every text group from the start
    fn settled(&self) -> &[Person] {
        &self.people[..self.shape.people - self.shape.joining]
    }

    /// The people who are let in during the run
    fn joining(&self) -> &[Person] {
        &self.people[self.shape.people - self.shape.joining..]
    }

    /// The people the first list of every text channel names
    fn first_seats(&self) -> &[Person] {
        if self.late_seats {
            self.settled()
        } else {
            &self.people
        }
    }

    /// The owner's v2 list of `channel_id`, seating `seats`
    fn v2_list(
        &self,
        channel_id: &str,
        version: i64,
        seats: &[&str],
        authority: &v0::SignedAuthority,
    ) -> v0::DataSeatList {
        let owner = &self.people[0].devices[0].device;
        V2List {
            channel_id,
            version,
            signer_user_id: &owner.user_id,
            signer_device_id: &owner.device_id,
            key: &owner.signing_key,
            seats,
            salt: SALT,
            authority,
        }
        .signed_with(self.shape.devices as u32, None, SeatListPreHistory::Kept)
    }

    /// The newest seat list of a text channel
    async fn seat_list(&self, channel_id: &str) -> SeatList {
        self.db()
            .fetch_seat_list(channel_id)
            .await
            .expect("the seat list read")
            .expect("a seat list")
    }

    /// A protected channel that seats `first_seats`, and its group with every
    /// device of the settled people in it
    async fn new_text_channel(&self, server: &Server) -> Text {
        let owner = &self.people[0].devices[0];
        let device_cap = self.shape.devices as u32;
        let seats = ids(self.first_seats());

        let channel = self.harness.new_channel(server).await;
        self.harness
            .grant_entitlement(&channel, self.shape.slot_cap(), Some(device_cap))
            .await;
        let authority = self.late_seats.then(|| {
            let devices: Vec<_> = self.people[0]
                .devices
                .iter()
                .map(|device| (device.device.device_id.as_str(), &device.device.signing_key))
                .collect();
            authority(
                channel.id(),
                &owner.device.user_id,
                &owner.device.device_id,
                &devices,
                None,
                &owner.device.signing_key,
            )
        });
        let request = match &authority {
            Some(authority) => v0::DataProtectChannel {
                seat_list: self.v2_list(channel.id(), 1, &seats, authority),
                wipe_history: None,
            },
            None => owner
                .device
                .protect_request(channel.id(), device_cap, &seats),
        };
        self.harness.protect_with_db(&channel, &request).await;
        let group = self
            .harness
            .new_text_group(&channel, &owner.device, 0, None)
            .await;
        let list = self.seat_list(channel.id()).await;
        let ad = list.commit_ad().expect("the bound data");

        // Everybody settled in one commit, past the route: nothing is queued
        let added: Vec<MlsMemberDevice> = self
            .settled()
            .iter()
            .flat_map(|person| &person.devices)
            .map(Device::member)
            .filter(|member| *member != owner.member())
            .collect();
        let commit = framed_commit(&group.id, 1, &ad);
        let outcome = self
            .db()
            .insert_mls_text_commit(
                &MlsCommit {
                    id: MlsCommit::composite_id(&group.id, 1),
                    group_id: group.id.clone(),
                    epoch: 1,
                    committer: owner.member(),
                    size: (commit.len() * 3 / 4) as i64,
                    commit,
                    added,
                    removed: vec![],
                    created_at: Timestamp::now_utc(),
                    rejoin_intents: vec![],
                    removed_reasons: vec![],
                    welcome: Some(STANDARD_NO_PAD.encode(b"opaque welcome")),
                    history_visible: None,
                    added_protocols: vec![],
                },
                &list.commit_ad_sha256().expect("the hash"),
                device_cap,
            )
            .await
            .expect("the first members");
        assert!(matches!(outcome, MlsCommitOutcome::Won));

        Text {
            channel_id: channel.id().to_string(),
            group_id: group.id,
            authority,
        }
    }

    /// The server's voice channel and the group of the call in it: one
    /// device of each settled person
    async fn new_call(&self, server: &Server) -> String {
        let voice: Channel = serde_json::from_value(json!({
            "channel_type": "TextChannel",
            "_id": Ulid::new().to_string(),
            "server": server.id,
            "name": "voice",
            "no_text": true,
            "voice": { "e2ee_mode": "EncryptedOnly" },
        }))
        .expect("`Channel`");
        self.db().insert_channel(&voice).await.expect("`Channel`");

        let members: Vec<MlsMemberDevice> = self
            .settled()
            .iter()
            .map(|person| person.devices[0].member())
            .collect();
        let group = MlsGroup {
            id: format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0),
            channel_id: voice.id().to_string(),
            open: true,
            created_by: members[0].clone(),
            created_at: Timestamp::now_utc(),
            current_epoch: 0,
            members,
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
        assert!(matches!(
            self.db()
                .create_mls_group(&group, None)
                .await
                .expect("the call"),
            MlsGroupCreateOutcome::Created
        ));
        group.id
    }

    async fn post(&self, from: &Device, path: &str, body: &impl Serialize) -> Answer {
        let request = self
            .harness
            .client
            .post(path.to_string())
            .header(ContentType::JSON)
            .body(serde_json::to_string(body).expect("the body"));
        self.send(from, request).await
    }

    async fn get(&self, from: &Device, path: &str) -> Answer {
        self.send(from, self.harness.client.get(path.to_string()))
            .await
    }

    async fn send(&self, from: &Device, request: LocalRequest<'_>) -> Answer {
        let response = TestHarness::with_session(from.session.clone(), request).await;
        let header = |name: &str| response.headers().get_one(name);
        let limit = header("X-RateLimit-Limit").and_then(|value| value.parse::<u64>().ok());
        if let (Some(bucket), Some(limit)) = (header("X-RateLimit-Bucket"), limit) {
            let mut buckets = self.buckets.lock().expect("the buckets");
            buckets.entry(bucket.to_string()).or_insert((0, limit)).0 += 1;
        }
        let status = response.status();
        let body = response
            .into_string()
            .await
            .and_then(|body| serde_json::from_str(&body).ok())
            .unwrap_or(Value::Null);
        Answer {
            status,
            body,
            limit,
        }
    }

    /// No login sent more into any request bucket than it takes in one
    /// window, whatever time it took: on a faster machine nothing would have
    /// been refused either
    fn assert_within_limits(&self) {
        let buckets = self.buckets.lock().expect("the buckets");
        assert!(!buckets.is_empty());
        for (bucket, (sent, limit)) in buckets.iter() {
            assert!(sent <= limit, "bucket {bucket}: {sent} of {limit}");
        }
    }

    /// Spend everything one request bucket allows the login of `device` in a
    /// window that begins now. The answers to the next requests show that it
    /// is the bucket they count in. How often that was
    fn use_up(&self, device: &Device, bucket: (&str, Option<&str>)) -> u32 {
        let storage = self
            .harness
            .client
            .rocket()
            .state::<RatelimitStorage>()
            .expect("the request limiter");
        let limit = storage.resolver.resolve_bucket_limit(bucket.0);
        let mut used = 0;
        while Ratelimiter::from(&storage.map, &device.session.id, limit, bucket).is_ok() {
            used += 1;
            assert!(used <= limit, "{bucket:?} never fills up");
        }
        used
    }

    /// Ask to be let into `group_id`: into a text channel's group if `text`
    /// is given, into the call if not
    async fn join_intent(&self, device: &Device, group_id: &str, text: Option<&Text>) -> Answer {
        let key_package_ref = Ulid::new().to_string();
        let v2 = text.filter(|text| text.authority.is_some());
        let payload = match v2 {
            Some(text) => TextJoinPayload {
                user_id: device.device.user_id.clone(),
                device_id: device.device.device_id.clone(),
                channel_id: text.channel_id.clone(),
                generation: 0,
                group_id: group_id.to_string(),
                key_package_ref: key_package_ref.clone(),
                issued_at: FIXTURE_ISSUED_AT,
            }
            .build()
            .expect("the payload"),
            None => mls_join_intent_payload(
                &device.device.user_id,
                &device.device.device_id,
                group_id,
                &key_package_ref,
            ),
        };
        self.post(
            device,
            &format!("/mls/groups/{group_id}/join_intent"),
            &v0::DataMlsJoinIntent {
                device_id: device.device.device_id.clone(),
                key_package_ref,
                signature: device.device.sign(&payload),
                generation: v2.map(|_| 0),
                issued_at: v2.map(|_| FIXTURE_ISSUED_AT),
                protocol: v2.map(|_| MIN_TEXT_PROTOCOL_V2),
            },
        )
        .await
    }

    async fn claim(
        &self,
        by: &Device,
        group_id: &str,
        targets: Vec<v0::MlsMemberDevice>,
    ) -> Answer {
        self.post(
            by,
            "/mls/key_packages/claim",
            &v0::DataClaimMlsKeyPackages {
                device_id: by.device.device_id.clone(),
                group_id: group_id.to_string(),
                targets,
            },
        )
        .await
    }

    async fn commit(
        &self,
        by: &Device,
        group_id: &str,
        epoch: i64,
        commit: String,
        added: Vec<v0::MlsMemberDevice>,
    ) -> Answer {
        self.post(
            by,
            &format!("/mls/groups/{group_id}/commits"),
            &v0::DataSubmitMlsCommit {
                device_id: by.device.device_id.clone(),
                epoch,
                commit,
                welcome: (!added.is_empty()).then(|| STANDARD_NO_PAD.encode(b"opaque welcome")),
                added,
                removed: vec![],
            },
        )
        .await
    }

    async fn group(&self, group_id: &str) -> MlsGroup {
        self.db()
            .fetch_mls_group(group_id)
            .await
            .expect("the group")
    }

    async fn waiting(&self, device: &Device, mailbox: E2EEMailbox) -> u64 {
        self.db()
            .count_e2ee_envelopes_in(&device.device.user_id, &device.device.device_id, mailbox)
            .await
            .expect("the mailbox")
    }

    /// The device that lets people into the text channel at `index`: another
    /// settled person for each channel, the owner for the first. In the app
    /// any device in the group may do it
    fn text_admitter(&self, index: usize) -> &Device {
        let settled = self.settled();
        &settled[index % settled.len()].devices[0]
    }

    /// Ask to join, claim and commit one device, as the app does it: one
    /// device per claim and per commit. Into a text channel, or into the call
    async fn admit(&self, by: &Device, epoch: i64, text: Option<&Text>, to: &Device) {
        let group_id = text.map_or(self.call_id.as_str(), |text| text.group_id.as_str());
        let case = format!("group {group_id} epoch {epoch}");

        let asked = self.join_intent(to, group_id, text).await;
        assert_eq!(asked.status, Status::NoContent, "{case}: {}", asked.body);

        let claimed = self.claim(by, group_id, vec![to.v0()]).await;
        assert_eq!(claimed.status, Status::Ok, "{case}: {}", claimed.body);
        assert_eq!(claimed.body["results"][0]["status"], "Claimed", "{case}");
        assert_eq!(claimed.body["results"][0]["reused"], false, "{case}");

        let commit = match text {
            Some(text) => self.text_commit(text, epoch).await,
            None => STANDARD_NO_PAD.encode(b"opaque call commit"),
        };
        let won = self
            .commit(by, group_id, epoch, commit, vec![to.v0()])
            .await;
        assert_eq!(won.status, Status::Ok, "{case}: {}", won.body);
        assert_eq!(won.body["result"], "Won", "{case}");
    }

    /// A commit of a text channel's group, bound to the seat list in force
    async fn text_commit(&self, text: &Text, epoch: i64) -> String {
        let list = self.seat_list(&text.channel_id).await;
        framed_commit(
            &text.group_id,
            epoch,
            &list.commit_ad().expect("the bound data"),
        )
    }

    /// Let `devices` into the text channel at `index`, one after the other:
    /// each commit builds on the one before
    async fn admit_to_text(&self, index: usize, devices: &[&Device]) {
        let text = &self.texts[index];
        let mut epoch = self.group(&text.group_id).await.current_epoch;
        for device in devices {
            epoch += 1;
            self.admit(self.text_admitter(index), epoch, Some(text), device)
                .await;
        }
    }

    /// `joiner` joins the running call. The owner lets it in, the same
    /// device that lets people into the first text channel, and the call
    /// goes on changing its keys afterwards
    async fn join_call(&self, joiner: &Device) {
        let owner = &self.people[0].devices[0];
        let mut epoch = self.group(&self.call_id).await.current_epoch + 1;
        self.admit(owner, epoch, None, joiner).await;
        for _ in 0..CALL_UPDATES {
            epoch += 1;
            let won = self
                .commit(
                    owner,
                    &self.call_id,
                    epoch,
                    STANDARD_NO_PAD.encode(b"opaque call commit"),
                    vec![],
                )
                .await;
            assert_eq!(won.status, Status::Ok, "epoch {epoch}: {}", won.body);
            assert_eq!(won.body["result"], "Won", "epoch {epoch}");
        }
    }

    async fn befriend(&self, first: &User, second: &User) {
        let first = self.db().fetch_user(&first.id).await.expect("`User`");
        let mut second = self.db().fetch_user(&second.id).await.expect("`User`");
        first
            .clone()
            .apply_relationship(
                self.db(),
                &mut second,
                RelationshipStatus::Friend,
                RelationshipStatus::Friend,
                None,
            )
            .await
            .expect("friendship");
    }

    /// `count` private messages from `from` to every device of `to`. Every
    /// one is queued
    async fn send_private_messages(&self, from: &Device, to: &Person, count: usize) {
        for sent in 0..count {
            let answer = self
                .post(
                    from,
                    "/e2ee/messages",
                    &v0::DataSendE2EEMessages {
                        mark_dm: None,
                        device_id: from.device.device_id.clone(),
                        protocol_version: E2EE_PROTOCOL_VERSION,
                        envelopes: to
                            .devices
                            .iter()
                            .map(|device| v0::DataE2EEEnvelope {
                                recipient_user_id: device.device.user_id.clone(),
                                recipient_device_id: device.device.device_id.clone(),
                                sequence: sent as u64,
                                ciphertext: "b3BhcXVl".to_string(),
                            })
                            .collect(),
                    },
                )
                .await;
            assert_eq!(answer.status, Status::Ok, "message {sent}: {}", answer.body);
            let receipts = answer.body["receipts"].as_array().expect("receipts");
            assert_eq!(receipts.len(), to.devices.len());
            for receipt in receipts {
                assert_eq!(receipt["status"], "Queued", "message {sent}: {receipt}");
            }
        }
    }
}

/// The user ids of `people`
fn ids<'a>(people: impl IntoIterator<Item = &'a Person>) -> Vec<&'a str> {
    people
        .into_iter()
        .map(|person| person.user.id.as_str())
        .collect()
}

/// Everybody who waits is let into every text channel at once, somebody
/// joins the running call meanwhile, and gets private messages as well. Every
/// request is answered (`admit`, `join_call` and `send_private_messages`
/// accept nothing else), and every envelope waits in the mailbox it belongs
/// to.
async fn everybody_is_let_in_at_once(shape: Shape) {
    let world = Box::pin(World::new(shape)).await;
    let devices: Vec<&Device> = world
        .joining()
        .iter()
        .flat_map(|person| &person.devices)
        .collect();
    // The busiest one: let into every text channel and into the call, and
    // written to
    let busy = &world.joining()[0];
    let friend = &world.settled()[1];
    world.befriend(&friend.user, &busy.user).await;

    let started = Instant::now();
    let texts = join_all((0..shape.channels).map(|index| world.admit_to_text(index, &devices)));
    rocket::tokio::join!(
        async {
            texts.await;
        },
        world.join_call(&busy.devices[0]),
        world.send_private_messages(&friend.devices[0], busy, PRIVATE_MESSAGES)
    );
    let took = started.elapsed();
    world.assert_within_limits();

    for text in &world.texts {
        assert_eq!(
            world.group(&text.group_id).await.members.len(),
            shape.people * shape.devices,
            "{}",
            text.channel_id
        );
    }
    assert_eq!(
        world.group(&world.call_id).await.members.len(),
        world.settled().len() + 1
    );

    // A device that was there before and has been offline all along: one
    // commit for every device let into every channel. Its second device
    // never commits anything itself
    let commits = (shape.channels * devices.len()) as u64;
    let offline = &world.settled()[0].devices[1];
    assert_eq!(world.waiting(offline, E2EEMailbox::Text).await, commits);
    assert!(
        commits <= MAX_TEXT_QUEUE_DEPTH,
        "no room for it: {commits} of {MAX_TEXT_QUEUE_DEPTH}"
    );
    // The first one let in: a Welcome, and the commits after it
    assert_eq!(
        world.waiting(&busy.devices[0], E2EEMailbox::Text).await,
        commits
    );
    // The call's Welcome and commits, and the private messages, are all in
    // the other mailbox and nothing of the text channels is
    assert_eq!(
        world.waiting(&busy.devices[0], E2EEMailbox::Ordinary).await,
        1 + CALL_UPDATES as u64 + PRIVATE_MESSAGES as u64
    );
    assert_eq!(
        world.waiting(&busy.devices[1], E2EEMailbox::Ordinary).await,
        PRIVATE_MESSAGES as u64
    );

    println!(
        "{shape:?}: {} admissions in {took:?}, {commits} of {MAX_TEXT_QUEUE_DEPTH} envelopes \
         waiting for a device that was offline",
        shape.channels * devices.len()
    );
}

/// Controls: text envelopes without their scope (the ordinary mailbox holds
/// them too); a limit of 5 for claims or for one group's requests (one of
/// them is refused).
#[test]
fn a_small_server_seats_three_people_at_once() {
    rt().block_on(Box::pin(everybody_is_let_in_at_once(SMALL)));
}

/// The largest size on offer: 40 devices let into 10 channels at once, next
/// to the 60 that are there. How to run it is at the top of this file.
///
/// Controls: a text mailbox of 256 (the offline device misses commits); one
/// bucket of 60 for all of `/mls` (the owner's device sends 86 requests).
#[test]
#[ignore = "minutes; see the top of this file"]
fn the_largest_server_seats_ten_people_at_once() {
    rt().block_on(Box::pin(everybody_is_let_in_at_once(LARGEST)));
}

/// What the owner's seat lists met during a run
#[derive(Default)]
struct Lists {
    /// How long each took to be answered
    took: Vec<std::time::Duration>,
    /// Those that were refused, by the channel's index
    refused: Vec<usize>,
}

impl World {
    /// The owner sends the next list of the text channel at `index`. It is
    /// taken, or refused for what it says; anything else fails the test.
    /// Whether it was taken
    async fn put_seats(&self, index: usize, seats: &[&str], lists: &Mutex<Lists>) -> bool {
        let text = &self.texts[index];
        let version = self.seat_list(&text.channel_id).await.version + 1;
        let authority = text.authority.as_ref().expect("a v2 channel");
        let list = self.v2_list(&text.channel_id, version, seats, authority);
        let request = self
            .harness
            .client
            .put(format!("/channels/{}/seats", text.channel_id))
            .header(ContentType::JSON)
            .header(Header::new("X-Protected-Server", "1"))
            .header(Header::new("X-Audit-Log-Reason", "left the server"))
            .body(serde_json::to_string(&list).expect("the list"));

        let started = Instant::now();
        let answer = self.send(&self.people[0].devices[0], request).await;
        let took = started.elapsed();

        let taken = answer.status == Status::Ok;
        assert!(
            taken
                || (answer.status.class().is_client_error()
                    && answer.status != Status::TooManyRequests),
            "list {version} of channel {index}: {}: {}",
            answer.status,
            answer.body
        );
        let mut lists = lists.lock().expect("the lists");
        lists.took.push(took);
        if !taken {
            lists.refused.push(index);
        }
        taken
    }

    /// Seat everybody who waits in the text channel at `index` and let their
    /// devices in, while `leaver` is removed from the server. Before the
    /// owner knows of that, the list still names them; if it is refused, or
    /// once it is known (`kicked`), the next one does not
    async fn seat_and_let_in(
        &self,
        index: usize,
        leaver: &Person,
        kicked: Shared<oneshot::Receiver<()>>,
        lists: &Mutex<Lists>,
    ) {
        let everybody = ids(&self.people);
        let rest = ids(self
            .people
            .iter()
            .filter(|person| person.user.id != leaver.user.id));
        let devices: Vec<&Device> = self
            .joining()
            .iter()
            .filter(|person| person.user.id != leaver.user.id)
            .flat_map(|person| &person.devices)
            .collect();
        let (early, late) = devices.split_at(devices.len() / 2);

        // The list of the first channel is there already
        if index > 0 {
            if index + 1 == self.texts.len() {
                kicked.clone().await.expect("the kick");
            }
            let taken = self.put_seats(index, &everybody, lists).await
                || self.put_seats(index, &rest, lists).await;
            assert!(taken, "channel {index}: the list without them is refused");
        }
        self.admit_to_text(index, early).await;

        kicked.await.expect("the kick");
        let list = self.seat_list(&self.texts[index].channel_id).await;
        let named = SeatListBody::parse(&list.body).expect("the list").seats;
        if named.contains(&leaver.user.id) {
            let taken = self.put_seats(index, &rest, lists).await;
            assert!(taken, "channel {index}: the list without them is refused");
        }
        self.admit_to_text(index, late).await;
    }

    /// The owner removes somebody from the server
    async fn kick(&self, leaver: &Person) -> std::time::Duration {
        let request = self
            .harness
            .client
            .delete(format!(
                "/servers/{}/members/{}",
                self.server_id, leaver.user.id
            ))
            .header(Header::new("X-Audit-Log-Reason", "left the server"));
        let started = Instant::now();
        let answer = self.send(&self.people[0].devices[0], request).await;
        assert_eq!(answer.status, Status::NoContent, "{}", answer.body);
        started.elapsed()
    }

    /// How often the protection row of the server was written
    async fn row_writes(&self) -> i64 {
        self.db()
            .fetch_server_protection(&self.server_id)
            .await
            .expect("the protection row")
            .expect("a protection row")
            .txn_serial
    }

    /// Transactions given up and write conflicts since the database server
    /// started, of everything that runs on it. `None` for the driver without
    /// one, which waits for its locks instead
    async fn conflicts(&self) -> Option<(i64, i64)> {
        use revolt_database::mongodb::bson::{doc, Bson, Document};

        let Database::MongoDb(mongo) = self.db() else {
            return None;
        };
        let status = mongo
            .db()
            .run_command(doc! { "serverStatus": 1 })
            .await
            .expect("the server's counters");
        let number = |path: &[&str]| -> i64 {
            let (last, parents) = path.split_last().expect("a path");
            let mut at: &Document = &status;
            for parent in parents {
                at = at.get_document(parent).expect("a counter");
            }
            match at.get(last) {
                Some(Bson::Int32(number)) => i64::from(*number),
                Some(Bson::Int64(number)) => *number,
                other => panic!("{path:?}: {other:?}"),
            }
        };
        Some((
            number(&["transactions", "totalAborted"]),
            number(&["metrics", "operation", "writeConflicts"]),
        ))
    }
}

/// The owner seats everybody who waits, in every text channel, and removes
/// one of them from the server meanwhile; the others are let in, one of them
/// joins the call and gets private messages. Nothing but a list that still
/// names the removed person is refused, everybody else has every seat at the
/// end, and that person has none.
///
/// Both orders of a list and the kick happen in every run: the list of the
/// first channel is there before the kick, and that of the last one is sent
/// after it. Those between them race it.
async fn seated_during_a_kick(shape: Shape) {
    assert!(shape.channels >= 3 && shape.joining >= 2);
    let world = Box::pin(World::build(shape, true)).await;
    let busy = &world.joining()[0];
    let leaver = &world.joining()[shape.joining - 1];
    let friend = &world.settled()[1];
    world.befriend(&friend.user, &busy.user).await;

    let lists = Mutex::new(Lists::default());
    let (writes, conflicts) = (world.row_writes().await, world.conflicts().await);
    let started = Instant::now();
    let everybody = ids(&world.people);
    assert!(world.put_seats(0, &everybody, &lists).await);

    let (tell, kicked) = oneshot::channel();
    let kicked = kicked.shared();
    let channels = join_all(
        (0..shape.channels)
            .map(|index| world.seat_and_let_in(index, leaver, kicked.clone(), &lists)),
    );
    let ((), kick, (), ()) = rocket::tokio::join!(
        async {
            channels.await;
        },
        async {
            let took = world.kick(leaver).await;
            tell.send(()).expect("somebody waits for it");
            took
        },
        world.join_call(&busy.devices[0]),
        world.send_private_messages(&friend.devices[0], busy, PRIVATE_MESSAGES)
    );
    let took = started.elapsed();
    let writes = world.row_writes().await - writes;
    let conflicts = world
        .conflicts()
        .await
        .zip(conflicts)
        .map(|(after, before)| (after.0 - before.0, after.1 - before.1));
    world.assert_within_limits();

    let lists = lists.into_inner().expect("the lists");
    assert!(lists.refused.contains(&(shape.channels - 1)));
    assert!(!lists.refused.contains(&0));

    // No seat is lost, and none is left
    let stays: BTreeSet<&str> = everybody
        .iter()
        .copied()
        .filter(|id| *id != leaver.user.id)
        .collect();
    let channels: BTreeSet<&str> = world
        .texts
        .iter()
        .map(|text| text.channel_id.as_str())
        .collect();
    let let_in = (shape.joining - 1) * shape.devices;
    for text in &world.texts {
        let seats = world
            .db()
            .fetch_channel_seats(&text.channel_id)
            .await
            .expect("the seats");
        let seated: BTreeSet<&str> = seats
            .iter()
            .filter(|seat| seat.is_active())
            .map(|seat| seat.user_id.as_str())
            .collect();
        assert_eq!(seated, stays, "{}", text.channel_id);
        let list = world.seat_list(&text.channel_id).await;
        let named = SeatListBody::parse(&list.body).expect("the list").seats;
        assert_eq!(
            named.iter().map(String::as_str).collect::<BTreeSet<_>>(),
            stays,
            "{}",
            text.channel_id
        );
        assert_eq!(
            world.group(&text.group_id).await.members.len(),
            world.settled().len() * shape.devices + let_in,
            "{}",
            text.channel_id
        );
    }
    let slots = world
        .db()
        .fetch_server_slots(&world.server_id)
        .await
        .expect("the slots");
    let used: BTreeSet<&str> = slots
        .iter()
        .filter(|slot| !slot.channels.is_empty())
        .map(|slot| slot.user_id.as_str())
        .collect();
    assert_eq!(used, stays);
    for slot in slots.iter().filter(|slot| !slot.channels.is_empty()) {
        let of_slot: BTreeSet<&str> = slot.channels.iter().map(String::as_str).collect();
        assert_eq!(of_slot, channels, "{}", slot.user_id);
    }

    // The call and the private messages got through as well
    assert_eq!(
        world.group(&world.call_id).await.members.len(),
        world.settled().len() + 1
    );
    assert_eq!(
        world.waiting(&busy.devices[0], E2EEMailbox::Ordinary).await,
        1 + CALL_UPDATES as u64 + PRIVATE_MESSAGES as u64
    );

    let slowest = lists.took.iter().max().copied().unwrap_or_default();
    let total: std::time::Duration = lists.took.iter().sum();
    println!(
        "{shape:?}: {took:?} in all; {} lists sent, {} of them again after a refusal, the slowest \
         {slowest:?}, {total:?} together; the kick {kick:?}; {writes} writes of the protection \
         row; on the whole database server (transactions given up, write conflicts): {conflicts:?}",
        lists.took.len(),
        lists.refused.len()
    );
}

/// Controls: `seat_list_removed_users` always empty and no membership claim
/// (the last list seats the removed person again); a kick that releases
/// nothing (the first channel keeps their seat); a slot written from the
/// state before the transaction (a channel is missing from a slot); a limit
/// of 1 for `protected_seats` (the second list of the first channel).
#[test]
fn a_small_server_seats_three_people_during_a_kick() {
    rt().block_on(Box::pin(seated_during_a_kick(SMALL)));
}

/// The largest size on offer: 10 lists that each seat 10 people, on one
/// protection row, and 36 devices let into each of the 10 channels. How to
/// run it is at the top of this file.
///
/// Controls: those of the small shape.
#[test]
#[ignore = "minutes; see the top of this file"]
fn the_largest_server_seats_ten_people_during_a_kick() {
    rt().block_on(Box::pin(seated_during_a_kick(LARGEST)));
}

/// Fill the text mailbox of `device` with ciphertexts of these lengths, past
/// every limit
async fn fill_text_mailbox(db: &Database, device: &Device, lengths: &[usize]) {
    fill_mailbox(db, device, Some(EnvelopeScope::Text), lengths).await;
}

/// The same for the mailbox of `scope`; `None` is the ordinary one
async fn fill_mailbox(
    db: &Database,
    device: &Device,
    scope: Option<EnvelopeScope>,
    lengths: &[usize],
) {
    let rows: Vec<E2EEEnvelope> = lengths
        .iter()
        .map(|length| E2EEEnvelope {
            id: Ulid::new().to_string(),
            recipient_user_id: device.device.user_id.clone(),
            recipient_device_id: device.device.device_id.clone(),
            sender_user_id: "sender".to_string(),
            sender_device_id: "ab".repeat(16),
            protocol_version: E2EE_PROTOCOL_VERSION,
            sequence: 0,
            ciphertext: "A".repeat(*length),
            timestamp: Timestamp::now_utc(),
            content_type: E2EEContentType::MlsCommit,
            group_id: None,
            epoch: None,
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            control: false,
            scope,
        })
        .collect();
    db.insert_e2ee_envelopes(&rows).await.expect("the rows");
}

/// Two people whose text mailboxes are full, one by count and one by bytes,
/// are let into a text channel: the commits win, and nothing more waits for
/// them there. Both still join the call with everything it sends them, and
/// every private message is queued.
///
/// Controls: the count over both mailboxes, or the ordinary limits for the
/// text one (more is queued for the first), or no byte check (more is queued
/// for the second).
#[test]
fn a_full_text_mailbox_keeps_nobody_out_of_a_call() {
    rt().block_on(async {
        let world = Box::pin(World::new(SMALL)).await;
        let friend = &world.settled()[1];
        let (by_count, by_bytes) = (&world.joining()[0], &world.joining()[1]);

        let depth = MAX_TEXT_QUEUE_DEPTH as usize;
        fill_text_mailbox(world.db(), &by_count.devices[0], &vec![4; depth]).await;
        let part = MAX_TEXT_QUEUE_BYTES as usize / 4;
        fill_text_mailbox(world.db(), &by_bytes.devices[0], &[part; 4]).await;

        for (person, waiting) in [(by_count, depth as u64), (by_bytes, 4)] {
            let device = &person.devices[0];
            world.admit_to_text(0, &[device]).await;
            assert_eq!(world.waiting(device, E2EEMailbox::Text).await, waiting);

            assert_eq!(world.waiting(device, E2EEMailbox::Ordinary).await, 0);
            world.join_call(device).await;
            assert_eq!(
                world.waiting(device, E2EEMailbox::Ordinary).await,
                1 + CALL_UPDATES as u64
            );

            world.befriend(&friend.user, &person.user).await;
            world
                .send_private_messages(&friend.devices[0], person, PRIVATE_MESSAGES)
                .await;
            assert_eq!(
                world.waiting(device, E2EEMailbox::Ordinary).await,
                1 + (CALL_UPDATES as u64) + PRIVATE_MESSAGES as u64
            );
        }
    });
}

/// With both mailboxes of a device full, the one read a connection makes
/// returns every envelope of either, each once. 1024 is that read's limit;
/// `two_full_mailboxes_fit_one_connection` pins it in the socket's code.
///
/// Controls: a read of one mailbox only; a limit of 512 there.
#[test]
fn two_full_mailboxes_are_handed_over_in_one_read() {
    rt().block_on(async {
        let world = Box::pin(World::new(SMALL)).await;
        let device = &world.settled()[0].devices[1];
        let (ordinary, text) = (MAX_QUEUE_DEPTH as usize, MAX_TEXT_QUEUE_DEPTH as usize);
        fill_mailbox(world.db(), device, None, &vec![4; ordinary]).await;
        fill_text_mailbox(world.db(), device, &vec![4; text]).await;

        let handed = world
            .db()
            .fetch_e2ee_envelopes(&device.device.user_id, &device.device.device_id, 1024)
            .await
            .expect("the envelopes");
        let distinct: BTreeSet<&str> = handed.iter().map(|row| row.id.as_str()).collect();
        assert_eq!((handed.len(), distinct.len()), (960, 960));
        let of_text = handed
            .iter()
            .filter(|row| row.scope == Some(EnvelopeScope::Text))
            .count();
        assert_eq!((handed.len() - of_text, of_text), (ordinary, text));
    });
}

/// What a full text mailbox had no room for is not lost. A member's device
/// reads the commits it missed from the stored ones, every one of them and
/// as they were sent, and a device that was let in reads its Welcome from
/// its own route.
///
/// Controls: a commit fetch that starts after `from_epoch`; store no Welcome
/// with the commit.
#[test]
fn text_that_found_no_room_is_read_from_the_stored_commits() {
    rt().block_on(async {
        let world = Box::pin(World::new(SMALL)).await;
        let text = &world.texts[0];
        let offline = &world.settled()[0].devices[1];
        let let_in: Vec<&Device> = world.joining()[0].devices.iter().collect();
        for device in [offline, let_in[0]] {
            let full = vec![4; MAX_TEXT_QUEUE_DEPTH as usize];
            fill_text_mailbox(world.db(), device, &full).await;
        }

        let before = world.group(&text.group_id).await.current_epoch;
        world.admit_to_text(0, &let_in).await;
        for device in [offline, let_in[0]] {
            assert_eq!(
                world.waiting(device, E2EEMailbox::Text).await,
                MAX_TEXT_QUEUE_DEPTH,
                "nothing found room"
            );
        }

        let missed = world
            .get(
                offline,
                &format!(
                    "/mls/groups/{}/commits?from_epoch={}",
                    text.group_id,
                    before + 1
                ),
            )
            .await;
        assert_eq!(missed.status, Status::Ok, "{}", missed.body);
        let commits = missed.body["commits"].as_array().expect("the commits");
        assert_eq!(commits.len(), let_in.len());
        for (index, commit) in commits.iter().enumerate() {
            let epoch = before + 1 + index as i64;
            assert_eq!(commit["epoch"], epoch);
            assert_eq!(commit["commit"], world.text_commit(text, epoch).await);
        }
        assert_eq!(
            missed.body["current_epoch"],
            before + let_in.len() as i64,
            "nothing after them is missing"
        );

        let welcome = world
            .get(
                let_in[0],
                &format!(
                    "/mls/groups/{}/welcome?device_id={}",
                    text.group_id, let_in[0].device.device_id
                ),
            )
            .await;
        assert_eq!(welcome.status, Status::Ok, "{}", welcome.body);
        assert_eq!(welcome.body["epoch"], before + 1);
        assert_eq!(
            welcome.body["welcome"],
            STANDARD_NO_PAD.encode(b"opaque welcome")
        );
    });
}

/// What one person may claim from another in a minute is one number for text
/// channels and calls together. Letting a person's four devices into ten text
/// channels takes 40 of the 60; the 20 left are calls', and with those used
/// every further claim for that person by the same one is refused, in a text
/// channel and in a call. Somebody else's claims are not touched.
///
/// The 60 count for a minute, and the 16 requests up to the refusal are over
/// long before that. If they ever are not, the test says so instead of failing
/// for another reason.
///
/// Controls: a limit per group only (the last text claim goes through); the
/// limit at 40 (the first call claim is refused).
#[test]
fn text_and_call_claims_share_one_limit() {
    rt().block_on(async {
        let world = Box::pin(World::new(Shape {
            people: 4,
            devices: 4,
            channels: 10,
            joining: 2,
        }))
        .await;
        let limit = revolt_config::config()
            .await
            .features
            .protected_channels
            .key_package_claims_per_minute() as usize;
        assert_eq!(limit, 60);

        let owner = &world.people[0].devices[0];
        let person = &world.joining()[0];
        let targets: Vec<v0::MlsMemberDevice> = person.devices.iter().map(Device::v0).collect();

        let started = Instant::now();
        for text in &world.texts {
            let answer = world.claim(owner, &text.group_id, targets.clone()).await;
            assert_eq!(answer.status, Status::Ok, "a text claim: {}", answer.body);
        }
        let for_calls = limit - world.texts.len() * targets.len();
        assert_eq!(for_calls, 20);

        // As often as one device may be claimed for one group
        assert_eq!(
            for_calls,
            targets.len() * MAX_CLAIMS_PER_TARGET_PER_MINUTE,
            "the claims below use up exactly what is left"
        );
        for _ in 0..MAX_CLAIMS_PER_TARGET_PER_MINUTE {
            let answer = world.claim(owner, &world.call_id, targets.clone()).await;
            assert_eq!(answer.status, Status::Ok, "a call claim: {}", answer.body);
        }

        // Each device was claimed once for this group, so only the shared
        // limit can refuse it
        let text = &world.texts[0];
        let answer = world
            .claim(owner, &text.group_id, vec![targets[0].clone()])
            .await;
        assert!(
            started.elapsed().as_secs() < 60,
            "the first claims no longer count: {:?}",
            started.elapsed()
        );
        assert!(
            answer.is_claim_limit(),
            "{}: {}",
            answer.status,
            answer.body
        );

        let other = world.joining()[1].devices[0].v0();
        let answer = world.claim(owner, &world.call_id, vec![other]).await;
        assert_eq!(answer.status, Status::Ok, "another person: {}", answer.body);
        let another = &world.settled()[1].devices[0];
        let answer = world
            .claim(another, &world.call_id, vec![targets[0].clone()])
            .await;
        assert_eq!(
            answer.status,
            Status::Ok,
            "another claimer: {}",
            answer.body
        );
    });
}

/// All claims of one login share one request limit, whatever they are for,
/// because the path does not say. A device that claims without a pause is
/// refused for the rest of the window, for a call as well; its other
/// requests of the call, and everybody else's claims, still go through. So an
/// app that lets many devices into text channels has to leave room.
///
/// The window is used up in the limiter itself, not by sending 120 requests
/// within ten seconds.
///
/// Controls: claims in the bucket of the `/mls` routes that name no group
/// (the first claim is not refused); the commit route in the claims' bucket,
/// or in the one of those routes (the commit is refused).
#[test]
fn a_flood_of_claims_holds_up_only_that_logins_claims() {
    rt().block_on(async {
        let world = Box::pin(World::new(SMALL)).await;
        let owner = &world.people[0].devices[0];
        let joiner = &world.joining()[0].devices[0];

        // What it may ask of `/mls` outside the groups is used up as well
        assert_eq!(world.use_up(owner, ("mls", None)), 60);
        assert_eq!(world.use_up(owner, ("mls_claim", None)), 120);
        for group_id in [&world.texts[0].group_id, &world.call_id] {
            let answer = world.claim(owner, group_id, vec![joiner.v0()]).await;
            assert!(answer.is_request_limit(), "{}", answer.status);
            assert_eq!(answer.limit, Some(120));
        }

        let another = &world.settled()[1].devices[0];
        let answer = world
            .claim(another, &world.call_id, vec![joiner.v0()])
            .await;
        assert_eq!(answer.status, Status::Ok, "{}", answer.body);
        let answer = world
            .commit(
                owner,
                &world.call_id,
                1,
                STANDARD_NO_PAD.encode(b"opaque call commit"),
                vec![joiner.v0()],
            )
            .await;
        assert_eq!(answer.status, Status::Ok, "{}", answer.body);
    });
}
