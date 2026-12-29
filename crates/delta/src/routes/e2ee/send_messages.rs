use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use iso8601_timestamp::Timestamp;
use revolt_config::E2EEFeatures;
use revolt_database::{
    e2ee_claim_lock::{self, LockError},
    events::client::EventV1,
    util::antispam,
    Channel, Database, E2EEDmMark, E2EEEnvelope, E2EEMailbox, Referral, ReferralActivity,
    RelationshipStatus, Session, User, AMQP, E2EE_PROTOCOL_VERSION,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use ulid::Ulid;

use super::{
    MAX_CIPHERTEXT_LENGTH, MAX_CONTROL_CIPHERTEXT_LENGTH, MAX_ENVELOPES_PER_REQUEST,
    MAX_QUEUE_DEPTH,
};

/// # Send E2EE Messages
///
/// Submit encrypted envelopes for relay — one per recipient device (fan-out
/// includes the sender's other devices so all devices see sent messages).
///
/// The sender identity on every envelope is stamped server-side from the
/// authenticated session; the sending device must be one of the sender's
/// registered devices. Envelopes are queued until the recipient device
/// acknowledges delivery over the events connection, and swept by TTL for
/// dead devices.
///
/// Returns a per-envelope receipt: senders MUST tear down sessions to
/// devices reported as unknown (events alone cannot reach offline peers).
///
/// `mark_dm` (direct-message text only) names the direct message the send
/// is in. While `[features.e2ee] dm_mark` is on:
/// - It is checked before anything is queued: the channel must be a direct
///   message of exactly two accounts, one of them the sender and the other
///   among this send's recipients. Anything else, a missing channel
///   included, refuses the whole send with `FailedValidation`.
/// - Once at least one envelope for the other account is queued, the direct
///   message is marked encrypted (kept as it is when it already was). Own
///   devices alone never mark it. A failed mark write never fails the send.
///
/// Off, `mark_dm` is not read at all.
///
/// `mark_dm` is an input to the server's plain-write check only: an app
/// never takes its own encrypted state for a conversation from the server's
/// marks, and a missing mark never means plain text is allowed. A plain
/// `POST /channels/{id}/messages` into the direct message from a session
/// bound to one of the author's devices ends the mark, so an app sends
/// plain text there only after the person chose plain text.
///
/// The generic push: for a send that carries an accepted `mark_dm` (direct
/// message text) while `dm_mark` and `claim_lock` are both on, a recipient
/// is pushed unless one of its devices holds a live claim. Every other send
/// on this route (no `mark_dm`, groups, either switch off) pushes a
/// recipient unless it is online, as before. A control send
/// (`POST /e2ee/messages/control`) never pushes.
#[openapi(tag = "E2EE")]
#[post("/messages", data = "<data>")]
pub async fn send_messages(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    session: Session,
    data: Json<v0::DataSendE2EEMessages>,
) -> Result<Json<v0::ResponseSendE2EEMessages>> {
    relay(db, amqp, user, session, data, false).await
}

/// # Send E2EE Control Messages
///
/// Submit encrypted control envelopes (message status receipts, delete for
/// everyone) for relay. The body, the checks and the delivery are those of
/// `POST /e2ee/messages`, with these differences only: no push notification
/// is sent to offline recipients, no referral activity is counted, the
/// request has its own rate limit, and each ciphertext is capped far below
/// the general limit. Every envelope is delivered with `control: true`.
/// `mark_dm` is not read here (a control is not direct-message text): it
/// neither marks the direct message nor is checked, whatever it names.
///
/// Control-ness comes from this path alone; nothing in the body sets it. It
/// is a server-side hint, never authenticated: the recipient decides what an
/// envelope is from its ciphertext. The anti-spam checks apply as to any
/// send: a paused sender reaches only friends and shared-group co-members,
/// and every other recipient is counted by the fan-out signal.
#[openapi(tag = "E2EE")]
#[post("/messages/control", data = "<data>")]
pub async fn send_control_messages(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    session: Session,
    data: Json<v0::DataSendE2EEMessages>,
) -> Result<Json<v0::ResponseSendE2EEMessages>> {
    relay(db, amqp, user, session, data, true).await
}

/// Both routes. `control` is set by the route that was called, never from
/// the request body.
async fn relay(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    session: Session,
    data: Json<v0::DataSendE2EEMessages>,
    control: bool,
) -> Result<Json<v0::ResponseSendE2EEMessages>> {
    super::require_e2ee_enabled().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let data = data.into_inner();

    if data.protocol_version != E2EE_PROTOCOL_VERSION {
        return Err(create_error!(FailedValidation {
            error: format!("unsupported protocol version (expected {E2EE_PROTOCOL_VERSION})")
        }));
    }

    if data.envelopes.is_empty() || data.envelopes.len() > MAX_ENVELOPES_PER_REQUEST {
        return Err(create_error!(FailedValidation {
            error: format!("between 1 and {MAX_ENVELOPES_PER_REQUEST} envelopes per request")
        }));
    }

    if data.envelopes.iter().any(|envelope| {
        envelope.ciphertext.is_empty() || envelope.ciphertext.len() > MAX_CIPHERTEXT_LENGTH
    }) {
        return Err(create_error!(PayloadTooLarge));
    }

    // A control is small (see the cap). Refused whole, before anything is
    // read or queued, like any other oversize envelope
    if control
        && data
            .envelopes
            .iter()
            .any(|envelope| envelope.ciphertext.len() > MAX_CONTROL_CIPHERTEXT_LENGTH)
    {
        return Err(create_error!(PayloadTooLarge));
    }

    // The sending device must be registered to the authenticated sender,
    // AND the calling session must be bound to that device (design §8:
    // web/stolen session tokens cannot act as an E2EE device)
    let sending_identity = db
        .fetch_e2ee_identity(&user.id, &data.device_id)
        .await
        .map_err(|_| {
            create_error!(FailedValidation {
                error: "sending device is not registered".to_string()
            })
        })?;
    sending_identity.assert_bound_session(&session.id)?;

    // Every distinct recipient user must be DM-eligible (a blocked sender
    // can neither deliver envelopes nor probe device inventories); sending
    // to your own devices is always permitted
    let recipient_user_ids: HashSet<String> = data
        .envelopes
        .iter()
        .map(|envelope| envelope.recipient_user_id.clone())
        .filter(|id| id != &user.id)
        .collect();

    // Anti-spam DM pause. Metadata only: decided from each envelope's
    // `recipient_user_id` plus the server's own relationship and channel
    // data. No other envelope field is read for it. The copy-paste detector
    // never sees E2EE sends; only the fan-out signal below does, and it gets
    // the recipient ids alone.
    let dm_pause_enforced =
        antispam::dm_pause_enforced(&revolt_config::config().await.features.antispam, &user);

    let mut recipient_users = HashMap::new();
    for recipient_id in &recipient_user_ids {
        let recipient = db.fetch_user(recipient_id).await?;

        // Friend-eligible OR shared-group co-member (slice 5). DELIVERY
        // allows blocked co-members (E2EE must not be weaker OR stronger
        // than plaintext group behaviour); bundle/device FETCH between
        // blocked pairs stays refused in fetch_keys/fetch_devices (§2.6).
        super::require_e2ee_deliver_eligible(db, &user, &recipient).await?;

        // While the caller's DMs are paused, only friends and shared-group
        // co-members may still receive envelopes. There is no "peer
        // replied" exemption (the server cannot see E2EE replies). Like an
        // ineligible recipient, one refused recipient refuses the whole
        // request before anything is queued. The caller's own devices
        // never reach this loop (filtered above).
        if dm_pause_enforced
            && !matches!(
                user.relationship_with(recipient_id),
                RelationshipStatus::Friend
            )
            && !super::users_share_group(db, &user.id, recipient_id).await?
        {
            return Err(create_error!(DirectMessagesPaused));
        }

        recipient_users.insert(recipient_id.clone(), recipient);
    }

    // The node's E2EE switches, read once for the mark and the push below
    let e2ee_config = revolt_config::config().await.features.e2ee;

    // The direct message this send marks. Off, `mark_dm` is not read, and a
    // control send never reads it either (it is not direct-message text, so
    // it neither marks nor changes the push rule). A channel it may not name
    // refuses the whole send, before anything is queued
    let marked_dm = match data.mark_dm.as_deref() {
        Some(channel_id) if e2ee_config.dm_mark && !control => {
            Some(dm_to_mark(db, &user.id, channel_id, &recipient_user_ids).await?)
        }
        _ => None,
    };

    // Only a send that carries an accepted `mark_dm` (direct-message text)
    // may use the live-claim rule; every other send keeps presence
    let push_rule = PushRule::for_config(&e2ee_config, marked_dm.is_some());

    let mut receipts = vec![];
    let mut accepted = vec![];

    // Queue depths seeded from the database once per recipient device, then
    // tracked across the request — the cap must hold against envelopes
    // accepted earlier in this same request, not just already-queued ones
    let mut queue_depths: HashMap<(String, String), u64> = HashMap::new();

    // One instant for the whole send. Every copy shares the first 10 ULID
    // chars (the millisecond), so a padded client ack (`id[..10]` + 16 "Z")
    // covers every device's copy; the random suffix keeps ids unique.
    // e2ee-core never targets one device twice per request, so per-device
    // drain order is unaffected.
    let issued_at = SystemTime::now();

    for envelope in data.envelopes {
        // Unknown / revoked recipient device: report it so the sender tears
        // down the session (invariant: device changes are loud)
        if db
            .fetch_e2ee_identity(&envelope.recipient_user_id, &envelope.recipient_device_id)
            .await
            .is_err()
        {
            receipts.push(v0::E2EEDeliveryReceipt {
                recipient_user_id: envelope.recipient_user_id,
                recipient_device_id: envelope.recipient_device_id,
                status: v0::E2EEDeliveryStatus::UnknownDevice,
            });
            continue;
        }

        // Per-device queue-depth cap: a dead device fills its own queue
        // without affecting the user's live devices. What waits for the
        // text side of protected channels has its own limit and never
        // counts here
        let depth_key = (
            envelope.recipient_user_id.clone(),
            envelope.recipient_device_id.clone(),
        );

        if !queue_depths.contains_key(&depth_key) {
            let stored = db
                .count_e2ee_envelopes_in(
                    &envelope.recipient_user_id,
                    &envelope.recipient_device_id,
                    E2EEMailbox::Ordinary,
                )
                .await?;
            queue_depths.insert(depth_key.clone(), stored);
        }

        let depth = queue_depths
            .get_mut(&depth_key)
            .expect("seeded immediately above");

        if *depth >= MAX_QUEUE_DEPTH {
            receipts.push(v0::E2EEDeliveryReceipt {
                recipient_user_id: envelope.recipient_user_id,
                recipient_device_id: envelope.recipient_device_id,
                status: v0::E2EEDeliveryStatus::QueueFull,
            });
            continue;
        }

        *depth += 1;

        let queued = E2EEEnvelope {
            id: Ulid::from_datetime(issued_at).to_string(),
            recipient_user_id: envelope.recipient_user_id.clone(),
            recipient_device_id: envelope.recipient_device_id.clone(),
            // Sender stamped from the session, never from the payload
            sender_user_id: user.id.clone(),
            sender_device_id: data.device_id.clone(),
            protocol_version: data.protocol_version,
            sequence: envelope.sequence,
            ciphertext: envelope.ciphertext,
            timestamp: Timestamp::from(issued_at),
            // Client envelope submission is olm-only: MLS envelope types are
            // minted exclusively by the /mls commit fan-out (server-side)
            content_type: revolt_database::E2EEContentType::Olm,
            group_id: None,
            epoch: None,
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            // From the route, never from the payload
            control,
            scope: None,
        };

        receipts.push(v0::E2EEDeliveryReceipt {
            recipient_user_id: envelope.recipient_user_id,
            recipient_device_id: envelope.recipient_device_id,
            status: v0::E2EEDeliveryStatus::Queued {
                id: queued.id.clone(),
            },
        });

        accepted.push(queued);
    }

    // Queue first, then push live: an envelope is never push-only. Clients
    // dedup the drain-vs-live-push race by envelope id.
    db.insert_e2ee_envelopes(&accepted).await?;

    // The direct message is encrypted once an envelope for the other account
    // is queued; the sender's own devices alone do not count. The envelopes
    // are stored already, so a failed write never fails the send
    if let Some(dm) = marked_dm {
        if accepted
            .iter()
            .any(|envelope| envelope.recipient_user_id == dm.peer_id)
        {
            let mark = E2EEDmMark {
                id: dm.id,
                recipients: dm.recipients,
                marked_at: Timestamp::from_unix_timestamp_ms(
                    Timestamp::now_utc().to_unix_timestamp_ms(),
                ),
            };
            if let Err(error) = db.set_e2ee_dm_mark(&mark).await {
                revolt_config::capture_error(&error);
            }
        }
    }

    // Only a send that reached another user counts as a message; envelopes
    // addressed solely to the sender's own devices do not
    let reached_other_user = accepted
        .iter()
        .any(|envelope| envelope.recipient_user_id != user.id);

    // Other users with at least one envelope queued in this request
    let delivered_recipient_ids: HashSet<String> = accepted
        .iter()
        .map(|envelope| envelope.recipient_user_id.clone())
        .filter(|id| id != &user.id)
        .collect();

    // Fan-out signal for encrypted DMs, off the request path: it never fails
    // or delays the send. It gets the sender and the delivered recipient ids
    // only (the sender's own devices are not in the set), never an envelope,
    // its ciphertext or its size. Off unless `e2ee_fanout_enabled` (and
    // `dm_dupe_enabled`): then nothing is cloned or spawned. A control send
    // is observed too: its strangers count, and one answering a stranger
    // who wrote first is never taken as a reply.
    if reached_other_user {
        let antispam_config = revolt_config::config().await.features.antispam;
        if antispam_config.e2ee_fanout_active() {
            let db = db.inner().clone();
            let user = user.clone();
            tokio::spawn(async move {
                antispam::observe_e2ee_fanout(
                    &db,
                    &antispam_config,
                    &user,
                    &delivered_recipient_ids,
                    control,
                )
                .await;
            });
        }
    }

    let mut notified = HashSet::new();
    for envelope in accepted {
        let recipient_user_id = envelope.recipient_user_id.clone();

        EventV1::E2EEMessage(envelope.into())
            .private(recipient_user_id.clone())
            .await;

        // Push notification with no preview — "New message" only, to a
        // recipient the rule finds away (see `PushRule`); own devices are
        // not notified about own sends. A control (a receipt, a delete)
        // never buzzes anyone, whatever the rule says.
        if !control
            && recipient_user_id != user.id
            && notified.insert(recipient_user_id.clone())
            && push_wanted(db, push_rule, &recipient_user_id).await
        {
            if let Some(recipient) = recipient_users.get(&recipient_user_id) {
                amqp.generic_message(
                    recipient,
                    "Acutest".to_string(),
                    "New message".to_string(),
                    None,
                )
                .await
                .ok();
            }
        }
    }

    // A control is not a message the sender wrote
    if reached_other_user && !control {
        Referral::record_activity(db, &user, ReferralActivity::Message).await;
    }

    Ok(Json(v0::ResponseSendE2EEMessages { receipts }))
}

/// The direct message a send marks, as stored, and its account other than
/// the sender
struct MarkedDm {
    id: String,
    recipients: Vec<String>,
    peer_id: String,
}

/// The direct message `channel_id` when a send from `sender_id` to
/// `recipient_user_ids` (the sender's own id not among them) may mark it: a
/// direct message of exactly two distinct accounts, one of them the sender
/// and the other among the recipients. A missing channel, another kind of
/// channel, a direct message of other accounts and one whose other account
/// gets nothing from this send are the same `FailedValidation`, so the
/// answer tells nothing about channels the sender is not in. A database
/// error other than a missing channel is returned as it is.
async fn dm_to_mark(
    db: &Database,
    sender_id: &str,
    channel_id: &str,
    recipient_user_ids: &HashSet<String>,
) -> Result<MarkedDm> {
    let invalid = || {
        create_error!(FailedValidation {
            error: "mark_dm must name a direct message with the recipient".to_string()
        })
    };

    let channel = match db.fetch_channel(channel_id).await {
        Ok(channel) => channel,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return Err(invalid()),
        Err(error) => return Err(error),
    };

    let Channel::DirectMessage { id, recipients, .. } = channel else {
        return Err(invalid());
    };

    let peer_id = match recipients.as_slice() {
        [first, second] if first != second && first == sender_id => second.clone(),
        [first, second] if first != second && second == sender_id => first.clone(),
        _ => return Err(invalid()),
    };

    if !recipient_user_ids.contains(&peer_id) {
        return Err(invalid());
    }

    Ok(MarkedDm {
        id,
        recipients,
        peer_id,
    })
}

/// How a send decides which recipients get the generic push
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushRule {
    /// Pushed unless the account is online (presence). The rule for every
    /// send without an accepted `mark_dm` (groups, own devices), and for
    /// every send while `[features.e2ee] dm_mark` or the claim lock is off.
    /// Control sends never push, so no rule applies to them
    Presence,
    /// Pushed unless one of the account's devices holds a live claim: an
    /// account online only where it cannot decrypt (the web) is pushed.
    /// Direct-message text only (a send with an accepted `mark_dm`)
    LiveClaim,
}

impl PushRule {
    /// The rule for one send: `marks_dm` is whether the send carries a
    /// `mark_dm` the route accepted (never true while `dm_mark` is off)
    fn for_config(cfg: &E2EEFeatures, marks_dm: bool) -> PushRule {
        if marks_dm && cfg.dm_mark && cfg.claim_lock {
            PushRule::LiveClaim
        } else {
            PushRule::Presence
        }
    }
}

/// Whether `recipient_id` gets the generic push for this send
async fn push_wanted(db: &Database, rule: PushRule, recipient_id: &str) -> bool {
    match rule {
        PushRule::Presence => !revolt_presence::is_online(recipient_id).await,
        PushRule::LiveClaim => push_unless_live_claim(db, recipient_id).await,
    }
}

/// [`PushRule::LiveClaim`]: reads the account's devices, then their claim
/// locks in turn until one decides (see [`claim_read_decides`])
async fn push_unless_live_claim(db: &Database, recipient_id: &str) -> bool {
    let devices = match db.fetch_e2ee_identities(recipient_id).await {
        Ok(devices) => devices,
        Err(error) => {
            log::warn!(
                "E2EE push sent without a claim read: recipient={} devices unreadable: {:?}",
                recipient_id,
                error.error_type
            );
            return push_for_claim_reads(None);
        }
    };

    let mut reads = Vec::with_capacity(devices.len());
    for device in devices {
        let key = e2ee_claim_lock::lock_key(recipient_id, &device.device_id);
        let read = e2ee_claim_lock::holder(&key).await;
        let decided = claim_read_decides(&read).is_some();
        reads.push(read);
        if decided {
            break;
        }
    }

    push_for_claim_reads(Some(reads.as_slice()))
}

/// One read of a device's claim lock: the holder, if any
type ClaimRead = std::result::Result<Option<String>, LockError>;

/// What one read of a device's claim lock says about the push: a live claim
/// means no push (that device gets the event), a failed read means push (an
/// extra notification beats a missed one, and the lock store that failed
/// is not asked again for the next device), no claim decides nothing
fn claim_read_decides(read: &ClaimRead) -> Option<bool> {
    match read {
        Ok(Some(_)) => Some(false),
        Ok(None) => None,
        Err(_) => Some(true),
    }
}

/// Whether to push, from the claim-lock reads of the account's devices in
/// the order they were read (`None`: the device list could not be read,
/// which pushes). The first read that decides wins; with none, push
fn push_for_claim_reads(reads: Option<&[ClaimRead]>) -> bool {
    match reads {
        None => true,
        Some(reads) => reads.iter().find_map(claim_read_decides).unwrap_or(true),
    }
}

/// Route tests for `mark_dm`, unit tests for the push rule. A case that
/// changes a config switch is its own `#[test]`: `overwrite_config` runs
/// once per process (nextest).
///
/// `e2ee/tests.rs` (`e2ee_pause_gate_reads_no_envelope_content`) pins this
/// whole file's text, this module included, comments cut: no `let` here
/// binds a tuple pattern or a name starting with `user`, and none of the
/// names that pin counts appears.
#[cfg(test)]
mod mark_dm_tests {
    use std::future::Future;

    use revolt_config::E2EEFeatures;
    use revolt_database::{
        e2ee_claim_lock::LockError, Channel, E2EEContentType, E2EEDmMark, E2EEEnvelope,
        EnvelopeScope, RelationshipStatus, User, E2EE_PROTOCOL_VERSION,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Status};
    use serde_json::Value;

    use super::{claim_read_decides, push_for_claim_reads, ClaimRead, PushRule};
    use crate::routes::e2ee_only_scan_tests::without_test_modules;
    use crate::util::test::{
        rt, without_comments, without_whitespace, EncryptedUser, TestE2EEDevice, TestHarness,
    };

    const INVALID: &str = "mark_dm must name a direct message with the recipient";

    /// Run `case` with E2EE on and `[features.e2ee] dm_mark` as given
    fn with_dm_mark(dm_mark: bool, case: impl Future<Output = ()>) {
        rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = true;
                settings.features.e2ee.dm_mark = dm_mark;
            })
            .await;
            Box::pin(case).await
        })
    }

    /// Friends: the delivery eligibility both drivers support
    async fn befriend(harness: &TestHarness, first: &User, second: &User) {
        first
            .clone()
            .apply_relationship(
                &harness.db,
                &mut second.clone(),
                RelationshipStatus::Friend,
                RelationshipStatus::Friend,
                None,
            )
            .await
            .expect("friendship");
    }

    /// A direct message between `first` and `second`, stored as such; its id
    async fn new_dm(harness: &TestHarness, first: &User, second: &User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: id.clone(),
                active: true,
                recipients: vec![first.id.clone(), second.id.clone()],
                last_message_id: None,
            })
            .await
            .expect("the direct message");
        id
    }

    /// A group of `owner` and `member`; its id
    async fn new_group(harness: &TestHarness, owner: &User, member: &User) -> String {
        Channel::create_group(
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
        .expect("the group")
        .id()
        .to_string()
    }

    /// A random device id no device has
    fn unknown_device() -> String {
        format!("{:032x}", rand::random::<u128>())
    }

    /// Another device of `owner`, bound to no session; its id
    async fn extra_device(harness: &TestHarness, owner: &User) -> String {
        let device_id = unknown_device();
        let device = TestE2EEDevice::new(&owner.id, &device_id, rand::random(), "unbound");
        harness
            .db
            .insert_e2ee_identity(&device.identity)
            .await
            .expect("`E2EEIdentity`");
        device_id
    }

    fn envelope(recipient_id: &str, device_id: &str) -> v0::DataE2EEEnvelope {
        v0::DataE2EEEnvelope {
            recipient_user_id: recipient_id.to_string(),
            recipient_device_id: device_id.to_string(),
            sequence: 1,
            ciphertext: "b3BhcXVl".to_string(),
        }
    }

    /// `POST /e2ee/messages` from `sender`'s device and session: the status
    /// and the JSON body (`Null` when there is none)
    async fn send(
        harness: &TestHarness,
        sender: &EncryptedUser,
        mark_dm: Option<&str>,
        envelopes: Vec<v0::DataE2EEEnvelope>,
    ) -> (Status, Value) {
        send_at(harness, "/e2ee/messages", sender, mark_dm, envelopes).await
    }

    /// As [`send`], to `path`
    async fn send_at(
        harness: &TestHarness,
        path: &str,
        sender: &EncryptedUser,
        mark_dm: Option<&str>,
        envelopes: Vec<v0::DataE2EEEnvelope>,
    ) -> (Status, Value) {
        let body = v0::DataSendE2EEMessages {
            mark_dm: mark_dm.map(str::to_string),
            device_id: sender.device.device_id.clone(),
            protocol_version: E2EE_PROTOCOL_VERSION,
            envelopes,
        };
        let response = TestHarness::with_session(
            sender.session.clone(),
            harness
                .client
                .post(path.to_string())
                .header(ContentType::JSON)
                .body(serde_json::to_string(&body).expect("the body")),
        )
        .await;
        let status = response.status();
        let body = response
            .into_string()
            .await
            .and_then(|body| serde_json::from_str(&body).ok())
            .unwrap_or(Value::Null);
        (status, body)
    }

    /// The receipt statuses of a send, in order
    fn statuses(body: &Value) -> Vec<String> {
        body["receipts"]
            .as_array()
            .expect("receipts")
            .iter()
            .map(|receipt| receipt["status"].as_str().expect("a status").to_string())
            .collect()
    }

    async fn queued(harness: &TestHarness, recipient_id: &str, device_id: &str) -> usize {
        harness
            .db
            .fetch_e2ee_envelopes(recipient_id, device_id, 10)
            .await
            .expect("the queue")
            .len()
    }

    async fn stored_mark(harness: &TestHarness, channel_id: &str) -> Option<E2EEDmMark> {
        harness
            .db
            .fetch_e2ee_dm_mark(channel_id)
            .await
            .expect("the mark read")
    }

    /// Fill `device_id`'s queue to the cap directly
    async fn fill_queue(
        harness: &TestHarness,
        sender: &EncryptedUser,
        owner: &str,
        device_id: &str,
    ) {
        let full: Vec<E2EEEnvelope> = (0..super::MAX_QUEUE_DEPTH)
            .map(|sequence| E2EEEnvelope {
                id: ulid::Ulid::new().to_string(),
                recipient_user_id: owner.to_string(),
                recipient_device_id: device_id.to_string(),
                sender_user_id: sender.user.id.clone(),
                sender_device_id: sender.device.device_id.clone(),
                protocol_version: E2EE_PROTOCOL_VERSION,
                sequence,
                ciphertext: "AAAA".to_string(),
                timestamp: iso8601_timestamp::Timestamp::now_utc(),
                content_type: E2EEContentType::Olm,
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
        harness
            .db
            .insert_e2ee_envelopes(&full)
            .await
            .expect("the full queue");
    }

    /// A private message is queued for a device whose text mailbox holds as
    /// many rows as an ordinary one may; the ordinary mailbox keeps its own
    /// limit. Rows with no scope count toward it.
    ///
    /// Control: `count_e2ee_envelopes` back in the route answers
    /// `QueueFull` to the first send.
    #[test]
    fn a_text_backlog_never_refuses_a_message() {
        with_dm_mark(false, a_text_backlog_never_refuses_a_message_case())
    }

    async fn a_text_backlog_never_refuses_a_message_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        befriend(&harness, &alice.user, &bob.user).await;
        fill_queue(&harness, &alice, &bob.user.id, &bob.device.device_id).await;

        // Turn the backlog into text rows: 512 of them, above the 448 the
        // text mailbox takes
        let mut rows = harness
            .db
            .fetch_e2ee_envelopes(&bob.user.id, &bob.device.device_id, 1024)
            .await
            .expect("the queue");
        for row in &mut rows {
            assert!(harness
                .db
                .delete_e2ee_envelope(&row.id, &bob.user.id, &bob.device.device_id)
                .await
                .expect("the delete"));
            row.scope = Some(EnvelopeScope::Text);
        }
        harness
            .db
            .insert_e2ee_envelopes(&rows)
            .await
            .expect("the text rows");

        let message = || vec![envelope(&bob.user.id, &bob.device.device_id)];
        let answer = send(&harness, &alice, None, message()).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(statuses(&answer.1), ["Queued"]);

        fill_queue(&harness, &alice, &bob.user.id, &bob.device.device_id).await;
        let answer = send(&harness, &alice, None, message()).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(statuses(&answer.1), ["QueueFull"]);
    }

    #[test]
    fn a_send_that_reaches_the_peer_marks_the_dm() {
        with_dm_mark(true, a_send_that_reaches_the_peer_marks_the_dm_case())
    }

    /// With `dm_mark` on, a send naming its direct message whose envelope to
    /// the other account is queued marks it, with the channel's two accounts
    /// as stored; a second marked send keeps the mark as it was. Another
    /// direct message of the sender stays unmarked.
    ///
    /// Control: dropping the `set_e2ee_dm_mark` call leaves no mark.
    async fn a_send_that_reaches_the_peer_marks_the_dm_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        let carol = harness.new_encrypted_user(false).await;
        befriend(&harness, &alice.user, &bob.user).await;
        let a_b = new_dm(&harness, &alice.user, &bob.user).await;
        let a_c = new_dm(&harness, &alice.user, &carol.user).await;
        let own = extra_device(&harness, &alice.user).await;

        let answer = send(
            &harness,
            &alice,
            Some(a_b.as_str()),
            vec![
                envelope(&bob.user.id, &bob.device.device_id),
                envelope(&alice.user.id, &own),
            ],
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(statuses(&answer.1), ["Queued", "Queued"]);

        let first = stored_mark(&harness, &a_b).await.expect("the DM is marked");
        assert_eq!(first.id, a_b);
        assert_eq!(
            first.recipients,
            [alice.user.id.clone(), bob.user.id.clone()]
        );
        assert_eq!(stored_mark(&harness, &a_c).await, None, "another DM");

        let answer = send(
            &harness,
            &alice,
            Some(a_b.as_str()),
            vec![envelope(&bob.user.id, &bob.device.device_id)],
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(stored_mark(&harness, &a_b).await, Some(first), "kept");
    }

    #[test]
    fn no_mark_without_an_envelope_queued_for_the_peer() {
        with_dm_mark(true, no_mark_without_an_envelope_queued_for_the_peer_case())
    }

    /// The send passes the check (the other account is a recipient) but no
    /// envelope for it is queued, only one for the sender's own device: the
    /// other account's device is unknown, or its queue is full. No mark.
    ///
    /// Control: marking whenever `mark_dm` passed the check, or on any
    /// queued envelope (own devices included), marks in both cases.
    async fn no_mark_without_an_envelope_queued_for_the_peer_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        befriend(&harness, &alice.user, &bob.user).await;
        let a_b = new_dm(&harness, &alice.user, &bob.user).await;
        let own = extra_device(&harness, &alice.user).await;

        let answer = send(
            &harness,
            &alice,
            Some(a_b.as_str()),
            vec![
                envelope(&bob.user.id, &unknown_device()),
                envelope(&alice.user.id, &own),
            ],
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(statuses(&answer.1), ["UnknownDevice", "Queued"]);
        assert_eq!(stored_mark(&harness, &a_b).await, None, "unknown device");

        fill_queue(&harness, &alice, &bob.user.id, &bob.device.device_id).await;
        let answer = send(
            &harness,
            &alice,
            Some(a_b.as_str()),
            vec![
                envelope(&bob.user.id, &bob.device.device_id),
                envelope(&alice.user.id, &own),
            ],
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(statuses(&answer.1), ["QueueFull", "Queued"]);
        assert_eq!(stored_mark(&harness, &a_b).await, None, "queue full");
    }

    #[test]
    fn a_mark_dm_it_may_not_name_refuses_the_send() {
        with_dm_mark(true, a_mark_dm_it_may_not_name_refuses_the_send_case())
    }

    /// `mark_dm` naming a missing channel, a group, a direct message of
    /// other accounts, the sender's direct message with an account that gets
    /// nothing from this send, or the sender's direct message on a send to
    /// its own devices only: the same `FailedValidation`, nothing queued for
    /// anyone, nothing marked.
    ///
    /// Controls: checking after the queue insert leaves envelopes queued;
    /// dropping the membership check passes "another pair's DM"; dropping the
    /// recipient check passes the last two; accepting any channel kind
    /// passes "a group".
    async fn a_mark_dm_it_may_not_name_refuses_the_send_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        let carol = harness.new_encrypted_user(false).await;
        befriend(&harness, &alice.user, &bob.user).await;
        befriend(&harness, &alice.user, &carol.user).await;
        let a_b = new_dm(&harness, &alice.user, &bob.user).await;
        let b_c = new_dm(&harness, &bob.user, &carol.user).await;
        let group = new_group(&harness, &alice.user, &bob.user).await;
        let own = extra_device(&harness, &alice.user).await;

        let to_bob = || envelope(&bob.user.id, &bob.device.device_id);
        for (mark_dm, envelopes, case) in [
            (ulid::Ulid::new().to_string(), vec![to_bob()], "missing"),
            (group.clone(), vec![to_bob()], "a group"),
            (b_c.clone(), vec![to_bob()], "another pair's DM"),
            (
                a_b.clone(),
                vec![envelope(&carol.user.id, &carol.device.device_id)],
                "the other account gets nothing",
            ),
            (
                a_b.clone(),
                vec![envelope(&alice.user.id, &own)],
                "own devices only",
            ),
        ] {
            let answer = send(&harness, &alice, Some(mark_dm.as_str()), envelopes).await;
            assert_eq!(answer.0, Status::BadRequest, "{}: {}", case, answer.1);
            assert_eq!(
                answer.1["type"], "FailedValidation",
                "{}: {}",
                case, answer.1
            );
            assert_eq!(answer.1["error"], INVALID, "{}: {}", case, answer.1);
        }

        for (recipient_id, device_id, case) in [
            (&bob.user.id, &bob.device.device_id, "bob"),
            (&carol.user.id, &carol.device.device_id, "carol"),
            (&alice.user.id, &own, "own device"),
        ] {
            assert_eq!(
                queued(&harness, recipient_id, device_id).await,
                0,
                "{}",
                case
            );
        }
        for channel_id in [&a_b, &b_c, &group] {
            assert_eq!(
                stored_mark(&harness, channel_id).await,
                None,
                "{}",
                channel_id
            );
        }
    }

    #[test]
    fn with_the_switch_off_mark_dm_is_ignored() {
        with_dm_mark(false, with_the_switch_off_mark_dm_is_ignored_case())
    }

    /// With `dm_mark` off, `mark_dm` is not read: a send naming its direct
    /// message queues and marks nothing, and one naming a channel it could
    /// not name (missing, a group) queues as it would without it.
    ///
    /// Control: reading `mark_dm` with the switch off marks the DM and
    /// refuses the other two.
    async fn with_the_switch_off_mark_dm_is_ignored_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        befriend(&harness, &alice.user, &bob.user).await;
        let a_b = new_dm(&harness, &alice.user, &bob.user).await;
        let group = new_group(&harness, &alice.user, &bob.user).await;

        for (mark_dm, case) in [
            (a_b.clone(), "its DM"),
            (ulid::Ulid::new().to_string(), "missing"),
            (group.clone(), "a group"),
        ] {
            let answer = send(
                &harness,
                &alice,
                Some(mark_dm.as_str()),
                vec![envelope(&bob.user.id, &bob.device.device_id)],
            )
            .await;
            assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
            assert_eq!(statuses(&answer.1), ["Queued"], "{}", case);
        }

        assert_eq!(
            queued(&harness, &bob.user.id, &bob.device.device_id).await,
            3
        );
        for channel_id in [&a_b, &group] {
            assert_eq!(
                stored_mark(&harness, channel_id).await,
                None,
                "{}",
                channel_id
            );
        }
    }

    #[test]
    fn a_control_send_never_reads_mark_dm() {
        with_dm_mark(true, a_control_send_never_reads_mark_dm_case())
    }

    /// With `dm_mark` on, a control send (`POST /e2ee/messages/control`)
    /// does not read `mark_dm`: naming its direct message marks nothing,
    /// and naming a channel it could not name (missing, a group) is not
    /// refused. Every envelope is queued as a control. The same body on
    /// `POST /e2ee/messages` then marks the direct message, so the switch
    /// is on and the check is live.
    ///
    /// Control: letting the control route read `mark_dm` marks the direct
    /// message and refuses the other two.
    async fn a_control_send_never_reads_mark_dm_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        befriend(&harness, &alice.user, &bob.user).await;
        let a_b = new_dm(&harness, &alice.user, &bob.user).await;
        let group = new_group(&harness, &alice.user, &bob.user).await;

        for (mark_dm, case) in [
            (a_b.clone(), "its DM"),
            (ulid::Ulid::new().to_string(), "missing"),
            (group.clone(), "a group"),
        ] {
            let answer = send_at(
                &harness,
                "/e2ee/messages/control",
                &alice,
                Some(mark_dm.as_str()),
                vec![envelope(&bob.user.id, &bob.device.device_id)],
            )
            .await;
            assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
            assert_eq!(statuses(&answer.1), ["Queued"], "{}", case);
        }

        assert_eq!(
            stored_mark(&harness, &a_b).await,
            None,
            "a control marks nothing"
        );
        let rows = harness
            .db
            .fetch_e2ee_envelopes(&bob.user.id, &bob.device.device_id, 10)
            .await
            .expect("the queue");
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| row.control), "queued as controls");

        let answer = send(
            &harness,
            &alice,
            Some(a_b.as_str()),
            vec![envelope(&bob.user.id, &bob.device.device_id)],
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert!(stored_mark(&harness, &a_b).await.is_some(), "text marks it");
    }

    fn live() -> ClaimRead {
        Ok(Some("session:connection".to_string()))
    }

    fn free() -> ClaimRead {
        Ok(None)
    }

    fn failed() -> ClaimRead {
        Err(LockError("timed out".to_string()))
    }

    /// The live-claim rule needs a send with an accepted `mark_dm` AND
    /// `dm_mark` AND `claim_lock`; any other combination keeps presence,
    /// a send without `mark_dm` on a node with both switches on included.
    ///
    /// Controls: a rule that ignores either switch fails its rows; one that
    /// ignores the send's `mark_dm` (decided from the switches alone) fails
    /// the `(true, true, false)` row.
    #[test]
    fn the_live_claim_rule_needs_a_marked_send_and_both_switches() {
        for (dm_mark, claim_lock, marks_dm, expected) in [
            (true, true, true, PushRule::LiveClaim),
            (true, true, false, PushRule::Presence),
            (true, false, true, PushRule::Presence),
            (true, false, false, PushRule::Presence),
            (false, true, true, PushRule::Presence),
            (false, true, false, PushRule::Presence),
            (false, false, true, PushRule::Presence),
            (false, false, false, PushRule::Presence),
        ] {
            let cfg = E2EEFeatures {
                dm_mark,
                claim_lock,
                ..Default::default()
            };
            assert_eq!(
                PushRule::for_config(&cfg, marks_dm),
                expected,
                "dm_mark {} claim_lock {} marks_dm {}",
                dm_mark,
                claim_lock,
                marks_dm
            );
        }
    }

    /// One read: a live claim says no push, a failed read says push, no
    /// claim says nothing.
    ///
    /// Control: swapping the first two arms fails both.
    #[test]
    fn one_claim_read_decides_or_passes() {
        assert_eq!(claim_read_decides(&live()), Some(false), "live");
        assert_eq!(claim_read_decides(&free()), None, "free");
        assert_eq!(claim_read_decides(&failed()), Some(true), "failed");
    }

    /// A live claim on any device suppresses the push when it is read first.
    ///
    /// Control: pushing regardless of claims (the presence rule's answer
    /// for an account online on the web only) fails every row.
    #[test]
    fn a_live_claim_suppresses_the_push() {
        for (reads, case) in [
            (vec![live()], "the only device"),
            (vec![free(), live()], "after a free device"),
            (vec![live(), failed()], "before a failed read"),
        ] {
            assert!(!push_for_claim_reads(Some(reads.as_slice())), "{}", case);
        }
    }

    /// No live claim pushes: no device, or no device holding a claim.
    ///
    /// Control: suppressing when nothing was found fails every row.
    #[test]
    fn no_live_claim_pushes() {
        for (reads, case) in [
            (vec![], "no device"),
            (vec![free()], "one free device"),
            (vec![free(), free()], "two free devices"),
        ] {
            assert!(push_for_claim_reads(Some(reads.as_slice())), "{}", case);
        }
    }

    /// A device list that could not be read pushes, and so does a failed
    /// lock read before any live claim was found.
    ///
    /// Controls: reading a failed lock as a live claim fails "a failed
    /// read"; reading it as no claim and going on fails "a failed read,
    /// then a live claim"; suppressing when the device list fails fails
    /// "devices unreadable".
    #[test]
    fn an_unreadable_lock_or_device_list_pushes() {
        assert!(push_for_claim_reads(None), "devices unreadable");
        for (reads, case) in [
            (vec![failed()], "a failed read"),
            (vec![free(), failed()], "a free device, then a failed read"),
            (vec![failed(), live()], "a failed read, then a live claim"),
        ] {
            assert!(push_for_claim_reads(Some(reads.as_slice())), "{}", case);
        }
    }

    /// The route decides each push through the rule, read once: presence is
    /// read in the `Presence` arm only, the claim lock in one place, the
    /// E2EE switches once per request, and the rule from the accepted
    /// `mark_dm` of this send.
    ///
    /// Controls: putting `!revolt_presence::is_online(..)` back in the
    /// route's push condition fails the first two assertions; picking the
    /// rule from the switches alone (`true` or no second argument) fails
    /// the last; dropping `!control` from the push condition fails the
    /// control assertion.
    #[test]
    fn the_route_pushes_through_the_rule() {
        let code = without_test_modules(&without_whitespace(&without_comments(include_str!(
            "send_messages.rs"
        ))));

        assert_eq!(
            code.matches("revolt_presence::is_online(").count(),
            1,
            "{code}"
        );
        assert!(
            code.contains("&&push_wanted(db,push_rule,&recipient_user_id).await"),
            "{code}"
        );
        // The rule decides only for a send that is not a control: a control
        // (`POST /e2ee/messages/control`) never pushes
        assert!(
            code.contains(
                "if!control&&recipient_user_id!=user.id&&notified.insert(recipient_user_id.clone())&&push_wanted(db,push_rule,&recipient_user_id).await"
            ),
            "{code}"
        );
        assert!(
            code.contains("PushRule::Presence=>!revolt_presence::is_online(recipient_id).await,"),
            "{code}"
        );
        assert_eq!(
            code.matches("e2ee_claim_lock::holder(").count(),
            1,
            "{code}"
        );
        assert_eq!(
            code.matches("revolt_config::config().await.features.e2ee;")
                .count(),
            1,
            "{code}"
        );
        assert_eq!(code.matches("PushRule::for_config(").count(), 1, "{code}");
        assert!(
            code.contains("letpush_rule=PushRule::for_config(&e2ee_config,marked_dm.is_some());"),
            "{code}"
        );
    }
}
