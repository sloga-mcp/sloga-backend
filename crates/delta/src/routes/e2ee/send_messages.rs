use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use iso8601_timestamp::Timestamp;
use revolt_database::{
    events::client::EventV1, util::antispam, Database, E2EEEnvelope, Referral, ReferralActivity,
    RelationshipStatus, Session, User, AMQP, E2EE_PROTOCOL_VERSION,
};
use revolt_models::v0;
use revolt_result::{create_error, Result};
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
        // without affecting the user's live devices
        let depth_key = (
            envelope.recipient_user_id.clone(),
            envelope.recipient_device_id.clone(),
        );

        if !queue_depths.contains_key(&depth_key) {
            let stored = db
                .count_e2ee_envelopes(&envelope.recipient_user_id, &envelope.recipient_device_id)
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

        // Push notification with no preview — "New message" only. Offline
        // recipients only; own devices are not notified about own sends. A
        // control (a receipt, a delete) never buzzes anyone.
        if !control
            && recipient_user_id != user.id
            && notified.insert(recipient_user_id.clone())
            && !revolt_presence::is_online(&recipient_user_id).await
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
