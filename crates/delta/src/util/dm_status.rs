//! Message status (Sent / Delivered / Opened) in 1:1 direct messages.
//!
//! Each person's pointers live on their own `channel_unreads` row:
//! `delivered_to` (the newest message id their apps received, moved by
//! `PUT /channels/{id}/delivered/{message}`) and `opened_to` (moved only by
//! the ack route, after the ack). The other person reads them as the marks
//! on their own messages, through `GET /channels/{id}/status` and the
//! `ChannelStatus` event.
//!
//! Everything here is gated on the combined answer ([`combined_answer`]):
//! while it is off nothing is written and nothing is published, and the
//! route only answers `enabled: false`.
//!
//! CLIENT-CLAIMED: both pointers are the reader's own reports. The server
//! bounds them ([`pointer_allowed`], forward only) but cannot verify them,
//! so they must never gate anything; they are only relayed to the other
//! person as marks.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use once_cell::sync::Lazy;
use revolt_database::{
    events::client::EventV1, util::permissions::DatabasePermissionQuery, Channel, ChannelUnread,
    Database, RelationshipStatus, User,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};

/// The most direct messages a settings change tells about it, newest first
pub const TOGGLE_FANOUT_CAP: usize = 500;

/// The `[features] message_status` kill switch
pub async fn feature_on() -> bool {
    revolt_config::config().await.features.message_status
}

/// Refuse while the kill switch is off, the way the other switched-off
/// features answer
pub fn require_feature(enabled: bool) -> Result<()> {
    if enabled {
        Ok(())
    } else {
        Err(create_error!(FeatureDisabled {
            feature: "message_status".to_string()
        }))
    }
}

/// Whether either of the two blocked the other, read from both sides
fn blocked(a: &User, b: &User) -> bool {
    let blocks = |status: RelationshipStatus| {
        matches!(
            status,
            RelationshipStatus::Blocked | RelationshipStatus::BlockedOther
        )
    };
    blocks(a.relationship_with(&b.id)) || blocks(b.relationship_with(&a.id))
}

/// Whether message status is on between two people: the server has it on,
/// both have it on, they are two different people, neither is a bot and
/// neither blocked the other. Anything else is off.
pub fn combined_answer(enabled: bool, a: &User, b: &User) -> bool {
    enabled
        && a.id != b.id
        && a.bot.is_none()
        && b.bot.is_none()
        && a.message_status_on()
        && b.message_status_on()
        && !blocked(a, b)
}

/// The other person of a 1:1 direct message `user_id` is part of; `None`
/// for any other channel, or a DM without them
pub fn dm_partner<'a>(channel: &'a Channel, user_id: &str) -> Option<&'a str> {
    match channel {
        Channel::DirectMessage { recipients, .. } if recipients.iter().any(|r| r == user_id) => {
            recipients
                .iter()
                .find(|r| *r != user_id)
                .map(String::as_str)
        }
        _ => None,
    }
}

/// A message id in canonical ULID form: what the server mints, 26
/// characters of upper-case Crockford base32. Anything else (lower case,
/// wrong length, out of range) is refused, so pointers compare as strings.
pub fn ulid_shaped(id: &str) -> bool {
    ulid::Ulid::from_string(id).is_ok_and(|ulid| ulid.to_string() == id)
}

/// Whether `id` may become a pointer in this DM (rule D6): ULID-shaped and
/// not past the channel's newest message.
///
/// "Not past the newest message" is `id <= last_message_id`, read fresh,
/// OR a message of this channel with that id. The second half is needed
/// because `last_message_id` is written by a debounced task, 5 to 30
/// seconds behind the send, while an app reports a message as delivered or
/// opened within a second or two of receiving it. Either half alone keeps
/// a pointer from running ahead of the channel; a message that expired or
/// was deleted is still covered by the first half once the task has run.
pub async fn pointer_allowed(db: &Database, channel_id: &str, id: &str) -> bool {
    if !ulid_shaped(id) {
        return false;
    }

    let last_message_id = match db.fetch_channel(channel_id).await {
        Ok(Channel::DirectMessage {
            last_message_id, ..
        }) => last_message_id,
        _ => return false,
    };

    if last_message_id
        .as_deref()
        .is_some_and(|last| id <= last)
    {
        return true;
    }

    matches!(db.fetch_message(id).await, Ok(message) if message.channel == channel_id)
}

/// The checks both status routes make, in order: not a bot (`IsBot`),
/// allowed to view the channel (`MissingPermission`), and a 1:1 DM
/// (`InvalidOperation`). Returns the other person's id.
pub async fn authorize(db: &Database, user: &User, channel: &Channel) -> Result<String> {
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let mut query = DatabasePermissionQuery::new(db, user).channel(channel);
    calculate_channel_permissions(&mut query)
        .await
        .throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;

    dm_partner(channel, &user.id)
        .map(str::to_string)
        .ok_or_else(|| create_error!(InvalidOperation))
}

/// The other person, if status is on between the two (else `None`, and a
/// partner that cannot be read counts as off)
async fn partner_if_on(db: &Database, enabled: bool, user: &User, partner_id: &str) -> Option<User> {
    if !enabled {
        return None;
    }
    let partner = db.fetch_user(partner_id).await.ok()?;
    combined_answer(enabled, user, &partner).then_some(partner)
}

fn pointers_of(row: Option<&ChannelUnread>) -> (Option<String>, Option<String>) {
    row.map(|row| (row.delivered_to.clone(), row.opened_to.clone()))
        .unwrap_or_default()
}

/// Move `reader`'s pointers in a DM forward and tell the other person.
///
/// Nothing is written while the combined answer is off (audit A-m1). Each
/// id that fails [`pointer_allowed`] is skipped. When a pointer moved, the
/// other person gets `ChannelStatus` with both pointers as stored, on their
/// private topic only. Returns whether a pointer moved.
pub async fn advance(
    db: &Database,
    enabled: bool,
    reader: &User,
    channel_id: &str,
    partner_id: &str,
    delivered: Option<&str>,
    opened: Option<&str>,
) -> Result<bool> {
    if partner_if_on(db, enabled, reader, partner_id).await.is_none() {
        return Ok(false);
    }

    let delivered = match delivered {
        Some(id) if pointer_allowed(db, channel_id, id).await => Some(id),
        _ => None,
    };
    let opened = match opened {
        Some(id) if pointer_allowed(db, channel_id, id).await => Some(id),
        _ => None,
    };
    if delivered.is_none() && opened.is_none() {
        return Ok(false);
    }

    let before = db.fetch_unread(&reader.id, channel_id).await?;
    let Some(after) = db
        .advance_dm_status(channel_id, &reader.id, delivered, opened)
        .await?
    else {
        return Ok(false);
    };

    // Two writers racing can both see a change and both publish the same
    // (forward-only) pointers; a change is never missed
    if pointers_of(before.as_ref()) == pointers_of(Some(&after)) {
        return Ok(false);
    }

    EventV1::ChannelStatus {
        channel: channel_id.to_string(),
        user: reader.id.clone(),
        enabled: true,
        delivered_to: after.delivered_to,
        opened_to: after.opened_to,
    }
    .private(partner_id.to_string())
    .await;

    Ok(true)
}

/// The ack route's hook (rule D6): after `channel.ack`, an ack in a 1:1 DM
/// also moves the reader's `opened_to`. Never fails the ack: a refused id,
/// status off or a database error only skips the pointer.
///
/// Only the ack route calls this. The implicit acks of a message send and
/// of a forum post go through `Channel::ack` and never move `opened_to`.
pub async fn on_ack(db: &Database, enabled: bool, user: &User, channel: &Channel, message: &str) {
    if !enabled || user.bot.is_some() {
        return;
    }
    let Some(partner_id) = dm_partner(channel, &user.id) else {
        return;
    };

    if let Err(error) = advance(db, enabled, user, channel.id(), partner_id, None, Some(message)).await
    {
        log::warn!(
            "Message status: skipped opened_to for {} in {}: {error:?}",
            user.id,
            channel.id()
        );
    }
}

/// The answer of `GET /channels/{id}/status`: the combined answer, and the
/// other person's pointers only while it is on
pub async fn status(
    db: &Database,
    enabled: bool,
    user: &User,
    channel_id: &str,
    partner_id: &str,
) -> Result<v0::ChannelStatus> {
    if partner_if_on(db, enabled, user, partner_id).await.is_none() {
        return Ok(v0::ChannelStatus {
            enabled: false,
            delivered_to: None,
            opened_to: None,
        });
    }

    let (delivered_to, opened_to) =
        pointers_of(db.fetch_unread(partner_id, channel_id).await?.as_ref());
    Ok(v0::ChannelStatus {
        enabled: true,
        delivered_to,
        opened_to,
    })
}

/// Generation of the newest settings-change fan-out per user. A newer
/// change supersedes the running one, which stops before its next DM.
///
/// Per process: this cancels only a fan-out that the same delta replica
/// started. With more than one replica, two changes landing on different
/// replicas both run to the end, each telling the partners its own answer,
/// and the later one may finish first. And because the superseded check
/// runs once per DM, before its events, a fan-out superseded while it is
/// on a DM still sends that DM's events: one stale "off" (or "on") can get
/// through per change. Each event carries the answer at the time it was
/// computed; a client that fetches `GET /channels/:c/status` gets the
/// current one.
static FANOUTS: Lazy<Mutex<HashMap<String, u64>>> = Lazy::new(Default::default);
static NEXT_FANOUT: AtomicU64 = AtomicU64::new(1);

/// Register a new fan-out for `user_id`, superseding any earlier one
pub fn begin_fanout(user_id: &str) -> u64 {
    let generation = NEXT_FANOUT.fetch_add(1, Ordering::Relaxed);
    FANOUTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(user_id.to_string(), generation);
    generation
}

/// Whether `generation` is still the newest fan-out of `user_id`
pub fn fanout_current(user_id: &str, generation: u64) -> bool {
    FANOUTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(user_id)
        == Some(&generation)
}

/// Whether no fan-out of `user_id` is registered (none started, or the
/// newest one finished)
pub fn fanout_done(user_id: &str) -> bool {
    !FANOUTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains_key(user_id)
}

fn end_fanout(user_id: &str, generation: u64) {
    let mut fanouts = FANOUTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if fanouts.get(user_id) == Some(&generation) {
        fanouts.remove(user_id);
    }
}

/// Tell both people of each DM whose combined answer a settings change
/// flipped, off the request path (audit A-m2). Only the
/// [`TOGGLE_FANOUT_CAP`] most recent DMs; a later change by the same user
/// cancels this one before its next DM (the edit bucket allows two changes
/// per 10 s, so a change within 10 s always finds the earlier fan-out
/// cancellable). Single-replica only: the cancel state is this process's
/// [`FANOUTS`], so a change handled by another replica does not cancel this
/// one, and a superseded fan-out can still send one stale answer for the DM
/// it is on (see [`FANOUTS`]).
pub fn spawn_toggle_fanout(db: Database, before: User, after: User) {
    let generation = begin_fanout(&after.id);
    tokio::spawn(async move {
        let enabled = feature_on().await;
        let user_id = after.id.clone();
        fan_out_toggle(&db, enabled, &before, &after, || {
            fanout_current(&user_id, generation)
        })
        .await;
        end_fanout(&user_id, generation);
    });
}

/// The fan-out itself: for each of `after`'s DMs, newest first and capped,
/// whose combined answer differs between `before` and `after`, send
/// `ChannelStatus { enabled }` with no pointers to both people (each one
/// naming the other as `user`). People for whom it stays the same (status
/// off on their side, a block, a bot) get nothing. Stops as soon as `live`
/// says this fan-out was superseded. Returns the number of DMs told.
pub async fn fan_out_toggle(
    db: &Database,
    enabled: bool,
    before: &User,
    after: &User,
    live: impl Fn() -> bool,
) -> usize {
    if !enabled {
        return 0;
    }

    let channels = match db.find_direct_messages(&after.id).await {
        Ok(channels) => channels,
        Err(error) => {
            log::warn!("Message status: no fan-out for {}: {error:?}", after.id);
            return 0;
        }
    };

    // (recency, channel, partner): the newest message, else the DM's own id
    let mut dms: Vec<(String, String, String)> = channels
        .iter()
        .filter_map(|channel| {
            let partner = dm_partner(channel, &after.id)?;
            let recency = match channel {
                Channel::DirectMessage {
                    last_message_id: Some(last),
                    ..
                } => last.clone(),
                _ => channel.id().to_string(),
            };
            Some((recency, channel.id().to_string(), partner.to_string()))
        })
        .collect();
    dms.sort_by(|a, b| b.0.cmp(&a.0));
    dms.truncate(TOGGLE_FANOUT_CAP);

    let ids: Vec<String> = dms.iter().map(|(_, _, partner)| partner.clone()).collect();
    let partners: HashMap<String, User> = match db.fetch_users(&ids).await {
        Ok(users) => users.into_iter().map(|u| (u.id.clone(), u)).collect(),
        Err(error) => {
            log::warn!("Message status: no fan-out for {}: {error:?}", after.id);
            return 0;
        }
    };

    let mut told = 0;
    for (_, channel_id, partner_id) in dms {
        if !live() {
            break;
        }
        let Some(partner) = partners.get(&partner_id) else {
            continue;
        };

        let was = combined_answer(enabled, before, partner);
        let now = combined_answer(enabled, after, partner);
        if was == now {
            continue;
        }

        EventV1::ChannelStatus {
            channel: channel_id.clone(),
            user: after.id.clone(),
            enabled: now,
            delivered_to: None,
            opened_to: None,
        }
        .private(partner_id.clone())
        .await;
        EventV1::ChannelStatus {
            channel: channel_id,
            user: partner_id,
            enabled: now,
            delivered_to: None,
            opened_to: None,
        }
        .private(after.id.clone())
        .await;
        told += 1;
    }

    told
}

/// Shared by the message status route tests (`dm_delivered`, `dm_status`,
/// `channel_ack`, `edit_user`)
#[cfg(test)]
pub mod testing {
    use revolt_database::{
        events::client::EventV1, Channel, Database, PartialUser, User, UserPrivacy,
    };
    use rocket::http::{ContentType, Header, Status};

    use crate::util::test::TestHarness;

    /// Message ids in increasing order, all older than any `Ulid::new()`
    pub const M1: &str = "01JAAAAAAAAAAAAAAAAAAAAAA1";
    pub const M2: &str = "01JAAAAAAAAAAAAAAAAAAAAAA2";
    pub const M3: &str = "01JAAAAAAAAAAAAAAAAAAAAAA3";

    /// A DM between `a` and `b` whose newest message is `last`
    pub async fn new_dm(harness: &TestHarness, a: &User, b: &User, last: Option<&str>) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: id.clone(),
                active: true,
                recipients: vec![a.id.clone(), b.id.clone()],
                last_message_id: last.map(str::to_string),
            })
            .await
            .expect("test DM");
        id
    }

    /// A group of `owner` and `other`
    pub async fn new_group(harness: &TestHarness, owner: &User, other: &User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::Group {
                id: id.clone(),
                name: "group".to_string(),
                owner: owner.id.clone(),
                description: None,
                recipients: vec![owner.id.clone(), other.id.clone()],
                icon: None,
                last_message_id: Some(M3.to_string()),
                permissions: None,
                nsfw: false,
                spoiler: false,
                voice: None,
                e2ee_only: false,
            })
            .await
            .expect("test group");
        id
    }

    pub async fn set_status(db: &Database, user: &mut User, on: bool) {
        user.update(
            db,
            PartialUser {
                privacy: Some(UserPrivacy { message_status: on }),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("privacy stored");
    }

    /// `(delivered_to, opened_to)` of `user`'s row
    pub async fn pointers(
        harness: &TestHarness,
        user: &User,
        channel: &str,
    ) -> (Option<String>, Option<String>) {
        harness
            .db
            .fetch_unread(&user.id, channel)
            .await
            .expect("unread read")
            .map(|row| (row.delivered_to, row.opened_to))
            .unwrap_or_default()
    }

    pub fn some(id: &str) -> Option<String> {
        Some(id.to_string())
    }

    pub async fn put_delivered(harness: &TestHarness, token: &str, channel: &str, message: &str) -> Status {
        harness
            .client
            .put(format!("/channels/{channel}/delivered/{message}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await
            .status()
    }

    pub async fn ack(harness: &TestHarness, token: &str, channel: &str, message: &str) -> Status {
        harness
            .client
            .put(format!("/channels/{channel}/ack/{message}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await
            .status()
    }

    pub async fn get_status(
        harness: &TestHarness,
        header: Header<'static>,
        channel: &str,
    ) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .get(format!("/channels/{channel}/status"))
            .header(header)
            .dispatch()
            .await;
        let status = response.status();
        let body = response
            .into_string()
            .await
            .map(|text| serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
            .unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    pub fn session(token: &str) -> Header<'static> {
        Header::new("x-session-token", token.to_string())
    }

    pub async fn patch_privacy(harness: &TestHarness, token: &str, body: serde_json::Value) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .patch("/users/@me")
            .header(session(token))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response
            .into_string()
            .await
            .map(|text| serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
            .unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    /// The `ChannelStatus` of `channel` naming `user`
    pub fn is_status_of(event: &EventV1, channel: &str, user: &str) -> bool {
        matches!(event, EventV1::ChannelStatus { channel: c, user: u, .. } if c == channel && u == user)
    }

    /// Any `ChannelStatus` of `channel`
    pub fn is_any_status_of(event: &EventV1, channel: &str) -> bool {
        matches!(event, EventV1::ChannelStatus { channel: c, .. } if c == channel)
    }

    /// Publish a marker on `user`'s private topic and wait for it. The
    /// harness reads every topic through one subscription and redis pub/sub
    /// is FIFO on it, so once the marker is seen everything published
    /// before it is in the buffer, where `assert_no_buffered_event` sees it.
    pub async fn flush(harness: &mut TestHarness, user: &str) {
        let marker = ulid::Ulid::new().to_string();
        EventV1::ChannelAck {
            id: marker.clone(),
            user: user.to_string(),
            message_id: marker.clone(),
        }
        .private(user.to_string())
        .await;
        harness
            .wait_for_event(&format!("{user}!"), |event| {
                matches!(event, EventV1::ChannelAck { message_id, .. } if message_id == &marker)
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use revolt_database::{BotInformation, Relationship, RelationshipStatus, User, UserPrivacy};

    use super::*;

    fn person(id: &str) -> User {
        User {
            id: id.to_string(),
            ..Default::default()
        }
    }

    fn status_off(mut user: User) -> User {
        user.privacy = Some(UserPrivacy {
            message_status: false,
        });
        user
    }

    fn related(mut user: User, other: &str, status: RelationshipStatus) -> User {
        user.relations = Some(vec![Relationship {
            id: other.to_string(),
            status,
            note: None,
        }]);
        user
    }

    /// Every input of the combined answer turns it off on its own.
    ///
    /// Controls: each conjunct dropped from `combined_answer` in turn.
    #[test]
    fn the_combined_answer_needs_every_condition() {
        let (a, b) = (person("A"), person("B"));
        assert!(combined_answer(true, &a, &b), "both on, no setting stored");
        assert!(combined_answer(true, &b, &a));

        assert!(!combined_answer(false, &a, &b), "flag off");
        assert!(!combined_answer(true, &a, &a), "the same person twice");
        assert!(!combined_answer(true, &status_off(a.clone()), &b), "a off");
        assert!(!combined_answer(true, &a, &status_off(b.clone())), "b off");

        let mut bot = b.clone();
        bot.bot = Some(BotInformation {
            owner: "O".to_string(),
        });
        assert!(!combined_answer(true, &a, &bot), "b a bot");
        assert!(!combined_answer(true, &bot, &a), "a a bot");

        for status in [RelationshipStatus::Blocked, RelationshipStatus::BlockedOther] {
            assert!(
                !combined_answer(true, &related(a.clone(), "B", status.clone()), &b),
                "a's side {:?}",
                status
            );
            assert!(
                !combined_answer(true, &a, &related(b.clone(), "A", status.clone())),
                "b's side {:?}",
                status
            );
        }
        assert!(combined_answer(
            true,
            &related(a.clone(), "B", RelationshipStatus::Friend),
            &b
        ));

        let explicit_on = UserPrivacy {
            message_status: true,
        };
        let mut on = a;
        on.privacy = Some(explicit_on);
        assert!(combined_answer(true, &on, &b), "an explicit on");
    }

    #[test]
    fn only_canonical_ulids_are_shaped() {
        let id = ulid::Ulid::new().to_string();
        assert!(ulid_shaped(&id));
        assert!(ulid_shaped("01JAAAAAAAAAAAAAAAAAAAAAA1"));
        assert!(!ulid_shaped(&id.to_lowercase()), "lower case");
        assert!(!ulid_shaped(&id[..25]), "short");
        assert!(!ulid_shaped(&format!("{id}0")), "long");
        assert!(!ulid_shaped("81JAAAAAAAAAAAAAAAAAAAAAA1"), "out of range");
        assert!(!ulid_shaped("01JAAAAAAAAAAAAAAAAAAAAAAU"), "not Crockford");
        assert!(!ulid_shaped(""));
    }

    #[test]
    fn the_partner_is_the_other_recipient_of_a_dm_only() {
        let dm = Channel::DirectMessage {
            id: "D".to_string(),
            active: true,
            recipients: vec!["A".to_string(), "B".to_string()],
            last_message_id: None,
        };
        assert_eq!(dm_partner(&dm, "A"), Some("B"));
        assert_eq!(dm_partner(&dm, "B"), Some("A"));
        assert_eq!(dm_partner(&dm, "C"), None, "a third party");

        let group = Channel::Group {
            id: "G".to_string(),
            name: "g".to_string(),
            owner: "A".to_string(),
            description: None,
            recipients: vec!["A".to_string(), "B".to_string()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: false,
        };
        assert_eq!(dm_partner(&group, "A"), None, "a group");
    }

    /// A newer fan-out supersedes the running one, which then tells nobody
    ///
    /// Control: `fanout_current` always true.
    #[test]
    fn a_newer_change_cancels_the_running_fan_out() {
        let user = ulid::Ulid::new().to_string();
        let first = begin_fanout(&user);
        assert!(fanout_current(&user, first));
        let second = begin_fanout(&user);
        assert!(!fanout_current(&user, first), "superseded");
        assert!(fanout_current(&user, second));

        end_fanout(&user, first);
        assert!(fanout_current(&user, second), "the stale end leaves it");
        end_fanout(&user, second);
        assert!(!fanout_current(&user, second));
    }
}
