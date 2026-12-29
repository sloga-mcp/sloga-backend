//! A push for a timed (disappearing) message is re-checked against the
//! database right before it goes out: a message that was deleted, or whose
//! time is up, gets no push. Every other push is sent without a lookup.

use log::{debug, warn};
use revolt_database::{
    events::rabbit::PayloadKind, iso8601_timestamp::Timestamp, Database, Message,
};
use revolt_models::v0::PushNotification;
use revolt_result::{ErrorType, Result};

/// What happens to a message push once its timer, if any, is checked
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimedPush {
    /// Not a timed message: sent, and nothing was read
    NotTimed,
    /// The message is still stored and its time is not up
    Live,
    /// The message is no longer stored
    Deleted,
    /// Its time is up, whether or not the expiry task has run yet
    Expired,
    /// The database could not answer. Dropped: a push that may reveal a
    /// message that is already gone is worse than a missed one
    LookupFailed,
}

/// The decision for a timed message's push, from the deadline the push
/// carries, what the database answered for the message and the time now.
///
/// The earlier of the two deadlines counts: the stored one is the server's
/// own, and the one in the push can only make it sooner. At the deadline
/// itself the message counts as expired.
pub fn timed_push_decision(
    pushed_deadline: Timestamp,
    stored: &Result<Message>,
    now: Timestamp,
) -> TimedPush {
    let message = match stored {
        Ok(message) => message,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return TimedPush::Deleted,
        Err(_) => return TimedPush::LookupFailed,
    };

    let deadline = match &message.ephemeral {
        Some(ephemeral) => ephemeral.expires_at.min(pushed_deadline),
        None => pushed_deadline,
    };

    if deadline <= now {
        TimedPush::Expired
    } else {
        TimedPush::Live
    }
}

/// Checks a message push: untimed, or timed and still live, or dropped.
/// The database is read only for a timed message
pub async fn check_message_push(db: &Database, notification: &PushNotification) -> TimedPush {
    let Some(ephemeral) = &notification.message.ephemeral else {
        return TimedPush::NotTimed;
    };

    let stored = db.fetch_message(&notification.message.id).await;
    let decision = timed_push_decision(ephemeral.expires_at, &stored, Timestamp::now_utc());

    match (decision, &stored) {
        (TimedPush::Deleted, _) => {
            debug!("Dropping a timed message push: the message was deleted")
        }
        (TimedPush::Expired, _) => debug!("Dropping a timed message push: its time is up"),
        (TimedPush::LookupFailed, Err(error)) => {
            warn!(
                "Dropping a timed message push: the message lookup failed ({:?})",
                error.error_type
            );
            revolt_config::capture_error(error);
        }
        _ => {}
    }

    decision
}

/// Whether a message push may still go out (see [`check_message_push`])
pub async fn message_push_still_wanted(db: &Database, notification: &PushNotification) -> bool {
    matches!(
        check_message_push(db, notification).await,
        TimedPush::NotTimed | TimedPush::Live
    )
}

/// Whether a queued push may still go out. A seat request never does: no
/// transport has a push for it. Of the rest only a timed message's push can
/// be refused, and only it costs a lookup
pub async fn push_still_wanted(db: &Database, kind: &PayloadKind) -> bool {
    match kind {
        PayloadKind::MessageNotification(notification) => {
            message_push_still_wanted(db, notification).await
        }
        PayloadKind::FRReceived(_)
        | PayloadKind::FRAccepted(_)
        | PayloadKind::Generic(_)
        | PayloadKind::BadgeUpdate(_)
        | PayloadKind::DmCallStartEnd(_)
        | PayloadKind::CalendarEvent(_) => true,
        PayloadKind::ProtectedSeatRequest(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use revolt_database::{
        events::rabbit::{PayloadKind, ProtectedSeatRequestPayload},
        iso8601_timestamp::{Duration, Timestamp},
        Database, DatabaseInfo, Message, MessageEphemeral,
    };
    use revolt_models::v0::PushNotification;
    use revolt_result::create_error;

    use super::{
        check_message_push, message_push_still_wanted, push_still_wanted, timed_push_decision,
        TimedPush,
    };
    use crate::utils::protected::fixtures;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("a timestamp")
    }

    const NOW: &str = "2026-12-02T12:00:00.000Z";
    const EARLIER: &str = "2026-12-02T11:59:59.000Z";
    const LATER: &str = "2026-12-02T12:00:01.000Z";

    fn stored(expires_at: Option<&str>) -> revolt_result::Result<Message> {
        Ok(Message {
            id: fixtures::MESSAGE_ID.to_string(),
            channel: fixtures::CHANNEL_ID.to_string(),
            author: fixtures::AUTHOR_ID.to_string(),
            ephemeral: expires_at.map(|expires_at| MessageEphemeral {
                expires_at: at(expires_at),
            }),
            ..Default::default()
        })
    }

    #[test]
    fn a_stored_message_with_time_left_is_live() {
        assert_eq!(
            timed_push_decision(at(LATER), &stored(Some(LATER)), at(NOW)),
            TimedPush::Live
        );
    }

    #[test]
    fn a_deleted_message_is_dropped() {
        assert_eq!(
            timed_push_decision(at(LATER), &Err(create_error!(NotFound)), at(NOW)),
            TimedPush::Deleted
        );
    }

    #[test]
    fn an_expired_message_is_dropped_even_before_the_expiry_task_deletes_it() {
        // Past the deadline
        assert_eq!(
            timed_push_decision(at(EARLIER), &stored(Some(EARLIER)), at(NOW)),
            TimedPush::Expired
        );
        // Exactly at it
        assert_eq!(
            timed_push_decision(at(NOW), &stored(Some(NOW)), at(NOW)),
            TimedPush::Expired
        );
    }

    /// Either deadline being up is enough
    #[test]
    fn the_earlier_deadline_counts() {
        assert_eq!(
            timed_push_decision(at(LATER), &stored(Some(EARLIER)), at(NOW)),
            TimedPush::Expired
        );
        assert_eq!(
            timed_push_decision(at(EARLIER), &stored(Some(LATER)), at(NOW)),
            TimedPush::Expired
        );
        // A stored row without the timer falls back on the push's own
        assert_eq!(
            timed_push_decision(at(EARLIER), &stored(None), at(NOW)),
            TimedPush::Expired
        );
        assert_eq!(
            timed_push_decision(at(LATER), &stored(None), at(NOW)),
            TimedPush::Live
        );
    }

    /// Fail closed: a database that cannot answer sends nothing
    #[test]
    fn a_failed_lookup_drops_the_push() {
        for error in [
            create_error!(InternalError),
            create_error!(DatabaseError {
                operation: "find_one".to_string(),
                collection: "messages".to_string()
            }),
        ] {
            assert_eq!(
                timed_push_decision(at(LATER), &Err(error), at(NOW)),
                TimedPush::LookupFailed
            );
        }
    }

    /// A throwaway database on the driver `TEST_DB` names (it panics when
    /// `TEST_DB` is unset, so this never reaches production). Named like the
    /// ones `DatabaseInfo::Auto` mints, so `scripts/drop-test-databases.sh`
    /// sweeps it if a failing test leaves it behind
    async fn test_db() -> Database {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let name = format!("revolt_test_{}", 1_000_000 + nanos % 9_000_000);
        assert_ne!(name, "revolt");

        let db = DatabaseInfo::Test(name)
            .connect()
            .await
            .expect("database connection failed");
        drop_test_db(&db).await;
        db
    }

    /// Drops a database `test_db` made. A Reference database is fresh on
    /// every connect and needs nothing
    async fn drop_test_db(db: &Database) {
        if let Database::MongoDb(mongo) = db {
            mongo.db().drop().await.ok();
        }
    }

    /// `seconds` from now, to whole milliseconds as both drivers store it
    fn from_now(seconds: i64) -> Timestamp {
        let exact = Timestamp::now_utc() + Duration::seconds(seconds);
        let millis = exact
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds();
        Timestamp::UNIX_EPOCH + Duration::milliseconds(millis as i64)
    }

    async fn insert(db: &Database, id: &str, expires_at: Timestamp) {
        db.insert_message(&Message {
            id: id.to_string(),
            channel: fixtures::CHANNEL_ID.to_string(),
            author: fixtures::AUTHOR_ID.to_string(),
            content: Some(fixtures::STRAY_CONTENT.to_string()),
            ephemeral: Some(MessageEphemeral { expires_at }),
            ..Default::default()
        })
        .await
        .expect("insert");
    }

    /// A push for message `id` carrying the timer `expires_at`
    fn push(id: &str, expires_at: Timestamp) -> PushNotification {
        let mut value = serde_json::to_value(fixtures::timed_direct_message()).unwrap();
        value["message"]["_id"] = id.into();
        value["message"]["ephemeral"]["expires_at"] = expires_at.to_string().into();
        serde_json::from_value(value).expect("timed push")
    }

    /// Runs on both drivers: `TEST_DB=REFERENCE` and `TEST_DB=MONGODB`
    #[tokio::test]
    async fn the_recheck_keeps_a_live_message_and_drops_a_deleted_or_expired_one() {
        let db = test_db().await;

        const LIVE: &str = "01FD58YK5W7QRV5H3D64KTQYL1";
        const DELETED: &str = "01FD58YK5W7QRV5H3D64KTQYD1";
        const EXPIRED: &str = "01FD58YK5W7QRV5H3D64KTQYE1";
        const NEVER_STORED: &str = "01FD58YK5W7QRV5H3D64KTQYZ1";

        let live_until = from_now(600);
        insert(&db, LIVE, live_until).await;
        insert(&db, DELETED, live_until).await;
        db.delete_message(DELETED).await.expect("delete");
        // Its time is up, and the expiry task has not deleted it yet
        let expired_at = from_now(-1);
        insert(&db, EXPIRED, expired_at).await;

        let live = push(LIVE, live_until);
        assert_eq!(check_message_push(&db, &live).await, TimedPush::Live);
        assert!(message_push_still_wanted(&db, &live).await);
        assert!(push_still_wanted(&db, &PayloadKind::MessageNotification(live)).await);

        let deleted = push(DELETED, live_until);
        assert_eq!(check_message_push(&db, &deleted).await, TimedPush::Deleted);
        assert!(!message_push_still_wanted(&db, &deleted).await);
        assert!(!push_still_wanted(&db, &PayloadKind::MessageNotification(deleted)).await);

        // The stored deadline is up although the push still says ten minutes
        let expired = push(EXPIRED, live_until);
        assert_eq!(check_message_push(&db, &expired).await, TimedPush::Expired);
        assert!(!message_push_still_wanted(&db, &expired).await);
        assert!(!push_still_wanted(&db, &PayloadKind::MessageNotification(expired)).await);

        // A push that says its time is up is dropped although the row is live
        assert_eq!(
            check_message_push(&db, &push(LIVE, expired_at)).await,
            TimedPush::Expired
        );

        // A message that is not timed is never looked up: this one was
        // never stored, and a lookup would have answered `Deleted`
        let mut untimed = fixtures::notification(false);
        untimed.message.id = NEVER_STORED.to_string();
        assert_eq!(check_message_push(&db, &untimed).await, TimedPush::NotTimed);
        assert!(message_push_still_wanted(&db, &untimed).await);
        assert!(push_still_wanted(&db, &PayloadKind::MessageNotification(untimed)).await);
        assert!(push_still_wanted(&db, &PayloadKind::BadgeUpdate(1)).await);

        // Every transport asks this before it sends, so none sends a seat request
        let seat_request = PayloadKind::ProtectedSeatRequest(ProtectedSeatRequestPayload {
            server_id: "01SERVER".to_string(),
        });
        assert!(!push_still_wanted(&db, &seat_request).await);

        drop_test_db(&db).await;
    }

    /// The code above a file's tests, with all whitespace removed
    fn shipping(source: &str) -> String {
        source
            .split("#[cfg(test)]")
            .next()
            .expect("the code above the tests")
            .split_whitespace()
            .collect()
    }

    const OUTBOUND_CHECK: &str =
        "if!push_still_wanted(&self.db,&payload.notification).await{returnOk(());}";

    /// Every transport rechecks right before it sends. Nothing here can
    /// reach a push service, so the order is pinned on the source
    #[test]
    fn every_transport_rechecks_before_it_sends() {
        for (name, source, send) in [
            (
                "fcm",
                include_str!("../consumers/outbound/fcm.rs"),
                "self.client.send(",
            ),
            (
                "apn",
                include_str!("../consumers/outbound/apn.rs"),
                "self.client.send(",
            ),
            (
                "vapid",
                include_str!("../consumers/outbound/vapid.rs"),
                "deliver(self.legacy_pkey",
            ),
            (
                "unifiedpush",
                include_str!("../consumers/outbound/unifiedpush.rs"),
                "gated_send(",
            ),
        ] {
            let source = shipping(source);
            let consume = &source[source.find("asyncfnconsume(").expect(name)..];

            assert_eq!(consume.matches(OUTBOUND_CHECK).count(), 1, "{name}");
            let check = consume.find(OUTBOUND_CHECK).unwrap();
            let sent = consume
                .find(send)
                .unwrap_or_else(|| panic!("{name}: {send}"));
            assert!(
                check < sent,
                "{name}: the recheck must come before the send"
            );
        }
    }

    /// The message consumer drops a gone or expired timed message before it
    /// fans out to any session, and queues what is left without its content
    #[test]
    fn the_message_consumer_rechecks_and_strips_before_fanning_out() {
        let source = shipping(include_str!("../consumers/inbound/message.rs"));
        let consume = &source[source.find("asyncfnconsume(").expect("consume")..];

        let check = consume
            .find(
                "if!message_push_still_wanted(&self.db,&payload.notification).await{returnOk(());}",
            )
            .expect("the recheck");
        let strip = consume
            .find("payload.notification=without_timed_content(payload.notification);")
            .expect("the strip");
        let render = consume
            .find("render_notification_content(")
            .expect("the render");
        let sessions = consume
            .find("fetch_sessions_with_subscription(")
            .expect("the session lookup");

        assert!(check < strip && strip < render && render < sessions);
    }
}
