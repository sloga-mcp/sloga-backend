use std::{collections::HashMap, sync::Arc};

use crate::utils::{session_wants, Consumer, PushClass};
use anyhow::Result;
use async_trait::async_trait;
use lapin::{message::Delivery, Channel, Connection};
use log::debug;
use revolt_config::Pushd;
use revolt_database::{
    events::rabbit::*, now_ms, Database, PushScope, PushScopeKind, PushSubscriptionKind,
    WebPushSubscription,
};
use revolt_result::ErrorType;

/// The ways a seat request is sent. A browser is not one of them: its push
/// code shows something for every push it gets, and has no words for this one
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Apn,
    Fcm,
    UnifiedPush,
}

impl Transport {
    /// `None` for a browser
    fn of(sub: &WebPushSubscription) -> Option<Transport> {
        if sub.kind == Some(PushSubscriptionKind::UnifiedPush) {
            return Some(Transport::UnifiedPush);
        }
        match sub.endpoint.as_str() {
            "apn" => Some(Transport::Apn),
            "fcm" => Some(Transport::Fcm),
            _ => None,
        }
    }

    fn queue(self, pushd: &Pushd) -> &str {
        match self {
            Transport::Apn => &pushd.apn.queue,
            Transport::Fcm => &pushd.fcm.queue,
            Transport::UnifiedPush => &pushd.unifiedpush.queue,
        }
    }
}

/// Whether `user` owns this Protected server now. Asked again here: the
/// request may have waited in the queue. A failed read is an error, so
/// nothing is sent
async fn is_owner(db: &Database, server_id: &str, user: &str) -> revolt_result::Result<bool> {
    match db.fetch_server(server_id).await {
        Ok(server) => Ok(server.protected_mode && server.owner == user),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether the owner's notification setting for this server lets the push
/// through: not muted and not "none", as for a mention there. A setting that
/// can't be read stops nothing, as with message pushes
async fn setting_allows(db: &Database, server_id: &str, user: &str) -> bool {
    let prefs = match db.fetch_notification_prefs(&[user.to_string()]).await {
        Ok(prefs) => prefs,
        Err(error) => {
            revolt_config::capture_error(&error);
            return true;
        }
    };
    // The server as a whole: no channel is named
    let scope = PushScope {
        kind: PushScopeKind::ServerChannel,
        channel: String::new(),
        parent: None,
        server: Some(server_id.to_string()),
    };
    prefs
        .iter()
        .all(|prefs| prefs.allows_mass_mention_push(&scope, now_ms()))
}

/// One push per session of the owner that takes it. A session that asked for
/// chats only does not, as with everything else that comes from a server.
/// With `follow_settings`, an owner who muted the server gets none
async fn pushes(
    db: &Database,
    request: &InternalProtectedSeatRequestPayload,
    scope_enabled: bool,
    follow_settings: bool,
) -> revolt_result::Result<Vec<(Transport, PayloadToService)>> {
    let server_id = &request.payload.server_id;
    if !is_owner(db, server_id, &request.user).await? {
        return Ok(vec![]);
    }
    if follow_settings && !setting_allows(db, server_id, &request.user).await {
        return Ok(vec![]);
    }

    let mut pushes = Vec::new();
    for session in db
        .fetch_sessions_with_subscription(&[request.user.clone()])
        .await?
    {
        let Some(sub) = session.subscription else {
            continue;
        };
        let Some(transport) = Transport::of(&sub) else {
            continue;
        };
        if !session_wants(&sub, PushClass::SeatRequest, scope_enabled) {
            continue;
        }

        let mut extras = HashMap::new();
        if transport == Transport::UnifiedPush {
            extras.insert("endpoint".to_string(), sub.endpoint);
            extras.insert("p256dh".to_string(), sub.p256dh);
        }
        pushes.push((
            transport,
            PayloadToService {
                notification: PayloadKind::ProtectedSeatRequest(request.payload.clone()),
                token: sub.auth,
                user_id: session.user_id,
                session_id: session.id,
                extras,
            },
        ));
    }
    Ok(pushes)
}

/// Tells the owner of a Protected server that somebody asked for a seat.
/// Which server, and never who asked
#[derive(Clone)]
#[allow(unused)]
pub struct ProtectedSeatRequestConsumer {
    db: Database,
    connection: Arc<Connection>,
    channel: Arc<Channel>,
}

#[async_trait]
impl Consumer for ProtectedSeatRequestConsumer {
    async fn create(db: Database, connection: Arc<Connection>, channel: Arc<Channel>) -> Self {
        Self {
            db,
            connection,
            channel,
        }
    }

    fn channel(&self) -> &Arc<Channel> {
        &self.channel
    }

    async fn consume(&self, delivery: Delivery) -> Result<()> {
        let request: InternalProtectedSeatRequestPayload = serde_json::from_slice(&delivery.data)?;

        debug!(
            "Received a seat request for server {}",
            request.payload.server_id
        );

        let config = revolt_config::config().await;
        let features = &config.features;
        let pushes = match pushes(
            &self.db,
            &request,
            features.push_session_scope,
            features.push_follows_notify_settings,
        )
        .await
        {
            Ok(pushes) => pushes,
            Err(error) => {
                revolt_config::capture_error(&error);
                return Ok(());
            }
        };

        for (transport, push) in pushes {
            let payload = serde_json::to_string(&push)?;
            self.publish_message(
                payload.as_bytes(),
                &config.pushd.exchange,
                transport.queue(&config.pushd),
            )
            .await?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Run on the driver `TEST_DB` names, REFERENCE and MONGODB

    use revolt_database::{
        iso8601_timestamp::Timestamp, test_teardown::TestDatabaseGuard, DatabaseInfo,
        NotificationPrefs, Server, Session,
    };
    use serde_json::json;

    use super::*;

    const OWNER: &str = "01FD58YK5W7QRV5H3D64KTQYA1";
    const MEMBER: &str = "01FD58YK5W7QRV5H3D64KTQYA2";
    const SERVER: &str = "01FD58YK5W7QRV5H3D64KTQYS1";

    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    async fn server(db: &Database, id: &str, protected_mode: bool) {
        let server: Server = serde_json::from_value(json!({
            "_id": id,
            "owner": OWNER,
            "name": "secret-name",
            "channels": [],
            "default_permissions": 0,
            "protected_mode": protected_mode,
        }))
        .expect("server");
        db.insert_server(&server).await.expect("server");
    }

    fn subscription(endpoint: &str) -> WebPushSubscription {
        WebPushSubscription {
            endpoint: endpoint.to_string(),
            p256dh: "p256dh".to_string(),
            auth: format!("token-{endpoint}"),
            kind: None,
            chats_only: None,
            no_ring: None,
        }
    }

    async fn session(db: &Database, id: &str, user_id: &str, sub: WebPushSubscription) {
        db.insert_session(&Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("session-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: Some(sub),
            guest: false,
        })
        .await
        .expect("session");
    }

    fn request(server_id: &str, user: &str) -> InternalProtectedSeatRequestPayload {
        InternalProtectedSeatRequestPayload {
            payload: ProtectedSeatRequestPayload {
                server_id: server_id.to_string(),
            },
            user: user.to_string(),
        }
    }

    /// The owner's phones get the push, whichever service they use, a browser
    /// and a chats-only session do not, and a member's phone is never asked.
    /// What is queued says which server and nothing else about it.
    ///
    /// Controls: `Some(Transport::Fcm)` for an unknown endpoint in
    /// `Transport::of`; `PushClass::Generic` in place of `SeatRequest`.
    #[tokio::test]
    async fn the_owners_phones_get_it_and_browsers_do_not() {
        let (db, _guard) = test_db().await;
        server(&db, SERVER, true).await;
        session(&db, "iphone", OWNER, subscription("apn")).await;
        session(&db, "android", OWNER, subscription("fcm")).await;
        session(
            &db,
            "foss",
            OWNER,
            WebPushSubscription {
                kind: Some(PushSubscriptionKind::UnifiedPush),
                ..subscription("https://up.test/topic")
            },
        )
        .await;
        session(&db, "browser", OWNER, subscription("https://push.test/a")).await;
        session(
            &db,
            "chats",
            OWNER,
            WebPushSubscription {
                chats_only: Some(true),
                ..subscription("fcm")
            },
        )
        .await;
        session(&db, "member", MEMBER, subscription("fcm")).await;

        let mut sent = pushes(&db, &request(SERVER, OWNER), true, true)
            .await
            .expect("pushes");
        sent.sort_by(|a, b| a.1.session_id.cmp(&b.1.session_id));
        let to: Vec<(&str, Transport)> = sent
            .iter()
            .map(|(transport, push)| (push.session_id.as_str(), *transport))
            .collect();
        assert_eq!(
            to,
            vec![
                ("android", Transport::Fcm),
                ("foss", Transport::UnifiedPush),
                ("iphone", Transport::Apn),
            ]
        );

        for (transport, push) in &sent {
            let wire = serde_json::to_value(push).expect("json");
            assert_eq!(
                wire["notification"],
                json!({ "type": "ProtectedSeatRequest", "data": { "server_id": SERVER } })
            );
            assert_eq!(wire["user_id"], OWNER);
            // Where to send it: the endpoint only where it is an address
            assert_eq!(
                push.extras.contains_key("endpoint"),
                *transport == Transport::UnifiedPush
            );
        }

        // With the preferences switched off, the chats-only session gets it
        let all = pushes(&db, &request(SERVER, OWNER), false, true)
            .await
            .expect("pushes");
        assert_eq!(all.len(), 4);
    }

    /// Nothing is sent to somebody who does not own the server, for an
    /// ordinary server, or for one that is gone.
    ///
    /// Control: leave the `is_owner` check out of `pushes`.
    #[tokio::test]
    async fn only_the_owner_of_a_protected_server_is_told() {
        const ORDINARY: &str = "01FD58YK5W7QRV5H3D64KTQYS2";
        const GONE: &str = "01FD58YK5W7QRV5H3D64KTQYS3";

        let (db, _guard) = test_db().await;
        server(&db, SERVER, true).await;
        server(&db, ORDINARY, false).await;
        session(&db, "owner", OWNER, subscription("fcm")).await;
        session(&db, "member", MEMBER, subscription("fcm")).await;

        for (server_id, user, expected) in [
            (SERVER, OWNER, 1),
            (SERVER, MEMBER, 0),
            (ORDINARY, OWNER, 0),
            (GONE, OWNER, 0),
        ] {
            let sent = pushes(&db, &request(server_id, user), true, true)
                .await
                .expect("pushes");
            assert_eq!(sent.len(), expected, "{server_id} {user}");
        }
    }

    /// An owner who muted the server, or set it to "none", gets no push for
    /// it. Another server's mute and a mute that ended stop nothing, and with
    /// the switch off nothing does.
    ///
    /// Controls: leave the `setting_allows` check out of `pushes` (the two
    /// silent rows get a push); leave `follow_settings` out of that check
    /// (they get none with the switch off).
    #[tokio::test]
    async fn a_muted_server_sends_its_owner_nothing() {
        const OTHER: &str = "01FD58YK5W7QRV5H3D64KTQYS2";

        let (db, _guard) = test_db().await;
        server(&db, SERVER, true).await;
        session(&db, "owner", OWNER, subscription("fcm")).await;

        // Read an hour ago, when the short mute still ran
        let read_at = now_ms() - 3_600_000;
        let ended = now_ms() - 60_000;
        for (setting, expected) in [
            (json!({ "server_mutes": { SERVER: {} } }), 0),
            (json!({ "server": { SERVER: "none" } }), 0),
            (json!({ "server": { SERVER: "mention" } }), 1),
            (json!({ "server_mutes": { OTHER: {} } }), 1),
            (json!({ "server_mutes": { SERVER: { "until": ended } } }), 1),
        ] {
            let prefs = NotificationPrefs::from_settings_json(OWNER, &setting.to_string(), read_at)
                .expect("prefs");
            db.set_notification_prefs(&prefs).await.expect("prefs");

            for (follow_settings, expected) in [(true, expected), (false, 1)] {
                let sent = pushes(&db, &request(SERVER, OWNER), true, follow_settings)
                    .await
                    .expect("pushes");
                assert_eq!(sent.len(), expected, "{setting} {follow_settings}");
            }
        }
    }
}
