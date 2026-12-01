use revolt_models::v0::{Channel, PushNotification};

/// Title of every protected-channel push (S8-O4). The body is
/// `PROTECTED_PUSH_BODY`; neither names the author or the channel
pub const PROTECTED_PUSH_TITLE: &str = "New message";

/// An encrypted message, or any message in a protected channel, even if the
/// channel copy is stale and lacks the flag
pub fn is_protected(notification: &PushNotification) -> bool {
    notification.message.encrypted.is_some()
        || matches!(
            notification.channel,
            Channel::TextChannel {
                protected: true,
                ..
            }
        )
}

/// Notifications as they reach the outbound builders, for the builder tests
#[cfg(test)]
pub mod fixtures {
    use revolt_models::v0::PushNotification;

    pub const CHANNEL_ID: &str = "01FD58YK5W7QRV5H3D64KTQYC1";
    pub const SERVER_ID: &str = "01FD58YK5W7QRV5H3D64KTQYS1";
    pub const MESSAGE_ID: &str = "01FD58YK5W7QRV5H3D64KTQYM1";
    pub const NONCE: &str = "01FD58YK5W7QRV5H3D64KTQYN1";
    pub const AUTHOR_ID: &str = "01FD58YK5W7QRV5H3D64KTQYA1";
    /// A channel file of the message (S3)
    pub const BLOB_ID: &str = "01FD58YK5W7QRV5H3D64KTQYB1";
    pub const AUTHOR_NAME: &str = "alice-author-name";
    pub const CHANNEL_NAME: &str = "secret-plans-channel";
    pub const AVATAR_URL: &str = "https://autumn.test/avatars/AVATARFILE01";
    pub const ATTACHMENT_URL: &str = "https://autumn.test/attachments/ATTACHFILE01";
    pub const URL: &str =
        "https://app.test/channel/01FD58YK5W7QRV5H3D64KTQYC1/01FD58YK5W7QRV5H3D64KTQYM1";
    /// Text that must never leave pushd for a protected channel
    pub const STRAY_BODY: &str = "stray plaintext body";
    pub const STRAY_CONTENT: &str = "stray plaintext content";

    /// Every value a protected push must not carry
    pub const FORBIDDEN: [&str; 10] = [
        AUTHOR_NAME,
        CHANNEL_NAME,
        AVATAR_URL,
        ATTACHMENT_URL,
        AUTHOR_ID,
        NONCE,
        SERVER_ID,
        BLOB_ID,
        STRAY_BODY,
        STRAY_CONTENT,
    ];

    /// A message notification on a server text channel. `protected` sets the
    /// channel flag; every name, avatar, id and stray text is filled in, so a
    /// builder that forwards any of them is caught. A protected one carries
    /// `blob_ids` too, as if the producer had not stripped them
    pub fn notification(protected: bool) -> PushNotification {
        let mut value = serde_json::json!({
            "author": AUTHOR_NAME,
            "icon": AVATAR_URL,
            "image": ATTACHMENT_URL,
            "body": STRAY_BODY,
            "raw_body": STRAY_BODY,
            "tag": CHANNEL_ID,
            "timestamp": 1_700_000_000u64,
            "url": URL,
            "message": {
                "_id": MESSAGE_ID,
                "nonce": NONCE,
                "channel": CHANNEL_ID,
                "author": AUTHOR_ID,
                "content": STRAY_CONTENT,
                "flags": 1,
            },
            "channel": {
                "channel_type": "TextChannel",
                "_id": CHANNEL_ID,
                "server": SERVER_ID,
                "name": CHANNEL_NAME,
                "description": CHANNEL_NAME,
                "protected": protected,
            },
        });
        if protected {
            value["message"]["blob_ids"] = serde_json::json!([BLOB_ID]);
        }
        serde_json::from_value(value).expect("notification fixture")
    }

    /// An encrypted message on a channel copy that lacks the flag
    pub fn encrypted_on_unflagged_channel() -> PushNotification {
        let mut value = serde_json::to_value(notification(false)).unwrap();
        value["message"]["encrypted"] = serde_json::json!({
            "v": 1,
            "group_id": format!("{}1", "0".repeat(63)),
            "epoch": 7,
            "sender_device_id": "a".repeat(32),
            "nonce": "Tk9OQ0VOT05DRU5PTkNFTk9OQ0VOT05D",
            "ciphertext": "Q0lQSEVSVEVYVF9DSVBIRVJURVhUX0NJUEhFUlRFWFQ",
            "sig": "U0lHTkFUVVJFX1NJR05BVFVSRV9TSUdOQVRVUkVfU0lHTkFUVVJFX1NJR05BVFVSRV9TSUdOQVRVUkVfU0lH",
        });
        value["message"]["blob_ids"] = serde_json::json!([BLOB_ID]);
        serde_json::from_value(value).expect("encrypted fixture")
    }

    /// Panics naming the first forbidden value found in `wire`
    pub fn assert_carries_nothing_forbidden(builder: &str, wire: &str) {
        for value in FORBIDDEN {
            assert!(
                !wire.contains(value),
                "{builder}: a protected push carries {value:?}: {wire}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use revolt_database::events::rabbit::{
        MassMessageSentPayload, MessageSentPayload, PayloadKind, PayloadToService,
    };
    use revolt_models::v0::PushNotification;

    use super::{fixtures, is_protected};

    /// Everything that carries this notification through the queues: to the
    /// two inbound consumers, and from them to each transport's queue
    fn queued(notification: &PushNotification) -> [String; 3] {
        [
            serde_json::to_string(&MessageSentPayload {
                notification: notification.clone(),
                users: vec!["01FD58YK5W7QRV5H3D64KTQYU1".to_string()],
            })
            .unwrap(),
            serde_json::to_string(&MassMessageSentPayload {
                notifications: vec![notification.clone()],
                server_id: fixtures::SERVER_ID.to_string(),
            })
            .unwrap(),
            serde_json::to_string(&PayloadToService {
                notification: PayloadKind::MessageNotification(notification.clone()),
                user_id: "01FD58YK5W7QRV5H3D64KTQYU1".to_string(),
                session_id: "01FD58YK5W7QRV5H3D64KTQYZ1".to_string(),
                token: "token".to_string(),
                extras: HashMap::new(),
            })
            .unwrap(),
        ]
    }

    /// S3: the blob ids of a protected message reach no queue pushd reads or
    /// writes. What the transports send is covered by their own tests, on
    /// the same fixtures with the ids left in
    #[tokio::test]
    async fn protected_notification_is_queued_without_blob_ids() {
        for raw in [
            fixtures::notification(true),
            fixtures::encrypted_on_unflagged_channel(),
        ] {
            // The ids are there, and a queue shows them, before the producer
            // builds the notification
            assert_eq!(
                raw.message.blob_ids,
                Some(vec![fixtures::BLOB_ID.to_string()])
            );
            for wire in queued(&raw) {
                assert!(wire.contains(fixtures::BLOB_ID), "{wire}");
            }

            let push = PushNotification::from(raw.message, None, raw.channel).await;
            assert!(is_protected(&push));
            for wire in queued(&push) {
                for leak in ["blob_ids", fixtures::BLOB_ID] {
                    assert!(!wire.contains(leak), "{leak} in {wire}");
                }
            }
        }
    }

    #[test]
    fn protected_flag_or_ciphertext_marks_a_notification_protected() {
        assert!(is_protected(&fixtures::notification(true)));
        assert!(is_protected(&fixtures::encrypted_on_unflagged_channel()));
        assert!(!is_protected(&fixtures::notification(false)));
    }
}
