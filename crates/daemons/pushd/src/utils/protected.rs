use revolt_models::v0::{Channel, Message, PushNotification, PROTECTED_PUSH_BODY};

/// Title of every content-free push: a protected-channel message (S8-O4) or
/// a timed one. The body is `PROTECTED_PUSH_BODY`; neither names the author
/// or the channel
pub const PROTECTED_PUSH_TITLE: &str = "Sloga";

/// Title and body of the push for a seat request in a Protected server. They
/// name neither the server nor who asked
pub const SEAT_REQUEST_PUSH_TITLE: &str = "Seat request";
pub const SEAT_REQUEST_PUSH_BODY: &str = "Someone asked for a seat in your Protected server.";

/// An encrypted message, or any message in a protected channel, even if the
/// channel copy is stale and lacks the flag
fn is_protected(notification: &PushNotification) -> bool {
    notification.message.encrypted.is_some()
        || matches!(
            notification.channel,
            Channel::TextChannel {
                protected: true,
                ..
            }
        )
}

/// A timed (disappearing) message. Its text must not outlive it on a lock
/// screen or in a push service's store
fn is_timed(notification: &PushNotification) -> bool {
    notification.message.ephemeral.is_some()
}

/// Whether a message push goes out content-free: the generic title and body
/// and the routing ids only. The one predicate every transport and the
/// renderer read, so none of them can handle one case and miss the other
pub fn is_content_hidden(notification: &PushNotification) -> bool {
    is_protected(notification) || is_timed(notification)
}

/// A timed message's push cut down, before it is queued for the transports,
/// to what the content-free alert is built from: the generic title and body,
/// no avatar and no attachment, and a message that keeps only its ids, flags
/// and timer. The timer stays so every transport still reads the push as
/// content-hidden. Timed messages exist only in 1:1 direct messages, whose
/// channel carries ids and no name, so the channel is kept. Any other push is
/// returned as it is
pub fn without_timed_content(notification: PushNotification) -> PushNotification {
    if !is_timed(&notification) {
        return notification;
    }

    let PushNotification {
        tag,
        timestamp,
        url,
        message,
        channel,
        ..
    } = notification;

    PushNotification {
        author: PROTECTED_PUSH_TITLE.to_string(),
        icon: String::new(),
        image: None,
        body: PROTECTED_PUSH_BODY.to_string(),
        raw_body: None,
        tag,
        timestamp,
        url,
        message: timed_message_ids(message),
        channel,
    }
}

/// The message a timed push keeps. Every field is spelled out, so a field
/// added to `Message` later fails to compile here instead of passing through
fn timed_message_ids(message: Message) -> Message {
    Message {
        id: message.id,
        nonce: None,
        channel: message.channel,
        author: message.author,
        user: None,
        member: None,
        webhook: None,
        content: None,
        system: None,
        attachments: None,
        edited: None,
        embeds: None,
        mentions: None,
        role_mentions: None,
        replies: None,
        reactions: Default::default(),
        interactions: Default::default(),
        masquerade: None,
        pinned: None,
        thread_id: None,
        command_context: None,
        components: None,
        sticker_ids: None,
        poll: None,
        softres: None,
        forwarded: None,
        crosspost: None,
        encrypted: None,
        ephemeral: message.ephemeral,
        // Timed messages are never protected (both checks refuse a timer
        // there), so there are no channel files to keep
        blob_ids: None,
        flags: message.flags,
    }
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

    /// The timer a timed fixture carries
    pub const EXPIRES_AT: &str = "2099-01-01T00:00:00.000Z";

    /// A timed message on an unprotected server text channel. Timed messages
    /// only exist in direct messages, but the channel's name and server are
    /// filled in here, so the timer alone must be what hides the content
    pub fn timed_on_unflagged_channel() -> PushNotification {
        let mut value = serde_json::to_value(notification(false)).unwrap();
        value["message"]["ephemeral"] = serde_json::json!({ "expires_at": EXPIRES_AT });
        serde_json::from_value(value).expect("timed fixture")
    }

    /// A timed message in a direct message, as the producer builds it: the
    /// full content, the author's name and avatar, an attachment. The
    /// recipients name the author by id
    pub fn timed_direct_message() -> PushNotification {
        let mut value = serde_json::to_value(timed_on_unflagged_channel()).unwrap();
        value["channel"] = serde_json::json!({
            "channel_type": "DirectMessage",
            "_id": CHANNEL_ID,
            "active": true,
            "recipients": [AUTHOR_ID, "01FD58YK5W7QRV5H3D64KTQYR1"],
        });
        serde_json::from_value(value).expect("timed DM fixture")
    }

    /// Both timed fixtures
    pub fn timed() -> [PushNotification; 2] {
        [timed_on_unflagged_channel(), timed_direct_message()]
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use revolt_database::events::rabbit::{
        MassMessageSentPayload, MessageSentPayload, PayloadKind, PayloadToService,
    };
    use revolt_models::v0::{PushNotification, PROTECTED_PUSH_BODY};

    use super::{
        fixtures, is_content_hidden, is_protected, is_timed, without_timed_content,
        PROTECTED_PUSH_TITLE,
    };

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

    #[test]
    fn a_timer_alone_hides_the_content() {
        for alert in fixtures::timed() {
            assert!(is_timed(&alert));
            assert!(!is_protected(&alert), "the timer is the only reason");
            assert!(is_content_hidden(&alert));
        }

        assert!(is_content_hidden(&fixtures::notification(true)));
        assert!(is_content_hidden(
            &fixtures::encrypted_on_unflagged_channel()
        ));
        assert!(!is_content_hidden(&fixtures::notification(false)));
    }

    /// What pushd queues for the transports keeps no text, name, avatar,
    /// attachment or nonce of a timed message, and still reads as timed
    #[test]
    fn a_timed_push_is_queued_without_its_content() {
        let stripped = without_timed_content(fixtures::timed_direct_message());
        let wire = serde_json::to_string(&stripped).unwrap();

        for value in [
            fixtures::AUTHOR_NAME,
            fixtures::AVATAR_URL,
            fixtures::ATTACHMENT_URL,
            fixtures::NONCE,
            fixtures::STRAY_BODY,
            fixtures::STRAY_CONTENT,
        ] {
            assert!(
                !wire.contains(value),
                "a queued timed push carries {value:?}: {wire}"
            );
        }

        assert!(is_content_hidden(&stripped));
        assert_eq!(stripped.author, PROTECTED_PUSH_TITLE);
        assert_eq!(stripped.body, PROTECTED_PUSH_BODY);
        assert_eq!(stripped.raw_body, None);
        assert_eq!(stripped.image, None);
        assert_eq!(stripped.message.id, fixtures::MESSAGE_ID);
        assert_eq!(stripped.message.channel, fixtures::CHANNEL_ID);
        assert_eq!(stripped.url, fixtures::URL);
        assert_eq!(stripped.tag, fixtures::CHANNEL_ID);
    }

    /// Anything that is not timed is queued exactly as it arrived
    #[test]
    fn a_push_that_is_not_timed_is_queued_as_it_is() {
        for alert in [
            fixtures::notification(false),
            fixtures::notification(true),
            fixtures::encrypted_on_unflagged_channel(),
        ] {
            assert_eq!(without_timed_content(alert.clone()), alert);
        }
    }
}
