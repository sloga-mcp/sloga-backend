use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Channel, Database, PartialMessage, SystemMessage, User, AMQP,
};
use revolt_models::v0::MessageAuthor;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Pins a message
///
/// Pins a message by its id.
#[openapi(tag = "Messaging")]
#[post("/<target>/messages/<msg>/pin")]
pub async fn message_pin(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    target: Reference<'_>,
    msg: Reference<'_>,
) -> Result<EmptyResponse> {
    let channel = target.as_channel(db).await?;
    // Threads inherit their parent channel's permission overrides (a DM is
    // its own target).
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;

    if matches!(channel, Channel::DirectMessage { .. }) {
        // A DM grants no ManageMessages, so either recipient may pin there,
        // but only a recipient: anyone else gets the answer a message fetch
        // in that DM gives them, before the message is looked up.
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;
    } else {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageMessages)?;

        // Archived/locked threads reject participation.
        crate::util::threads::ensure_thread_writable(&channel, &permissions)?;
    }
    crate::util::prot_gate::refuse_if_tank_frozen(db, &channel, &permission_channel).await?;

    let mut message = msg.as_message_in_channel(db, channel.id()).await?;

    // A timed message is never pinned: a pin would keep pointing at it
    // after the server deletes it. Checked after the permission checks and
    // the fetch, so a caller who could not pin learns nothing about it.
    if message.ephemeral.is_some() {
        return Err(create_error!(FailedValidation {
            error: "ephemeral messages cannot be pinned".to_string()
        }));
    }

    if message.pinned.unwrap_or_default() {
        return Err(create_error!(AlreadyPinned));
    }

    message
        .update(
            db,
            PartialMessage {
                pinned: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await?;

    // A protected channel stores no plaintext rows, so the pin stands but
    // its system message is not sent (decision 16): the route still succeeds.
    // A thread is judged by its parent (W2 audit B1).
    if !channel.is_protected() && !permission_channel.is_protected() && message.encrypted.is_none()
    {
        SystemMessage::MessagePinned {
            id: message.id.clone(),
            by: user.id.clone(),
        }
        .into_message(channel.id().to_string())
        .send(
            db,
            Some(amqp),
            MessageAuthor::System {
                username: &user.username,
                avatar: user.avatar.as_ref().map(|file| file.id.as_ref()),
            },
            None,
            None,
            &channel,
            false,
        )
        .await?;
    }

    Ok(EmptyResponse)
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{
        events::client::EventV1,
        util::{idempotency::IdempotencyKey, reference::Reference},
        Channel, Database, Member, Message, MessageFilter, MessageQuery, MessageTimePeriod, Server,
    };
    use revolt_models::v0::{self, SystemMessage};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    #[test]
    fn pin_message() {
        crate::util::test::rt().block_on(pin_message_case())
    }

    async fn pin_message_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;

        let (server, channels) = Server::create(
            &harness.db,
            v0::DataCreateServer {
                name: "Test Server".to_string(),
                ..Default::default()
            },
            &user,
            true,
        )
        .await
        .expect("Failed to create test server");

        let (member, channels) = Member::create(&harness.db, &server, &user, Some(channels))
            .await
            .expect("Failed to create member");
        let channel = &channels[0];

        let message = Message::create_from_api(
            &harness.db,
            None,
            channel.clone(),
            v0::DataMessageSend {
                content: Some("Test message".to_string()),
                nonce: None,
                attachments: None,
                replies: None,
                embeds: None,
                masquerade: None,
                interactions: None,
                components: None,
                sticker_ids: None,
                encrypted: None,
                ephemeral: None,
                blob_ids: None,
                flags: None,
            },
            v0::MessageAuthor::User(&user.clone().into(&harness.db, Some(&user)).await),
            Some(user.clone().into(&harness.db, Some(&user)).await),
            Some(member.into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("0".to_string()),
            false,
            false,
        )
        .await
        .expect("Failed to create message");

        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/pin",
                channel.id(),
                &message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);
        drop(response);

        harness
            .wait_for_event(channel.id(), |event| match event {
                EventV1::Message(message) => match &message.system {
                    Some(SystemMessage::MessagePinned { by, .. }) => {
                        assert_eq!(by, &user.id);

                        true
                    }
                    _ => false,
                },
                _ => false,
            })
            .await;

        harness
            .wait_for_event(channel.id(), |event| match event {
                EventV1::MessageUpdate {
                    id,
                    channel: channel_id,
                    data,
                    ..
                } => {
                    assert_eq!(id, &message.id);
                    assert_eq!(channel_id, channel.id());
                    assert_eq!(data.pinned, Some(true));

                    true
                }
                _ => false,
            })
            .await;

        let updated_message = Reference::from_unchecked(&message.id)
            .as_message(&harness.db)
            .await
            .expect("Failed to find updated message");

        assert_eq!(updated_message.pinned, Some(true));
    }

    /// A DM between `a` and `b` and a plain message from `a` in it
    async fn dm_with_message(
        harness: &TestHarness,
        a: &revolt_database::User,
        b: &revolt_database::User,
    ) -> (String, Message) {
        let dm = Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: dm.clone(),
                active: true,
                recipients: vec![a.id.clone(), b.id.clone()],
                last_message_id: None,
            })
            .await
            .expect("dm");

        let message = Message {
            id: Ulid::new().to_string(),
            channel: dm.clone(),
            author: a.id.clone(),
            content: Some("Between the two of us".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&message).await.expect("message");
        (dm, message)
    }

    /// Every stored row in `channel_id`
    async fn rows_in(harness: &TestHarness, channel_id: &str) -> Vec<Message> {
        harness
            .db
            .fetch_messages(MessageQuery {
                limit: Some(50),
                filter: MessageFilter {
                    channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("the channel's messages")
    }

    /// Only a recipient may pin in a DM. Someone outside it who knows the
    /// DM's id and a message id gets the answer a message fetch in that DM
    /// gives them, the message stays unpinned and no system message is
    /// stored. A recipient still pins (positive control: the refusal is
    /// the membership and nothing else).
    ///
    /// Control: the `da871857` route, which skips every check for a DM,
    /// answers the outsider 204 and posts `MessagePinned` into the DM.
    #[test]
    fn pin_in_a_dm_by_an_outsider_is_refused() {
        crate::util::test::rt().block_on(pin_in_a_dm_by_an_outsider_is_refused_case())
    }

    async fn pin_in_a_dm_by_an_outsider_is_refused_case() {
        let harness = TestHarness::new().await;
        let (_, _, alice) = harness.new_user().await;
        let (_, bob_session, bob) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let (dm, message) = dm_with_message(&harness, &alice, &bob).await;

        let (status, body) = pin(&harness, &outsider_session.token, &dm, &message.id).await;

        let fetched = harness
            .client
            .get(format!("/channels/{}/messages/{}", dm, message.id))
            .header(Header::new(
                "x-session-token",
                outsider_session.token.to_string(),
            ))
            .dispatch()
            .await;
        let fetch_status = fetched.status();
        let fetch_body: Value =
            serde_json::from_str(&fetched.into_string().await.expect("the fetch's answer"))
                .expect("a JSON error");

        assert_eq!(status, Status::Forbidden, "{}", body);
        assert_eq!(body["type"], "MissingPermission", "{}", body);
        assert_eq!(body["permission"], "ViewChannel", "{}", body);
        assert_eq!((status, &body), (fetch_status, &fetch_body));

        let stored = harness
            .db
            .fetch_message(&message.id)
            .await
            .expect("the message");
        assert_eq!(stored.pinned, None);
        let rows = rows_in(&harness, &dm).await;
        assert!(
            rows.iter().all(|row| row.system.is_none()),
            "a system message was stored: {:?}",
            rows
        );

        let (status, body) = pin(&harness, &bob_session.token, &dm, &message.id).await;
        assert_eq!(status, Status::NoContent, "{}", body);

        let stored = harness
            .db
            .fetch_message(&message.id)
            .await
            .expect("the message");
        assert_eq!(stored.pinned, Some(true));
        let pinned_by_bob = rows_in(&harness, &dm)
            .await
            .into_iter()
            .filter(|row| {
                matches!(
                    &row.system,
                    Some(revolt_database::SystemMessage::MessagePinned { id, by })
                        if id == &message.id && by == &bob.id
                )
            })
            .count();
        assert_eq!(pinned_by_bob, 1);
    }

    async fn pin(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        id: &str,
    ) -> (Status, Value) {
        let response = harness
            .client
            .post(format!("/channels/{}/messages/{}/pin", channel_id, id))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body = response
            .into_string()
            .await
            .map(|body| serde_json::from_str(&body).unwrap_or(Value::String(body)))
            .unwrap_or(Value::Null);
        (status, body)
    }

    /// Mark `channel_id` protected under its stored plaintext rows, raw, as
    /// the R15 compensation window can leave a stray behind
    async fn protect_under_stored_rows(db: &Database, channel_id: &str) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::TextChannel { protected, .. }) => *protected = true,
                    other => panic!("expected a text channel, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "protected": true } },
                    )
                    .await
                    .expect("raw protect");
                assert_eq!(result.matched_count, 1);
            }
        }

        assert!(db
            .fetch_channel(channel_id)
            .await
            .expect("channel")
            .is_protected());
    }

    /// Pin `id` in `channel_id` and expect the protected outcome: 204, the
    /// `pinned` update stored and published, and no `MessagePinned` system
    /// message, neither as a row nor as a `Message` event on the channel
    async fn assert_pinned_silently(
        harness: &mut TestHarness,
        token: &str,
        channel_id: &str,
        id: &str,
    ) {
        let (status, body) = pin(harness, token, channel_id, id).await;
        assert_eq!(status, Status::NoContent, "{}", body);

        let stored = Reference::from_unchecked(id)
            .as_message(&harness.db)
            .await
            .expect("the pinned message");
        assert_eq!(stored.pinned, Some(true));

        let rows = harness
            .db
            .fetch_messages(MessageQuery {
                limit: Some(50),
                filter: MessageFilter {
                    channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("the channel's messages");
        assert!(
            rows.iter().all(|row| row.system.is_none()),
            "a system message was stored: {:?}",
            rows
        );

        harness
            .wait_for_event(channel_id, |event| match event {
                EventV1::MessageUpdate {
                    id: updated, data, ..
                } => updated == id && data.pinned == Some(true),
                _ => false,
            })
            .await;

        // Redis pub/sub is FIFO per subscription and the route awaits its
        // publishes: once this later marker is seen, anything the pin
        // published on the channel topic is in the event buffer
        let marker = Ulid::new().to_string();
        EventV1::ChannelAck {
            id: channel_id.to_string(),
            user: marker.clone(),
            message_id: marker.clone(),
        }
        .p(channel_id.to_string())
        .await;
        harness
            .wait_for_event(channel_id, |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &marker,
                _ => false,
            })
            .await;
        harness.assert_no_buffered_event(
            channel_id,
            |event| matches!(event, EventV1::Message(message) if message.system.is_some()),
        );
    }

    /// Decision 16: pinning an encrypted message in a protected channel
    /// succeeds (204) and stores `pinned`, but sends no `MessagePinned`
    /// system message. `pin_message` is the unprotected positive control.
    ///
    /// Control: the system message sent unconditionally (the route at
    /// `db0f44d4`), which the protected insert floor refuses.
    #[test]
    fn protected_pin_sends_no_system_message() {
        crate::util::test::rt().block_on(protected_pin_sends_no_system_message_case())
    }

    async fn protected_pin_sends_no_system_message_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let message = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;

        assert!(protected.channel.is_protected());
        assert!(message.encrypted.is_some());
        assert_pinned_silently(
            &mut harness,
            &session.token,
            protected.channel.id(),
            &message.id,
        )
        .await;
    }

    /// Decision 16 keys on the channel too: a plaintext stray left in a
    /// protected channel (R15) is pinned without a system message.
    ///
    /// Control: as `protected_pin_sends_no_system_message`.
    #[test]
    fn protected_pin_of_a_stray_sends_no_system_message() {
        crate::util::test::rt().block_on(protected_pin_of_a_stray_sends_no_system_message_case())
    }

    async fn protected_pin_of_a_stray_sends_no_system_message_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, channel) = harness.new_protectable_channel(&owner).await;

        let stray = Message {
            id: Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: owner.id.clone(),
            content: Some("Stray".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&stray).await.expect("message");
        protect_under_stored_rows(&harness.db, channel.id()).await;

        assert_pinned_silently(&mut harness, &session.token, channel.id(), &stray.id).await;
    }

    /// Decision 18: a member without ManageMessages gets the pre-W2 error,
    /// byte-identical for a protected and an unprotected channel, and the
    /// message stays unpinned in both.
    #[test]
    fn pin_without_permission_is_identical_protected_or_not() {
        crate::util::test::rt()
            .block_on(pin_without_permission_is_identical_protected_or_not_case())
    }

    async fn pin_without_permission_is_identical_protected_or_not_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let sealed = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;

        let (server, open) = harness.new_protectable_channel(&owner).await;
        harness.join_server(&server, &member).await;
        let plain = Message {
            id: Ulid::new().to_string(),
            channel: open.id().to_string(),
            author: owner.id.clone(),
            content: Some("Open".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&plain).await.expect("message");

        let (protected_status, protected_body) = pin(
            &harness,
            &member_session.token,
            protected.channel.id(),
            &sealed.id,
        )
        .await;
        let (open_status, open_body) =
            pin(&harness, &member_session.token, open.id(), &plain.id).await;

        assert_eq!(open_body["type"], "MissingPermission", "{}", open_body);
        assert_eq!(open_body["permission"], "ManageMessages", "{}", open_body);
        assert_eq!(protected_status, open_status);
        assert_eq!(protected_body, open_body);

        for id in [&sealed.id, &plain.id] {
            let stored = Reference::from_unchecked(id)
                .as_message(&harness.db)
                .await
                .expect("the message");
            assert_eq!(stored.pinned, None, "{}", id);
        }
    }

    /// W2 audit B1: decision 16 judges a thread by its parent. A pin in a
    /// thread left under a protected parent (stored directly, its row
    /// written before the flag) stands, with no system message.
    ///
    /// Control: the `2acdf5f0` route (judges the thread itself) → the
    /// system message reaches the floor, which refuses it, and the route
    /// answers 400.
    #[test]
    fn pin_in_a_thread_under_a_protected_parent_sends_no_system_message() {
        crate::util::test::rt()
            .block_on(pin_in_a_thread_under_a_protected_parent_sends_no_system_message_case())
    }

    async fn pin_in_a_thread_under_a_protected_parent_sends_no_system_message_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, parent) = harness.new_protectable_channel(&owner).await;
        let thread = Channel::Thread {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            parent_channel: parent.id().to_string(),
            name: "Thread".to_string(),
            creator: owner.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        harness.db.insert_channel(&thread).await.expect("thread");

        let stray = Message {
            id: Ulid::new().to_string(),
            channel: thread.id().to_string(),
            author: owner.id.clone(),
            content: Some("Stray".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&stray).await.expect("message");
        protect_under_stored_rows(&harness.db, parent.id()).await;

        assert_pinned_silently(&mut harness, &session.token, thread.id(), &stray.id).await;
    }

    /// A timed message in a DM cannot be pinned: the route's own
    /// `FailedValidation`, the stored message unchanged and no system
    /// message stored. A plain message in the same DM pins (positive
    /// control: the refusal is the timer and nothing else).
    ///
    /// Control: the check removed → the timed pin answers 204.
    #[test]
    fn pin_of_a_timed_message_is_refused() {
        crate::util::test::rt().block_on(pin_of_a_timed_message_is_refused_case())
    }

    async fn pin_of_a_timed_message_is_refused_case() {
        use super::super::message_send::test::{e2ee_dm, e2ee_request};
        use rocket::http::Method;
        use serde_json::json;

        let harness = TestHarness::new().await;
        let (session, _, _, _, dm) = e2ee_dm(&harness).await;
        let path = format!("/channels/{}/messages", dm.id());

        let timed = e2ee_request(
            &harness,
            Method::Post,
            &path,
            &session,
            Some(&json!({ "content": "timed", "ephemeral": { "ttl_s": 60 } })),
        )
        .await;
        assert_eq!(timed.0, Status::Ok, "{}", timed.1);
        let timed_id = timed.1["_id"].as_str().expect("an id").to_string();
        let plain = e2ee_request(
            &harness,
            Method::Post,
            &path,
            &session,
            Some(&json!({ "content": "plain" })),
        )
        .await;
        assert_eq!(plain.0, Status::Ok, "{}", plain.1);
        let plain_id = plain.1["_id"].as_str().expect("an id").to_string();

        let before = harness.db.fetch_message(&timed_id).await.expect("stored");
        assert!(before.ephemeral.is_some(), "precondition: a timed message");

        let (status, body) = pin(&harness, &session.token, dm.id(), &timed_id).await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert_eq!(body["type"], "FailedValidation", "{}", body);
        assert_eq!(
            body["error"], "ephemeral messages cannot be pinned",
            "{}",
            body
        );
        assert_eq!(
            harness.db.fetch_message(&timed_id).await.expect("stored"),
            before,
            "the refused pin left the message unchanged"
        );

        let (status, body) = pin(&harness, &session.token, dm.id(), &plain_id).await;
        assert_eq!(status, Status::NoContent, "{}", body);
        assert_eq!(
            harness
                .db
                .fetch_message(&plain_id)
                .await
                .expect("stored")
                .pinned,
            Some(true)
        );

        // Only the plain pin's system message was stored
        let pinned: Vec<_> = harness
            .db
            .fetch_messages(MessageQuery {
                limit: Some(50),
                filter: MessageFilter {
                    channel: Some(dm.id().to_string()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("the DM's messages")
            .into_iter()
            .filter_map(|row| match row.system {
                Some(revolt_database::SystemMessage::MessagePinned { id, .. }) => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(pinned, vec![plain_id]);
    }
}
