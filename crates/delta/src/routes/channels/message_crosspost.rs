use std::time::{Duration, SystemTime};

use revolt_config::config;
use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Channel, Database, Message, MessageFlagsValue, PartialMessage, User, AMQP,
};
use revolt_models::v0::{self, MessageFlags};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use ulid::Ulid;

/// # Publish (crosspost) an announcement message
///
/// Publishes a message from an announcement channel: flags the origin as
/// `Crossposted` and fans a webhook-authored copy (carrying server-set
/// origin attribution) into every follower channel.
///
/// The caller needs `SendMessage`, plus `ManageMessages` when publishing
/// someone else's message. A message can only be published once, and a
/// delivered crosspost copy can never be re-published (loop prevention).
#[openapi(tag = "Messaging")]
#[post("/<channel>/messages/<msg>/crosspost")]
pub async fn message_crosspost(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    channel: Reference<'_>,
    msg: Reference<'_>,
) -> Result<Json<v0::Message>> {
    // The source must be a server text channel flagged as an announcement
    // channel — this type constraint IS the server-side E2EE fail-closed
    // guarantee (DMs/groups can never be announcement channels).
    let source_channel = channel.as_channel(db).await?;
    let (source_channel_id, source_server_id, is_announcement) = match &source_channel {
        Channel::TextChannel {
            id,
            server,
            announcement,
            ..
        } => (id.clone(), server.clone(), *announcement == Some(true)),
        _ => return Err(create_error!(NotAnAnnouncementChannel)),
    };
    if !is_announcement {
        return Err(create_error!(NotAnAnnouncementChannel));
    }

    let mut origin = msg.as_message_in_channel(db, &source_channel_id).await?;

    // Permission: SendMessage, and ManageMessages when it isn't your message.
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&source_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;
    if origin.author != user.id {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageMessages)?;
    }

    // A voice channel without a text chat publishes nothing.
    source_channel.refuse_no_text()?;

    // A protected channel never publishes: every copy is a plaintext,
    // webhook-authored message. Only reachable through a stored channel that
    // breaks the announcement/protected exclusion, so this holds it here too.
    // Refused after the permission check, so a caller who may not publish
    // learns nothing about the channel's protected status.
    if source_channel.is_protected() || origin.encrypted.is_some() {
        return Err(create_error!(ChannelProtected));
    }

    // A timed message never publishes: the copies would outlive it. Only a
    // 1:1 DM holds timed messages and only an announcement channel reaches
    // this point, so this is defence in depth. After the permission check,
    // before any write.
    if origin.ephemeral.is_some() {
        return Err(create_error!(FailedValidation {
            error: "ephemeral messages cannot be crossposted".to_string()
        }));
    }

    // System messages don't publish.
    if origin.system.is_some() {
        return Err(create_error!(InvalidOperation));
    }

    // A guest's message never publishes: the copies are written by a
    // webhook, so they would stay behind when the guest and everything it
    // wrote are removed. The caller is never a guest on this route, so only
    // someone else's message is looked at. An author whose row is gone was
    // no live guest: a guest's messages are deleted before its row is. Any
    // other failed read refuses.
    if origin.webhook.is_none() && origin.author != user.id {
        match db.fetch_user(&origin.author).await {
            Ok(author) if author.is_guest() => return Err(create_error!(InvalidOperation)),
            Ok(_) => {}
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
            Err(error) => return Err(error),
        }
    }

    // Already published, or itself a delivered crosspost copy — reject
    // (loop prevention against A→B→A amplification).
    let origin_flags = MessageFlagsValue(origin.flags.unwrap_or(0));
    if origin_flags.has(MessageFlags::Crossposted) || origin_flags.has(MessageFlags::IsCrosspost) {
        return Err(create_error!(AlreadyCrossposted));
    }

    // Durable per-channel hourly publish cap (counted from Crossposted-flag
    // messages in the last hour — no separate collection needed).
    let cfg = config().await;
    let hourly_cap = cfg.features.limits.global.crossposts_per_hour;
    let hour_ago = Ulid::from_datetime(SystemTime::now() - Duration::from_secs(3600)).to_string();
    if db
        .count_crossposts_since(&source_channel_id, &hour_ago)
        .await?
        >= hourly_cap
    {
        return Err(create_error!(TooManyCrossposts { max: hourly_cap }));
    }

    // 1) Flag the origin as published (fans a MessageUpdate to the source).
    let mut new_flags = origin_flags;
    new_flags.set(MessageFlags::Crossposted, true);
    origin
        .update(
            db,
            PartialMessage {
                flags: Some(new_flags.0),
                ..Default::default()
            },
            vec![],
        )
        .await?;

    // 2) Fan a webhook-authored copy into every follower channel. Bounded by
    //    the follower cap; dead follows are reaped lazily.
    let attribution = v0::CrosspostInfo {
        message_id: origin.id.clone(),
        channel_id: source_channel_id.clone(),
        server_id: source_server_id,
    };

    for follow in db.fetch_follows_by_source(&source_channel_id).await? {
        // Target channel must still exist and be a server text channel.
        let target_channel = match db.fetch_channel(&follow.target_channel).await {
            Ok(target @ Channel::TextChannel { .. }) => target,
            _ => {
                // Dead target — reap the follow (and its now-orphaned webhook).
                db.delete_channel_follow(&follow.id).await.ok();
                db.delete_webhook(&follow.webhook_id).await.ok();
                follow.emit_delete().await;
                continue;
            }
        };

        // A protected follower never receives a plaintext copy, nor does a
        // voice channel without a text chat. Skipped before any delivery or
        // reaping: the follow and its webhook stay.
        if target_channel.is_protected() || target_channel.refuse_no_text().is_err() {
            log::info!(
                "crosspost {}: skipped protected follower channel {} (follow {})",
                origin.id,
                follow.target_channel,
                follow.id
            );
            continue;
        }

        // Webhook must still exist (it authors + gates the delivered copy).
        let webhook = match db.fetch_webhook(&follow.webhook_id).await {
            Ok(webhook) => webhook,
            Err(_) => {
                db.delete_channel_follow(&follow.id).await.ok();
                follow.emit_delete().await;
                continue;
            }
        };

        // MVP delivers content + embeds only. If the origin carried neither
        // (attachment- or sticker-only announcement — those are stripped),
        // there is nothing to render, so skip this follower rather than
        // deliver a blank message.
        let has_body = origin.content.as_ref().is_some_and(|c| !c.is_empty())
            || origin.embeds.as_ref().is_some_and(|e| !e.is_empty());
        if !has_body {
            continue;
        }

        let v0_webhook: v0::Webhook = webhook.clone().into();

        let mut copy_flags = MessageFlagsValue(0);
        copy_flags.set(MessageFlags::IsCrosspost, true);

        // MVP copies content + embeds only — attachments and stickers are
        // stripped (Autumn file ownership is per-origin-message) alongside
        // mentions / replies / reactions / masquerade.
        let mut copy = Message {
            id: Ulid::new().to_string(),
            channel: follow.target_channel.clone(),
            author: webhook.id.clone(),
            webhook: Some(v0_webhook.clone().into()),
            content: origin.content.clone(),
            embeds: origin.embeds.clone(),
            flags: Some(copy_flags.0),
            crosspost: Some(attribution.clone()),
            ..Default::default()
        };

        // A failed delivery to one follower must not abort the others.
        copy.send(
            db,
            Some(amqp),
            v0::MessageAuthor::Webhook(&v0_webhook),
            None,
            None,
            &target_channel,
            false,
        )
        .await
        .ok();
    }

    let expiry =
        revolt_database::AttachmentExpiry::for_message(db, &origin, Some(&source_channel)).await;
    Ok(Json(origin.into_model(None, None, expiry)))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{
        events::client::EventV1, iso8601_timestamp::Timestamp, Channel, ChannelFollow, Database,
        Message, MessageEphemeral, MessageFilter, MessageFlagsValue, MessageQuery,
        MessageTimePeriod, PartialChannel, Webhook,
    };
    use revolt_models::v0::{self, MessageFlags};
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;
    use ulid::Ulid;

    #[test]
    fn crosspost_flags_origin_and_prevents_reposting() {
        crate::util::test::rt().block_on(crosspost_flags_origin_and_prevents_reposting_case())
    }

    async fn crosspost_flags_origin_and_prevents_reposting_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, channels) = harness.new_server(&user).await;
        let (_, _, message) = harness.new_message(&user, &server, channels.clone()).await;
        let channel = &channels[0];

        // Not an announcement channel yet → rejected.
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/crosspost",
                channel.id(),
                message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "publishing from a non-announcement channel must be rejected"
        );

        // Flag the channel as an announcement channel.
        let response = harness
            .client
            .patch(format!("/channels/{}", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "announcement": true }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Publish succeeds and flags the origin as Crossposted.
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/crosspost",
                channel.id(),
                message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let published: v0::Message = response.into_json().await.expect("`Message`");
        assert!(
            MessageFlagsValue(published.flags).has(MessageFlags::Crossposted),
            "origin must carry the Crossposted flag"
        );

        // Publishing the same message again is rejected (loop prevention).
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/crosspost",
                channel.id(),
                message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "an already-published message cannot be published again"
        );
    }

    #[test]
    fn regular_send_cannot_forge_crosspost_flags() {
        crate::util::test::rt().block_on(regular_send_cannot_forge_crosspost_flags_case())
    }

    async fn regular_send_cannot_forge_crosspost_flags_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        // Attempt to send a normal message carrying the Crossposted bit (128).
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": "fake", "flags": 128 }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "regular send must reject the Crossposted flag (flags > 7)"
        );
    }

    /// Flag `channel` as an announcement channel through the model
    async fn announce(db: &Database, channel: &Channel) {
        let mut channel = channel.clone();
        channel
            .update(
                db,
                PartialChannel {
                    announcement: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("announce");
    }

    /// Set `protected` on a stored channel directly, past the protect
    /// route's checks: no protected announcement channel or protected
    /// channel holding plaintext can be made any other way
    async fn protect_raw(db: &Database, channel_id: &str) {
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

    /// A plaintext row by `author` in `channel`, stored through the driver
    async fn insert_plaintext(db: &Database, channel: &Channel, author: &str) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: author.to_string(),
            content: Some("Announcement".to_string()),
            ..Default::default()
        };
        db.insert_message(&message)
            .await
            .expect("Failed to store test plaintext message");
        message
    }

    /// A follow of `source` from `target`, with its webhook, stored the way
    /// `follow_channel` stores them
    async fn follow(
        db: &Database,
        source: &Channel,
        target: &Channel,
        created_by: &str,
    ) -> ChannelFollow {
        let webhook = Webhook {
            id: Ulid::new().to_string(),
            name: "Follower".to_string(),
            avatar: None,
            creator_id: created_by.to_string(),
            channel_id: target.id().to_string(),
            permissions: 0,
            token: Some(Ulid::new().to_string()),
        };
        webhook.create(db).await.expect("`Webhook`");

        let follow = ChannelFollow {
            id: Ulid::new().to_string(),
            source_channel: source.id().to_string(),
            source_server: source.server().expect("a server channel").to_string(),
            target_channel: target.id().to_string(),
            target_server: target.server().expect("a server channel").to_string(),
            webhook_id: webhook.id,
            created_by: created_by.to_string(),
            created_at: 0,
        };
        db.insert_channel_follow(&follow)
            .await
            .expect("`ChannelFollow`");
        follow
    }

    async fn channel_messages(db: &Database, channel_id: &str) -> Vec<Message> {
        db.fetch_messages(MessageQuery {
            limit: Some(10),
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

    /// POST the crosspost route; the status and the raw body
    async fn crosspost(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        message_id: &str,
    ) -> (Status, String) {
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/crosspost",
                channel_id, message_id
            ))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    fn error_type(body: &str) -> String {
        let body: serde_json::Value = serde_json::from_str(body).expect("an error body");
        body["type"].as_str().unwrap_or_default().to_string()
    }

    /// Publish a marker `ChannelAck` on `user`'s private topic and wait for
    /// it. Redis pub/sub is FIFO on the harness's one subscription, so once
    /// the marker is seen everything the request published before it is in
    /// the event buffer, where `assert_no_buffered_event` can see it.
    async fn flush_with_marker(harness: &mut TestHarness, user: &str, channel_id: &str) {
        let marker = Ulid::new().to_string();

        EventV1::ChannelAck {
            id: channel_id.to_string(),
            user: user.to_string(),
            message_id: marker.clone(),
        }
        .private(user.to_string())
        .await;

        harness
            .wait_for_event(&format!("{user}!"), |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &marker,
                _ => false,
            })
            .await;
    }

    #[test]
    fn crosspost_from_a_protected_channel_is_refused_without_side_effects() {
        crate::util::test::rt()
            .block_on(crosspost_from_a_protected_channel_is_refused_without_side_effects_case())
    }

    async fn crosspost_from_a_protected_channel_is_refused_without_side_effects_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, source) = harness.new_protectable_channel(&owner).await;
        announce(&harness.db, &source).await;
        let origin = insert_plaintext(&harness.db, &source, &owner.id).await;
        let (_, target) = harness.new_protectable_channel(&owner).await;
        let follow = follow(&harness.db, &source, &target, &owner.id).await;
        protect_raw(&harness.db, source.id()).await;

        let (status, body) = crosspost(&harness, &session.token, source.id(), &origin.id).await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert_eq!(error_type(&body), "ChannelProtected", "{}", body);

        // Nothing written: the origin is not flagged, no copy was delivered,
        // and the follow and its webhook are untouched
        assert_eq!(
            harness
                .db
                .fetch_message(&origin.id)
                .await
                .expect("the origin"),
            origin
        );
        assert!(channel_messages(&harness.db, target.id()).await.is_empty());
        harness
            .db
            .fetch_follow(&follow.id)
            .await
            .expect("the follow stays");
        harness
            .db
            .fetch_webhook(&follow.webhook_id)
            .await
            .expect("the webhook stays");

        // Nothing published: no origin update, no delivered copy
        flush_with_marker(&mut harness, &owner.id, source.id()).await;
        harness.assert_no_buffered_event(source.id(), |event| match event {
            EventV1::MessageUpdate { id, .. } => id == &origin.id,
            _ => false,
        });
        harness.assert_no_buffered_event(target.id(), |event| matches!(event, EventV1::Message(_)));
    }

    #[test]
    fn crosspost_skips_protected_followers_and_delivers_to_the_rest() {
        crate::util::test::rt()
            .block_on(crosspost_skips_protected_followers_and_delivers_to_the_rest_case())
    }

    async fn crosspost_skips_protected_followers_and_delivers_to_the_rest_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, source) = harness.new_protectable_channel(&owner).await;
        announce(&harness.db, &source).await;
        let origin = insert_plaintext(&harness.db, &source, &owner.id).await;

        let (_, open) = harness.new_protectable_channel(&owner).await;
        let (_, protected) = harness.new_protectable_channel(&owner).await;
        let (_, protected_orphan) = harness.new_protectable_channel(&owner).await;
        let open_follow = follow(&harness.db, &source, &open, &owner.id).await;
        let protected_follow = follow(&harness.db, &source, &protected, &owner.id).await;
        let orphan_follow = follow(&harness.db, &source, &protected_orphan, &owner.id).await;

        // Both followers were protected after they followed; one of them has
        // also lost its webhook, which an unprotected follower gets reaped for
        protect_raw(&harness.db, protected.id()).await;
        protect_raw(&harness.db, protected_orphan.id()).await;
        harness
            .db
            .delete_webhook(&orphan_follow.webhook_id)
            .await
            .expect("delete the webhook");

        // The unprotected source publishes (positive control)
        let (status, body) = crosspost(&harness, &session.token, source.id(), &origin.id).await;
        assert_eq!(status, Status::Ok, "{}", body);
        let published: v0::Message = serde_json::from_str(&body).expect("`Message`");
        assert!(MessageFlagsValue(published.flags).has(MessageFlags::Crossposted));

        // The unprotected follower receives its copy
        let delivered = channel_messages(&harness.db, open.id()).await;
        assert_eq!(delivered.len(), 1, "{:?}", delivered);
        assert_eq!(delivered[0].author, open_follow.webhook_id);
        assert_eq!(
            delivered[0]
                .crosspost
                .as_ref()
                .map(|c| c.message_id.as_str()),
            Some(origin.id.as_str())
        );

        // The protected followers are skipped before any delivery or
        // reaping: no copy, and every follow and webhook still stands
        assert!(channel_messages(&harness.db, protected.id())
            .await
            .is_empty());
        assert!(channel_messages(&harness.db, protected_orphan.id())
            .await
            .is_empty());
        harness
            .db
            .fetch_follow(&protected_follow.id)
            .await
            .expect("the protected follower's follow stays");
        harness
            .db
            .fetch_webhook(&protected_follow.webhook_id)
            .await
            .expect("the protected follower's webhook stays");
        harness
            .db
            .fetch_follow(&orphan_follow.id)
            .await
            .expect("a protected follower is never reaped by a publish");
    }

    /// Put `blob_ids` on a stored row through the driver: `insert_message`
    /// refuses them outside a protected channel
    async fn store_blob_ids(db: &Database, message_id: &str, ids: &[String]) {
        match db {
            Database::Reference(reference) => {
                let mut messages = reference.messages.lock().await;
                let message = messages.get_mut(message_id).expect("the stored message");
                message.blob_ids = Some(ids.to_vec());
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("messages")
                    .update_one(
                        doc! { "_id": message_id },
                        doc! { "$set": { "blob_ids": ids.to_vec() } },
                    )
                    .await
                    .expect("raw blob_ids");
                assert_eq!(result.matched_count, 1);
            }
        }

        let stored = db.fetch_message(message_id).await.expect("the message");
        assert_eq!(stored.blob_ids.as_deref(), Some(ids));
    }

    /// A delivered copy never carries the origin's `blob_ids` (S3), even when
    /// a stray origin row does. From a protected channel such a row is
    /// refused like any other.
    #[test]
    fn crosspost_never_carries_blob_ids() {
        crate::util::test::rt().block_on(Box::pin(crosspost_never_carries_blob_ids_case()))
    }

    async fn crosspost_never_carries_blob_ids_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, source) = harness.new_protectable_channel(&owner).await;
        announce(&harness.db, &source).await;
        let (_, target) = harness.new_protectable_channel(&owner).await;
        follow(&harness.db, &source, &target, &owner.id).await;

        let origin = insert_plaintext(&harness.db, &source, &owner.id).await;
        let second = insert_plaintext(&harness.db, &source, &owner.id).await;
        let ids = vec![Ulid::new().to_string(), Ulid::new().to_string()];
        store_blob_ids(&harness.db, &origin.id, &ids).await;
        store_blob_ids(&harness.db, &second.id, &ids).await;

        let (status, body) = crosspost(&harness, &session.token, source.id(), &origin.id).await;
        assert_eq!(status, Status::Ok, "{}", body);

        let delivered = channel_messages(&harness.db, target.id()).await;
        assert_eq!(delivered.len(), 1, "{:?}", delivered);
        assert_eq!(
            delivered[0]
                .crosspost
                .as_ref()
                .map(|c| c.message_id.as_str()),
            Some(origin.id.as_str())
        );
        assert_eq!(delivered[0].blob_ids, None);

        // Another such row once the channel is protected
        protect_raw(&harness.db, source.id()).await;
        let (status, body) = crosspost(&harness, &session.token, source.id(), &second.id).await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert_eq!(error_type(&body), "ChannelProtected", "{}", body);
        assert_eq!(channel_messages(&harness.db, target.id()).await.len(), 1);
    }

    #[test]
    fn crosspost_by_a_non_publisher_answers_the_same_on_a_protected_channel() {
        crate::util::test::rt()
            .block_on(crosspost_by_a_non_publisher_answers_the_same_on_a_protected_channel_case())
    }

    async fn crosspost_by_a_non_publisher_answers_the_same_on_a_protected_channel_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let (_, open) = harness.new_protectable_channel(&owner).await;
        let (_, protected) = harness.new_protectable_channel(&owner).await;
        announce(&harness.db, &open).await;
        announce(&harness.db, &protected).await;
        let open_origin = insert_plaintext(&harness.db, &open, &owner.id).await;
        let protected_origin = insert_plaintext(&harness.db, &protected, &owner.id).await;
        protect_raw(&harness.db, protected.id()).await;

        // The protected channel does refuse a caller who may publish there
        let (status, body) = crosspost(
            &harness,
            &session.token,
            protected.id(),
            &protected_origin.id,
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert_eq!(error_type(&body), "ChannelProtected", "{}", body);

        // A caller who may not publish gets the permission error, byte for
        // byte the same on both channels
        let open_answer = crosspost(
            &harness,
            &outsider_session.token,
            open.id(),
            &open_origin.id,
        )
        .await;
        let protected_answer = crosspost(
            &harness,
            &outsider_session.token,
            protected.id(),
            &protected_origin.id,
        )
        .await;
        assert_ne!(open_answer.0, Status::Ok, "{}", open_answer.1);
        assert_ne!(error_type(&open_answer.1), "ChannelProtected");
        assert_eq!(protected_answer, open_answer);
    }

    /// Defence in depth: only a 1:1 DM holds timed messages and a DM is never
    /// an announcement channel, so no route can put a timed message where a
    /// publish reaches this check. The row is stored directly instead. The
    /// publish is refused with the route's own `FailedValidation` and writes
    /// nothing: the origin is not flagged and no copy is delivered. A caller
    /// who may not publish gets the same answer as for a plain message.
    /// Positive control: a plain message of the same channel publishes.
    ///
    /// Control: the check removed → the timed publish answers 200.
    #[test]
    fn crosspost_of_a_timed_message_is_refused_without_side_effects() {
        crate::util::test::rt()
            .block_on(crosspost_of_a_timed_message_is_refused_without_side_effects_case())
    }

    async fn crosspost_of_a_timed_message_is_refused_without_side_effects_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let (_, source) = harness.new_protectable_channel(&owner).await;
        announce(&harness.db, &source).await;
        let (_, target) = harness.new_protectable_channel(&owner).await;
        follow(&harness.db, &source, &target, &owner.id).await;

        let timed = Message {
            id: Ulid::new().to_string(),
            channel: source.id().to_string(),
            author: owner.id.clone(),
            content: Some("Timed".to_string()),
            ephemeral: Some(MessageEphemeral {
                expires_at: Timestamp::now_utc()
                    + revolt_database::iso8601_timestamp::Duration::seconds(60),
            }),
            ..Default::default()
        };
        harness
            .db
            .insert_message(&timed)
            .await
            .expect("Failed to store the timed message");
        let timed = harness.db.fetch_message(&timed.id).await.expect("stored");
        assert!(timed.ephemeral.is_some(), "precondition: a timed message");
        let plain = insert_plaintext(&harness.db, &source, &owner.id).await;

        // A caller who may not publish learns nothing about the timer
        let plain_answer =
            crosspost(&harness, &outsider_session.token, source.id(), &plain.id).await;
        let timed_answer =
            crosspost(&harness, &outsider_session.token, source.id(), &timed.id).await;
        assert_ne!(plain_answer.0, Status::Ok, "{}", plain_answer.1);
        assert_eq!(timed_answer, plain_answer);

        let (status, body) = crosspost(&harness, &session.token, source.id(), &timed.id).await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert_eq!(error_type(&body), "FailedValidation", "{}", body);
        let value: serde_json::Value = serde_json::from_str(&body).expect("an error body");
        assert_eq!(
            value["error"], "ephemeral messages cannot be crossposted",
            "{}",
            body
        );
        assert_eq!(
            harness.db.fetch_message(&timed.id).await.expect("stored"),
            timed,
            "the refused publish left the origin unchanged"
        );
        assert!(channel_messages(&harness.db, target.id()).await.is_empty());

        let (status, body) = crosspost(&harness, &session.token, source.id(), &plain.id).await;
        assert_eq!(status, Status::Ok, "{}", body);
        let delivered = channel_messages(&harness.db, target.id()).await;
        assert_eq!(delivered.len(), 1, "{:?}", delivered);
        assert_eq!(
            delivered[0]
                .crosspost
                .as_ref()
                .map(|c| c.message_id.as_str()),
            Some(plain.id.as_str())
        );
    }
}

#[cfg(test)]
mod guest_tests {
    //! Publishing a guest's message.
    //!
    //! Needs Redis, RabbitMQ and a database, like every route test, and
    //! turns guest access on with `guests_on`, which works once per process:
    //! run under nextest (one process per test).

    use revolt_database::PartialChannel;
    use rocket::http::{Method, Status};

    use crate::util::guest_chat::test_support::{call, guest_room, stored_message};
    use crate::util::test::{guests_on, rt, TestHarness};

    /// Fails if: a moderator can publish a message a guest wrote (the
    /// copies would stay behind when the guest and its messages are
    /// removed), or the refusal marks the message as published; or a
    /// member's message no longer publishes.
    #[test]
    fn a_guests_message_is_never_published() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel_id = room.channel.id().to_string();

            let mut channel = room.channel.clone();
            channel
                .update(
                    &harness.db,
                    PartialChannel {
                        announcement: Some(true),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("announce");

            let by_guest = stored_message(&harness, &channel_id, &room.guest.id, "news").await;
            let by_member = stored_message(&harness, &channel_id, &room.member.id, "news").await;
            let publish = |message: &str| {
                format!("/channels/{channel_id}/messages/{message}/crosspost")
            };

            // The owner may publish anyone's message, but not a guest's
            let (status, body) = call(
                &harness,
                Method::Post,
                publish(&by_guest),
                &room.owner_token,
                None,
            )
            .await;
            assert_eq!(status, Status::BadRequest, "{body}");
            assert_eq!(body["type"], "InvalidOperation", "{body}");
            let stored = harness.db.fetch_message(&by_guest).await.expect("message");
            assert!(
                stored.flags.unwrap_or(0) == 0,
                "the guest's message was marked: {:?}",
                stored.flags
            );

            let (status, body) = call(
                &harness,
                Method::Post,
                publish(&by_member),
                &room.owner_token,
                None,
            )
            .await;
            assert_eq!(status, Status::Ok, "a member's message: {body}");
        })
    }
}
