use iso8601_timestamp::Timestamp;
use revolt_config::config;
use revolt_database::{
    tasks,
    util::{antispam, e2ee_only, permissions::DatabasePermissionQuery, reference::Reference},
    Channel, Database, GuestOrUser, Message, PartialMessage,
};
use revolt_models::v0::{self, Embed};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use validator::Validate;

/// # Edit Message
///
/// Edits a message that you've previously sent.
#[openapi(tag = "Messaging")]
#[patch("/<target>/messages/<msg>", data = "<edit>")]
pub async fn edit(
    db: &State<Database>,
    user: GuestOrUser,
    session: Option<revolt_database::Session>,
    target: Reference<'_>,
    msg: Reference<'_>,
    edit: Json<v0::DataEditMessage>,
) -> Result<Json<v0::Message>> {
    let GuestOrUser(user) = user;
    let edit = edit.into_inner();
    edit.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // A guest's edit is held to the rules of a guest's send: no embeds, and
    // the mention and link rules on the new text. Asked before anything is
    // read, so the answer says nothing about the message. The length check
    // below already uses the guest's limits.
    if user.is_guest() {
        revolt_database::util::guest_chat::validate_guest_edit(&edit)?;
    }

    Message::validate_sum(
        &edit.content,
        edit.embeds.as_deref().unwrap_or_default(),
        user.limits().await.message_length,
    )?;

    // Ensure we have permissions to send a message
    let channel = target.as_channel(db).await?;
    // A guest is kept out of threads. Asked on the channel the request
    // named, before its parent stands in for it below.
    channel.refuse_guest_in_thread(&user)?;
    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;

    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;

    // A voice channel without a text chat holds no message to edit.
    permission_channel.refuse_no_text()?;

    // Archived/locked threads reject participation.
    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;

    let mut message = msg.as_message_in_channel(db, channel.id()).await?;
    if message.author != user.id {
        return Err(create_error!(CannotEditMessage));
    }

    // Protected messages are never edited (design 7.4). Refused after the
    // permission and author checks (decision 18), before any embed claim,
    // write or event. A thread under a protected parent is refused as the
    // send route refuses it.
    if channel.is_protected()
        || message.encrypted.is_some()
        || (matches!(channel, Channel::Thread { .. }) && permission_channel.is_protected())
    {
        return Err(create_error!(ChannelProtected));
    }

    // An encrypted-only account or group takes no plain content, and an edit
    // that brings content or embeds writes some. Refused after the
    // permission and author checks and before any embed claim, write or
    // event; the embed media the request named is released at once. An edit
    // with neither only drops generated embeds, so it stays allowed.
    if edit.content.is_some() || edit.embeds.is_some() {
        let e2ee_config = config().await.features.e2ee.clone();
        if let Err(error) = e2ee_only::plain_write_allowed(
            db,
            &e2ee_config,
            &user,
            &channel,
            None,
            session.as_ref(),
        )
        .await
        {
            if matches!(error.error_type, ErrorType::EncryptionRequired { .. }) {
                let named: Vec<String> = edit
                    .embeds
                    .iter()
                    .flatten()
                    .filter_map(|embed| embed.media.clone())
                    .collect();
                e2ee_only::release_refused_attachments(db, &user.id, &named).await;
            }

            return Err(error);
        }
    }

    // Anti-spam: an edit puts new text in front of the DM peer just like a
    // send does ("hi" to many strangers, then each one edited into the scam),
    // so a DM edit that brings new content or embeds faces the same pause
    // gate, checked before any side effect (embed media is claimed below).
    let antispam_config = config().await.features.antispam.clone();
    let dm_peer = match &channel {
        Channel::DirectMessage { recipients, .. }
            if edit.content.is_some() || edit.embeds.is_some() =>
        {
            recipients.iter().find(|id| *id != &user.id).cloned()
        }
        _ => None,
    };

    if let Some(peer) = &dm_peer {
        antispam::dm_send_allowed(db, &antispam_config, &user, channel.id(), peer).await?;
    }

    // A guest waits between two edits, and new text goes through the
    // repeat detector before it is stored, as a send's does. Both come
    // after the author check, so only the guest's own message gets here.
    if user.is_guest() {
        crate::util::guest_chat::guest_edit_slowmode_check(&user.id).await?;

        if let Some(content) = &edit.content {
            let Some(server_id) = permission_channel.server() else {
                return Err(create_error!(GuestNotAllowed));
            };

            // An edit that leaves the text what it was, as the detector
            // reads text (a fix of case, spacing or punctuation), shows
            // nothing new and is not another copy
            if !crate::util::guest_chat::same_counted_text(message.content.as_deref(), content) {
                crate::util::guest_chat::observe_guest_message(
                    db,
                    &user,
                    server_id,
                    channel.id(),
                    content,
                )
                .await?;
            }
        }
    }

    message.edited = Some(Timestamp::now_utc());
    let mut partial = PartialMessage {
        edited: message.edited,
        ..Default::default()
    };

    // 1. Handle content update
    if let Some(content) = &edit.content {
        partial.content = Some(content.clone());
    }

    // 2. Clear any auto generated embeds
    let mut new_embeds: Vec<Embed> = vec![];
    if let Some(embeds) = &message.embeds {
        for embed in embeds {
            if let Embed::Text(embed) = embed {
                new_embeds.push(Embed::Text(embed.clone()))
            }
        }
    }

    // 3. Replace if we are given new embeds
    if let Some(embeds) = edit.embeds {
        // Ensure we have permissions to send embeds
        permissions.throw_if_lacking_channel_permission(ChannelPermission::SendEmbeds)?;

        new_embeds.clear();

        for embed in embeds {
            new_embeds.push(message.create_embed(db, embed).await?);
        }
    }

    partial.embeds = Some(new_embeds);

    message.update(db, partial, vec![]).await?;

    // Observe the edited text (best-effort, never fails or delays the
    // request). `update` applied the partial, so `message` already carries
    // the new content and embeds.
    if let Some(peer) = dm_peer {
        let (db, user, message, cfg, channel_id) = (
            db.inner().clone(),
            user.clone(),
            message.clone(),
            antispam_config,
            channel.id().to_string(),
        );
        tokio::spawn(async move {
            antispam::observe_dm_message(&db, &cfg, &user, &channel_id, &peer, &message).await;
        });
    }

    // Queue up a task for processing embeds if the we have sufficient permissions
    if permissions.has_channel_permission(ChannelPermission::SendEmbeds) {
        if let Some(content) = edit.content {
            tasks::process_embeds::queue(
                message.channel.to_string(),
                message.id.to_string(),
                content,
            )
            .await;
        }
    }

    let expiry = revolt_database::AttachmentExpiry::for_message(db, &message, Some(&channel)).await;
    Ok(Json(message.into_model(None, None, expiry)))
}

#[cfg(test)]
mod test {
    use std::time::{Duration, Instant};

    use crate::{rocket, util::test::TestHarness};
    use iso8601_timestamp::Timestamp;
    use revolt_config::config;
    use revolt_database::{
        events::client::EventV1, util::antispam, Channel, Database, DmGuard, File, Member, Message,
        Metadata, PartialChannel, Report, Session, User, SYSTEM_USER_ID,
    };
    use revolt_models::v0::{self, ReportedContent};
    use revolt_permissions::{ChannelPermission, OverrideField};
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_dm, e2ee_released, e2ee_request,
        set_e2ee_only,
    };

    /// Exempt from the detector: far below the minimum length once normalized
    const GREETING: &str = "hi";

    /// What the greetings get edited into
    const SCAM: &str = "Hi! I love your profile picture, can I use it for an art project for my client? I'll pay you and credit you.";

    async fn assert_detector_on() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );
    }

    async fn send(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        content: &str,
    ) -> v0::Message {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/messages"))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": content }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok, "send to {channel_id}");
        response.into_json().await.expect("`Message`")
    }

    async fn edit(
        harness: &TestHarness,
        session: &Session,
        message: &v0::Message,
        body: Value,
    ) -> (Status, String) {
        let response = harness
            .client
            .patch(format!(
                "/channels/{}/messages/{}",
                message.channel, message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    async fn system_reports_about(harness: &TestHarness, user_id: &str) -> Vec<Report> {
        harness
            .db
            .fetch_reports(None)
            .await
            .expect("reports")
            .into_iter()
            .filter(|report| {
                report.author_id == SYSTEM_USER_ID
                    && matches!(&report.content, ReportedContent::User { id, .. } if id == user_id)
            })
            .collect()
    }

    /// The observer runs spawned, off the request: poll until the author
    /// holds a guard AND a system report about them exists, or time out
    async fn wait_for_flag(harness: &TestHarness, user_id: &str) -> (DmGuard, Vec<Report>) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let guard = harness.db.fetch_user(user_id).await.expect("user").dm_guard;
            let reports = system_reports_about(harness, user_id).await;
            if let Some(guard) = &guard {
                if !reports.is_empty() {
                    return (guard.clone(), reports);
                }
            }

            assert!(
                Instant::now() < deadline,
                "the edits never flagged {user_id}: guard {guard:?}, {} system report(s)",
                reports.len()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_edit_into_scam_text_flags() {
        crate::util::test::rt().block_on(antispam_route_edit_into_scam_text_flags_case())
    }

    /// "hi" to three silent strangers is exempt, so the sends alone flag
    /// nothing; editing each greeting into the same text does. The observer
    /// sees the EDITED message (the guard carries its fingerprint), files one
    /// system report with an edited message as evidence, and pauses the
    /// author.
    async fn antispam_route_edit_into_scam_text_flags_case() {
        assert_detector_on().await;
        let harness = TestHarness::new().await;
        let (_, session, spammer) = harness.new_user().await;
        let (server, _) = harness.new_server(&spammer).await;

        let mut greetings = Vec::new();
        for _ in 0..3 {
            let (_, _, stranger) = harness.new_user().await;
            Member::create(&harness.db, &server, &stranger, None)
                .await
                .expect("member");
            let dm = Channel::create_dm(&harness.db, &spammer, &stranger)
                .await
                .expect("dm");
            greetings.push(send(&harness, &session, dm.id(), GREETING).await);
        }

        // Give the send path's observer time to (wrongly) count a greeting
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            harness
                .db
                .fetch_user(&spammer.id)
                .await
                .expect("user")
                .dm_guard
                .is_none(),
            "greetings are exempt"
        );
        assert!(system_reports_about(&harness, &spammer.id).await.is_empty());

        for greeting in &greetings {
            let (status, body) =
                edit(&harness, &session, greeting, json!({ "content": SCAM })).await;
            assert_eq!(status, Status::Ok, "{body}");
        }

        let (guard, reports) = wait_for_flag(&harness, &spammer.id).await;
        let antispam_config = config().await.features.antispam.clone();
        assert_eq!(guard.paused, antispam_config.dm_dupe_pause);
        assert!(guard.cleared_at.is_none());
        assert_eq!(guard.recipients, 3);
        assert_eq!(
            Some(guard.fingerprint.clone()),
            antispam::fingerprint(SCAM, antispam_config.min_chars()),
            "the observer fingerprinted the edited text"
        );

        assert_eq!(reports.len(), 1, "one report");
        let report = &reports[0];
        assert_eq!(report.id, guard.report_id);
        match &report.content {
            ReportedContent::User {
                message_id: Some(message_id),
                ..
            } => assert!(
                greetings.iter().any(|greeting| &greeting.id == message_id),
                "an edited message is the evidence"
            ),
            content => panic!("expected a user report with a message, got {:?}", content),
        }
    }

    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_paused_edit_refused() {
        crate::util::test::rt().block_on(antispam_route_paused_edit_refused_case())
    }

    /// A paused account may not edit its message in a DM with a stranger who
    /// never wrote back, neither the content nor the embeds, and the refused
    /// edit changes nothing. A DM where the peer did write back is a
    /// conversation and stays editable.
    async fn antispam_route_paused_edit_refused_case() {
        assert_detector_on().await;
        let harness = TestHarness::new().await;
        let (_, session, spammer) = harness.new_user().await;
        let (_, _, stranger) = harness.new_user().await;
        let (_, replier_session, replier) = harness.new_user().await;
        let (server, _) = harness.new_server(&spammer).await;
        for member in [&stranger, &replier] {
            Member::create(&harness.db, &server, member, None)
                .await
                .expect("member");
        }

        let silent_dm = Channel::create_dm(&harness.db, &spammer, &stranger)
            .await
            .expect("dm");
        let replied_dm = Channel::create_dm(&harness.db, &spammer, &replier)
            .await
            .expect("dm");
        let to_stranger = send(&harness, &session, silent_dm.id(), GREETING).await;
        let to_replier = send(&harness, &session, replied_dm.id(), GREETING).await;
        send(
            &harness,
            &replier_session,
            replied_dm.id(),
            "hey, who is this?",
        )
        .await;

        // The route loads the user per request, so the pause applies at once
        let claimed = harness
            .db
            .claim_dm_guard(
                &spammer.id,
                &DmGuard {
                    report_id: Ulid::new().to_string(),
                    flagged_at: Timestamp::now_utc(),
                    paused: true,
                    cleared_at: None,
                    recipients: 3,
                    fingerprint: "test".into(),
                },
                Timestamp::now_utc(),
            )
            .await
            .expect("claim");
        assert!(claimed, "paused");

        for body in [
            json!({ "content": SCAM }),
            json!({ "embeds": [{ "description": SCAM }] }),
        ] {
            let (status, response) = edit(&harness, &session, &to_stranger, body).await;
            assert_eq!(status, Status::Forbidden, "{response}");
            let error: Value = serde_json::from_str(&response).expect("error body");
            assert_eq!(error["type"], "DirectMessagesPaused");
        }

        let stored = harness
            .db
            .fetch_message(&to_stranger.id)
            .await
            .expect("message");
        assert_eq!(stored.content.as_deref(), Some(GREETING), "untouched");
        assert!(stored.edited.is_none(), "not marked edited");

        let (status, response) = edit(
            &harness,
            &session,
            &to_replier,
            json!({ "content": "sorry, wrong person" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{response}");
    }

    /// The route's full answer: status and body
    async fn edit_message(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        message_id: &str,
        data: &Value,
    ) -> (Status, String) {
        let response = harness
            .client
            .patch(format!("/channels/{channel_id}/messages/{message_id}"))
            .header(Header::new("x-session-token", session.token.clone()))
            .header(ContentType::JSON)
            .body(data.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    #[track_caller]
    fn body(answer: &(Status, String)) -> Value {
        serde_json::from_str(&answer.1).unwrap_or_else(|_| panic!("not JSON: {:?}", answer))
    }

    /// An edit that would claim `attachment` for an embed
    fn edit_with_embed(attachment: &str) -> Value {
        json!({
            "content": "edited",
            "embeds": [{ "title": "embed", "media": attachment }]
        })
    }

    /// The stored row, whole
    async fn stored(harness: &TestHarness, message_id: &str) -> Value {
        serde_json::to_value(
            harness
                .db
                .fetch_message(message_id)
                .await
                .expect("the stored message"),
        )
        .expect("message JSON")
    }

    /// Whether `attachment` has been claimed by anything
    async fn is_claimed(harness: &TestHarness, attachment: &str) -> bool {
        harness
            .db
            .fetch_attachment("attachments", attachment)
            .await
            .expect("the attachment")
            .used_for
            .is_some()
    }

    /// An unclaimed file in the `attachments` bucket, as Autumn leaves an
    /// upload
    async fn upload_attachment(harness: &TestHarness, uploader: &User) -> String {
        let id = Ulid::new().to_string();
        harness
            .db
            .insert_attachment(&File {
                id: id.clone(),
                tag: "attachments".to_string(),
                filename: "embed.png".to_string(),
                hash: None,
                uploaded_at: Some(Timestamp::now_utc()),
                uploader_id: Some(uploader.id.clone()),
                used_for: None,
                deleted: None,
                reported: None,
                metadata: Metadata::File,
                content_type: "application/octet-stream".to_string(),
                size: 10,
                message_id: None,
                user_id: None,
                server_id: None,
                object_id: None,
            })
            .await
            .expect("insert attachment");
        id
    }

    /// A plaintext row by `author` in `channel_id`, stored through the driver
    async fn insert_plaintext(db: &Database, channel_id: &str, author: &str) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel_id.to_string(),
            author: author.to_string(),
            content: Some("Test message".to_string()),
            ..Default::default()
        };
        db.insert_message(&message)
            .await
            .expect("Failed to store test plaintext message");
        message
    }

    /// A plaintext row by `author` in thread `channel_id`, stored raw past
    /// the driver's floor (which judges a thread by its protected parent),
    /// as only a failed thread clean-up could leave one behind
    async fn insert_plaintext_raw(db: &Database, channel_id: &str, author: &str) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel_id.to_string(),
            author: author.to_string(),
            content: Some("Test message".to_string()),
            ..Default::default()
        };
        match db {
            Database::Reference(reference) => {
                reference
                    .messages
                    .lock()
                    .await
                    .insert(message.id.clone(), message.clone());
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Message>("messages")
                    .insert_one(&message)
                    .await
                    .expect("raw message row");
            }
        }
        message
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

    /// A thread under `parent`, stored through the driver
    async fn insert_thread(db: &Database, parent: &Channel, creator: &User) -> Channel {
        let server = match parent {
            Channel::TextChannel { server, .. } => server.clone(),
            other => panic!("expected a text channel, got {:?}", other),
        };
        let thread = Channel::Thread {
            id: Ulid::new().to_string(),
            server,
            parent_channel: parent.id().to_string(),
            name: "Thread".to_string(),
            creator: creator.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        db.insert_channel(&thread).await.expect("thread");
        thread
    }

    async fn deny(harness: &TestHarness, channel_id: &str, permission: ChannelPermission) {
        let mut channel = harness
            .db
            .fetch_channel(channel_id)
            .await
            .expect("the channel");
        channel
            .update(
                &harness.db,
                PartialChannel {
                    default_permissions: Some(OverrideField {
                        a: 0,
                        d: permission as i64,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny");
    }

    /// Publish a marker `ChannelAck` on `user`'s private topic and wait for
    /// it: redis pub/sub is FIFO on the harness's one subscription, so
    /// anything the edit published before it is buffered once it is seen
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

    /// `author`'s edit of their own message is refused with
    /// `ChannelProtected` from this route, and leaves no trace: the row is
    /// unchanged, the embed's attachment unclaimed, no `MessageUpdate`
    async fn assert_refused_untouched(
        harness: &mut TestHarness,
        session: &Session,
        author: &User,
        channel_id: &str,
        message_id: &str,
    ) {
        let before = stored(harness, message_id).await;
        let attachment = upload_attachment(harness, author).await;

        let answer = edit_message(
            harness,
            session,
            channel_id,
            message_id,
            &edit_with_embed(&attachment),
        )
        .await;
        assert_eq!(answer.0, Status::BadRequest, "{:?}", answer);
        let value = body(&answer);
        assert_eq!(value["type"], "ChannelProtected", "{}", answer.1);
        assert!(
            value.get("location").is_none(),
            "the body must not carry the error location: {}",
            answer.1
        );

        assert_eq!(stored(harness, message_id).await, before, "row changed");
        assert!(
            !is_claimed(harness, &attachment).await,
            "the embed's attachment was claimed"
        );

        flush_with_marker(harness, &author.id, channel_id).await;
        harness.assert_no_buffered_event(channel_id, |event| match event {
            EventV1::MessageUpdate { id, .. } => id == message_id,
            _ => false,
        });
    }

    #[test]
    fn protected_edit_of_an_encrypted_message_is_refused() {
        crate::util::test::rt().block_on(protected_edit_of_an_encrypted_message_is_refused_case())
    }

    async fn protected_edit_of_an_encrypted_message_is_refused_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let message = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;
        assert_eq!(message.author, owner.id);

        assert_refused_untouched(
            &mut harness,
            &session,
            &owner,
            protected.channel.id(),
            &message.id,
        )
        .await;
    }

    #[test]
    fn protected_edit_of_a_plaintext_stray_is_refused() {
        crate::util::test::rt().block_on(protected_edit_of_a_plaintext_stray_is_refused_case())
    }

    async fn protected_edit_of_a_plaintext_stray_is_refused_case() {
        // R15: a plaintext row left in a channel protected after it was
        // stored is not editable either
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let (_, channel) = harness.new_protectable_channel(&owner).await;
        let stray = insert_plaintext(&harness.db, channel.id(), &owner.id).await;
        protect_under_stored_rows(&harness.db, channel.id()).await;

        assert_refused_untouched(&mut harness, &session, &owner, channel.id(), &stray.id).await;
    }

    #[test]
    fn protected_edit_in_a_thread_under_a_protected_parent_is_refused() {
        crate::util::test::rt()
            .block_on(protected_edit_in_a_thread_under_a_protected_parent_is_refused_case())
    }

    async fn protected_edit_in_a_thread_under_a_protected_parent_is_refused_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let thread = insert_thread(&harness.db, &protected.channel, &owner).await;
        let message = insert_plaintext_raw(&harness.db, thread.id(), &owner.id).await;

        assert_refused_untouched(&mut harness, &session, &owner, thread.id(), &message.id).await;
    }

    #[test]
    fn edit_in_an_unprotected_channel_is_applied() {
        crate::util::test::rt().block_on(edit_in_an_unprotected_channel_is_applied_case())
    }

    async fn edit_in_an_unprotected_channel_is_applied_case() {
        // The positive control for the refusals above: the same request
        // edits an ordinary message, claims the attachment and fans out
        let mut harness = TestHarness::new().await;
        let (_, session, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        assert!(!channel.is_protected());
        let attachment = upload_attachment(&harness, &author).await;

        let answer = edit_message(
            &harness,
            &session,
            channel.id(),
            &message.id,
            &edit_with_embed(&attachment),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer)["content"], "edited", "{}", answer.1);

        let row = stored(&harness, &message.id).await;
        assert_eq!(row["content"], "edited");
        assert!(row["edited"].is_string(), "{}", row);
        assert!(is_claimed(&harness, &attachment).await);

        harness
            .wait_for_event(channel.id(), |event| match event {
                EventV1::MessageUpdate { id, .. } => id == &message.id,
                _ => false,
            })
            .await;
    }

    #[test]
    fn unauthorized_editors_get_the_same_answer_protected_or_not() {
        crate::util::test::rt()
            .block_on(unauthorized_editors_get_the_same_answer_protected_or_not_case())
    }

    async fn unauthorized_editors_get_the_same_answer_protected_or_not_case() {
        // Decision 18 (W2): a caller who fails the route's authorization
        // (SendMessage, then authorship) gets the pre-W2 answer, whatever
        // the channel's protection or the row's shape
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, session, member) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let encrypted = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;

        let flipped = harness.new_channel(&protected.server).await;
        let stray = insert_plaintext(&harness.db, flipped.id(), &owner.id).await;
        protect_under_stored_rows(&harness.db, flipped.id()).await;

        let thread = insert_thread(&harness.db, &protected.channel, &owner).await;
        let threaded = insert_plaintext_raw(&harness.db, thread.id(), &owner.id).await;

        let unprotected = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, unprotected.id(), &owner.id).await;

        harness.join_server(&protected.server, &member).await;

        let data = json!({ "content": "edited" });
        let cases = [
            ("encrypted", protected.channel.id(), &encrypted.id),
            ("stray", flipped.id(), &stray.id),
            ("thread", thread.id(), &threaded.id),
        ];

        // Not the author
        let baseline =
            edit_message(&harness, &session, unprotected.id(), &plaintext.id, &data).await;
        assert_ne!(baseline.0, Status::Ok, "{:?}", baseline);
        assert_eq!(
            body(&baseline)["type"],
            "CannotEditMessage",
            "{}",
            baseline.1
        );
        for (case, channel_id, message_id) in cases {
            let answer = edit_message(&harness, &session, channel_id, message_id, &data).await;
            assert_eq!(answer, baseline, "not the author: {}", case);
        }

        // No SendMessage (a thread takes its parent's permissions)
        for channel_id in [protected.channel.id(), flipped.id(), unprotected.id()] {
            deny(&harness, channel_id, ChannelPermission::SendMessage).await;
        }
        let baseline =
            edit_message(&harness, &session, unprotected.id(), &plaintext.id, &data).await;
        assert_eq!(baseline.0, Status::Forbidden, "{:?}", baseline);
        assert_eq!(
            body(&baseline)["type"],
            "MissingPermission",
            "{}",
            baseline.1
        );
        for (case, channel_id, message_id) in cases {
            let answer = edit_message(&harness, &session, channel_id, message_id, &data).await;
            assert_eq!(answer, baseline, "no SendMessage: {}", case);
        }

        // Nothing above reached a row
        for (case, _, message_id) in cases {
            let row = stored(&harness, message_id).await;
            assert!(row["edited"].is_null(), "{}: {}", case, row);
        }
    }

    /// An edit that brings content or embeds into a direct message with an
    /// encrypted-only side is refused and changes nothing, and the embed
    /// media it named is released. An edit with neither stays allowed.
    /// Control: with the flags lifted the same edit is applied.
    #[test]
    fn e2ee_only_edit_refused_without_side_effects() {
        crate::util::test::rt()
            .block_on(Box::pin(e2ee_only_edit_refused_without_side_effects_case()))
    }

    async fn e2ee_only_edit_refused_without_side_effects_case() {
        let harness = TestHarness::new().await;
        let (author_session, mut author, _, mut peer, dm) = e2ee_dm(&harness).await;
        let message = send(&harness, &author_session, dm.id(), GREETING).await;
        let path = format!("/channels/{}/messages/{}", dm.id(), message.id);
        let new_content = json!({ "content": "edited" });

        set_e2ee_only(&harness, &mut author, true).await;
        for (body, case) in [
            (&new_content, "new content"),
            (
                &json!({ "embeds": [{ "description": "edited" }] }),
                "new embeds",
            ),
        ] {
            let answer =
                e2ee_request(&harness, Method::Patch, &path, &author_session, Some(body)).await;
            assert_encryption_required(&answer, "sender", case);
        }

        let media = upload_attachment(&harness, &author).await;
        let answer = e2ee_request(
            &harness,
            Method::Patch,
            &path,
            &author_session,
            Some(&edit_with_embed(&media)),
        )
        .await;
        assert_encryption_required(&answer, "sender", "embed media");
        assert!(
            e2ee_released(&harness, &media).await,
            "the embed media was not released"
        );

        let row = stored(&harness, &message.id).await;
        assert_eq!(
            row["content"], GREETING,
            "a refused edit changed the content"
        );
        assert!(
            row["edited"].is_null(),
            "a refused edit marked the row edited"
        );

        // Neither content nor embeds: nothing plain is written
        let answer = e2ee_request(
            &harness,
            Method::Patch,
            &path,
            &author_session,
            Some(&json!({})),
        )
        .await;
        assert_accepted(&answer, "an edit with neither content nor embeds");

        set_e2ee_only(&harness, &mut author, false).await;
        set_e2ee_only(&harness, &mut peer, true).await;
        let answer = e2ee_request(
            &harness,
            Method::Patch,
            &path,
            &author_session,
            Some(&new_content),
        )
        .await;
        assert_encryption_required(&answer, "recipient", "an encrypted-only peer");
        assert_eq!(stored(&harness, &message.id).await["content"], GREETING);

        // Control: no flags, the same edit
        set_e2ee_only(&harness, &mut peer, false).await;
        let answer = e2ee_request(
            &harness,
            Method::Patch,
            &path,
            &author_session,
            Some(&new_content),
        )
        .await;
        assert_accepted(&answer, "no flags");
        assert_eq!(stored(&harness, &message.id).await["content"], "edited");
    }

    /// With `only_enforced = false` the same edit is applied
    #[test]
    fn e2ee_only_edit_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee.only_enforced = false;
            })
            .await;
            Box::pin(e2ee_only_edit_allowed_when_not_enforced_case()).await
        })
    }

    async fn e2ee_only_edit_allowed_when_not_enforced_case() {
        assert!(
            !config().await.features.e2ee.only_enforced,
            "precondition: the refusals are switched off"
        );

        let harness = TestHarness::new().await;
        let (author_session, mut author, _, mut peer, dm) = e2ee_dm(&harness).await;
        let message = send(&harness, &author_session, dm.id(), GREETING).await;
        set_e2ee_only(&harness, &mut author, true).await;
        set_e2ee_only(&harness, &mut peer, true).await;

        let answer = e2ee_request(
            &harness,
            Method::Patch,
            &format!("/channels/{}/messages/{}", dm.id(), message.id),
            &author_session,
            Some(&json!({ "content": "edited" })),
        )
        .await;
        assert_accepted(&answer, "an encrypted-only author and peer");
        assert_eq!(stored(&harness, &message.id).await["content"], "edited");
    }
}

/// The encrypted mark on a direct message: an edit that brings content is a
/// plain write like a send. Every flag case is its own `#[test]`
/// (`overwrite_config` runs once per process).
#[cfg(test)]
mod passkey_first_dm_mark_tests {
    use rocket::http::Method;
    use serde_json::json;

    use super::super::message_send::passkey_first_dm_mark_tests::{
        assert_dm_mark_off, dm_mark_on, dm_with_author_device, is_marked, mark,
    };
    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_request,
    };
    use crate::util::test::TestHarness;

    /// The content of the stored message `id`
    async fn content(harness: &TestHarness, id: &str) -> Option<String> {
        harness
            .db
            .fetch_message(id)
            .await
            .expect("the stored message")
            .content
    }

    /// With the switch on, an edit bringing content into a marked DM is
    /// refused with side `dm` for the author's unbound session and leaves
    /// the message as it was; from the author's bound session it is
    /// applied, and an edit never ends the mark.
    ///
    /// Controls: `None` passed instead of the route's session → the bound
    /// edit is refused too; a mark clear added to the edit route → the
    /// mark is gone after the bound edit.
    #[test]
    fn dm_mark_edit_needs_a_bound_session() {
        crate::util::test::rt().block_on(async {
            dm_mark_on().await;
            Box::pin(dm_mark_edit_needs_a_bound_session_case()).await
        })
    }

    async fn dm_mark_edit_needs_a_bound_session_case() {
        let harness = TestHarness::new().await;
        let (bound, unbound, _, _, _, dm) = dm_with_author_device(&harness).await;

        // Written before the mark, so the send itself is not under test
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &format!("/channels/{}/messages", dm.id()),
            &bound,
            Some(&json!({ "content": "original" })),
        )
        .await;
        assert_accepted(&answer, "the message to edit");
        let id = answer.1["_id"].as_str().expect("message id").to_string();
        let path = format!("/channels/{}/messages/{id}", dm.id());
        let edited = json!({ "content": "edited" });
        mark(&harness, &dm).await;

        let answer = e2ee_request(&harness, Method::Patch, &path, &unbound, Some(&edited)).await;
        assert_encryption_required(&answer, "dm", "the author's unbound session");
        assert_eq!(content(&harness, &id).await.as_deref(), Some("original"));

        let answer = e2ee_request(&harness, Method::Patch, &path, &bound, Some(&edited)).await;
        assert_accepted(&answer, "the author's bound session");
        assert_eq!(content(&harness, &id).await.as_deref(), Some("edited"));
        assert!(is_marked(&harness, &dm).await, "an edit ended the mark");
    }

    /// With the switch off (as shipped) the unbound edit is applied.
    /// Control: a guard that ignores `dm_mark` → refused with `dm`.
    #[test]
    fn dm_mark_off_edit_as_today() {
        crate::util::test::rt().block_on(Box::pin(dm_mark_off_edit_as_today_case()))
    }

    async fn dm_mark_off_edit_as_today_case() {
        assert_dm_mark_off().await;

        let harness = TestHarness::new().await;
        let (bound, unbound, _, _, _, dm) = dm_with_author_device(&harness).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &format!("/channels/{}/messages", dm.id()),
            &bound,
            Some(&json!({ "content": "original" })),
        )
        .await;
        assert_accepted(&answer, "the message to edit");
        let id = answer.1["_id"].as_str().expect("message id").to_string();
        mark(&harness, &dm).await;

        let answer = e2ee_request(
            &harness,
            Method::Patch,
            &format!("/channels/{}/messages/{id}", dm.id()),
            &unbound,
            Some(&json!({ "content": "edited" })),
        )
        .await;
        assert_accepted(&answer, "the author's unbound session");
        assert_eq!(content(&harness, &id).await.as_deref(), Some("edited"));
        assert!(is_marked(&harness, &dm).await);
    }
}

#[cfg(test)]
mod guest_tests {
    //! A guest on the edit route.
    //!
    //! These need Redis, RabbitMQ and a database, like every route test.
    //! Each one turns guest access on with `guests_on`, which works once per
    //! process: run them under nextest (one process per test).
    //!
    //! Each test says, under "Fails if", the change to the route that turns
    //! it red.

    use rocket::http::{Method, Status};
    use serde_json::{json, Value};

    use crate::util::guest_chat::test_support::{
        call, content_of, forget_slowmode, guest_room, refusal, stored_message, thread_under,
        timed_out,
    };
    use crate::util::guest_chat::{GUEST_MUTE_SECS, GUEST_REPEAT_SAME_GUEST, GUEST_SLOWMODE_SECS};
    use crate::util::test::{guests_on, rt, TestHarness};

    /// A text long enough for the repeat detector to count
    const PASTED: &str = "come and look at this great new thing right now";

    async fn edit(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        message_id: &str,
        body: Value,
    ) -> (Status, Value) {
        call(
            harness,
            Method::Patch,
            format!("/channels/{channel_id}/messages/{message_id}"),
            token,
            Some(body),
        )
        .await
    }

    /// Fails if: the route stays closed to a guest; a guest's edit brings a
    /// link, a second mention, an embed or too much text; a refused edit
    /// takes the guest's edit slot or changes the message; a second edit
    /// inside the window gets through; or an ordinary member loses links.
    #[test]
    fn a_guest_edits_its_own_message_under_the_send_rules() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();
            let message = stored_message(&harness, channel, &room.guest.id, "first").await;
            let guest_max = revolt_config::config()
                .await
                .features
                .limits
                .guest
                .message_length;

            let link = json!({ "content": "look at https://example.com/page" });
            let refused: Vec<(&str, Value, Status, &str, &str)> = vec![
                (
                    "a link",
                    link.clone(),
                    Status::BadRequest,
                    "FailedValidation",
                    "guest_links_not_allowed",
                ),
                (
                    "two mentions",
                    json!({
                        "content": format!("<@{}> <@{}> hello", room.member.id, room.owner.id)
                    }),
                    Status::BadRequest,
                    "FailedValidation",
                    "guest_too_many_mentions",
                ),
                (
                    "an embed",
                    json!({ "content": "hello", "embeds": [{ "title": "a title" }] }),
                    Status::BadRequest,
                    "FailedValidation",
                    "guest_field_not_allowed:embeds",
                ),
                (
                    "too long",
                    json!({ "content": "x".repeat(guest_max + 1) }),
                    Status::UnprocessableEntity,
                    "PayloadTooLarge",
                    "",
                ),
            ];

            for (case, body, status, kind, error) in refused {
                let (answered, answer) =
                    edit(&harness, &room.guest_token, channel, &message, body).await;
                assert_eq!(answered, status, "{case}: {answer}");
                assert_eq!(
                    refusal(&answer),
                    (kind.to_string(), error.to_string()),
                    "{case}: {answer}"
                );
                assert_eq!(
                    content_of(&harness, &message).await.as_deref(),
                    Some("first"),
                    "{case}: the message changed"
                );
            }

            // None of those took the edit slot
            let (status, body) = edit(
                &harness,
                &room.guest_token,
                channel,
                &message,
                json!({ "content": "fixed" }),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(content_of(&harness, &message).await.as_deref(), Some("fixed"));

            // A second edit at once has to wait
            let (status, body) = edit(
                &harness,
                &room.guest_token,
                channel,
                &message,
                json!({ "content": "fixed again" }),
            )
            .await;
            assert_eq!(status, Status::TooManyRequests, "{body}");
            assert_eq!(body["type"], "InSlowmode", "{body}");
            let wait = body["retry_after"].as_u64().expect("retry_after");
            assert!((1..=GUEST_SLOWMODE_SECS).contains(&wait), "{body}");
            assert_eq!(content_of(&harness, &message).await.as_deref(), Some("fixed"));

            // An ordinary member edits a link in, twice in a row
            let theirs = stored_message(&harness, channel, &room.member.id, "first").await;
            for _ in 0..2 {
                let (status, body) =
                    edit(&harness, &room.member_token, channel, &theirs, link.clone()).await;
                assert_eq!(status, Status::Ok, "a member's link: {body}");
            }
        })
    }

    /// Fails if: a guest can change a message it did not write.
    #[test]
    fn a_guest_cannot_edit_someone_elses_message() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();
            let theirs = stored_message(&harness, channel, &room.member.id, "theirs").await;

            let (status, body) = edit(
                &harness,
                &room.guest_token,
                channel,
                &theirs,
                json!({ "content": "mine now" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            assert_eq!(body["type"], "CannotEditMessage", "{body}");
            assert_eq!(
                content_of(&harness, &theirs).await.as_deref(),
                Some("theirs")
            );
        })
    }

    /// Fails if: the edit route does not ask the repeat detector before it
    /// stores new text, so a guest can post short messages and edit each
    /// one into the same text.
    #[test]
    fn a_guest_edit_into_a_repeated_text_is_refused() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();

            let mut messages = Vec::new();
            for _ in 0..GUEST_REPEAT_SAME_GUEST {
                messages.push(stored_message(&harness, channel, &room.guest.id, "hi").await);
            }
            let (last, earlier) = messages.split_last().expect("messages");

            for message in earlier {
                forget_slowmode(&room.guest.id).await;
                let (status, body) = edit(
                    &harness,
                    &room.guest_token,
                    channel,
                    message,
                    json!({ "content": PASTED }),
                )
                .await;
                assert_eq!(status, Status::Ok, "{body}");
            }

            forget_slowmode(&room.guest.id).await;
            let (status, body) = edit(
                &harness,
                &room.guest_token,
                channel,
                last,
                json!({ "content": PASTED }),
            )
            .await;
            assert_eq!(status, Status::TooManyRequests, "{body}");
            assert_eq!(body["type"], "InSlowmode", "{body}");
            assert_eq!(body["retry_after"].as_u64(), Some(GUEST_MUTE_SECS), "{body}");
            assert_eq!(content_of(&harness, last).await.as_deref(), Some("hi"));
            assert!(timed_out(&harness, &room.server, &room.guest).await);
        })
    }

    /// Fails if: an edit that keeps the text (a fix of case or punctuation)
    /// is counted as another copy, so that a message and two such fixes
    /// mute its guest; or an edit that brings the text to another message
    /// stops being counted.
    #[test]
    fn an_edit_that_keeps_the_text_is_not_another_copy() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();
            let message = stored_message(&harness, channel, &room.guest.id, PASTED).await;

            // More fixes than one guest gets copies
            let fixes = [
                format!("{}!!", PASTED.to_uppercase()),
                format!("{}.", PASTED),
                PASTED.to_uppercase(),
                PASTED.to_string(),
            ];
            assert!(fixes.len() > GUEST_REPEAT_SAME_GUEST);
            for fix in &fixes {
                forget_slowmode(&room.guest.id).await;
                let (status, body) = edit(
                    &harness,
                    &room.guest_token,
                    channel,
                    &message,
                    json!({ "content": fix }),
                )
                .await;
                assert_eq!(status, Status::Ok, "{}: {}", fix, body);
                assert_eq!(
                    content_of(&harness, &message).await.as_deref(),
                    Some(fix.as_str())
                );
            }
            assert!(!timed_out(&harness, &room.server, &room.guest).await);

            // The control: the same text brought to other messages is still
            // counted, and none of the fixes above was. The third is refused.
            let mut others = Vec::new();
            for _ in 0..GUEST_REPEAT_SAME_GUEST {
                others.push(stored_message(&harness, channel, &room.guest.id, "hi").await);
            }
            let (last, earlier) = others.split_last().expect("messages");

            for other in earlier {
                forget_slowmode(&room.guest.id).await;
                let (status, body) = edit(
                    &harness,
                    &room.guest_token,
                    channel,
                    other,
                    json!({ "content": PASTED }),
                )
                .await;
                assert_eq!(status, Status::Ok, "{}", body);
            }

            forget_slowmode(&room.guest.id).await;
            let (status, body) = edit(
                &harness,
                &room.guest_token,
                channel,
                last,
                json!({ "content": PASTED }),
            )
            .await;
            assert_eq!(status, Status::TooManyRequests, "{}", body);
            assert_eq!(body["type"], "InSlowmode", "{}", body);
            assert_eq!(body["retry_after"].as_u64(), Some(GUEST_MUTE_SECS), "{}", body);
            assert!(timed_out(&harness, &room.server, &room.guest).await);
        })
    }

    /// Fails if: a guest's edit reaches a message in a thread (the parent's
    /// permissions would answer for it).
    #[test]
    fn a_guest_edits_nothing_in_a_thread() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let thread = thread_under(&harness, &room.channel, &room.member).await;
            // A row a guest could never have written, to show the route
            // refuses before it looks at the author
            let message = stored_message(&harness, thread.id(), &room.guest.id, "first").await;

            let (status, body) = edit(
                &harness,
                &room.guest_token,
                thread.id(),
                &message,
                json!({ "content": "fixed" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            assert_eq!(body["type"], "GuestNotAllowed", "{body}");
            assert_eq!(content_of(&harness, &message).await.as_deref(), Some("first"));
        })
    }
}
