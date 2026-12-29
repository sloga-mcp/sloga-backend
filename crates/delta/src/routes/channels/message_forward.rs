use iso8601_timestamp::Timestamp;
use revolt_config::config;
use revolt_database::events::client::EventV1;
use revolt_database::util::antispam;
use revolt_database::util::e2ee_only;
use revolt_database::util::idempotency::IdempotencyKey;
use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::util::reference::Reference;
use revolt_database::{
    Channel, Database, File, FileUsedFor, FileUsedForType, ForwardedSnapshot, Message, User, AMQP,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission, PermissionQuery};
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;
use ulid::Ulid;
use validator::Validate;

/// # Forward Message
///
/// Forwards a message to another channel as a new message carrying an
/// immutable, server-copied snapshot of the original.
///
/// The forwarder must be able to actually READ the source (ViewChannel +
/// ReadMessageHistory on the source channel) and send in the destination.
/// The `forwarded` snapshot is absent from the regular send/edit payloads,
/// so it can only ever be constructed here — a message carrying it is
/// guaranteed-authentic provenance (same mechanism as the DiceRoll flag).
#[openapi(tag = "Messaging")]
#[post("/<target>/messages/<msg>/forward", data = "<data>")]
#[allow(clippy::too_many_arguments)]
pub async fn message_forward(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    session: Option<revolt_database::Session>,
    target: Reference<'_>,
    msg: Reference<'_>,
    data: Json<v0::DataMessageForward>,
    idempotency: IdempotencyKey,
) -> Result<Json<v0::Message>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // Resolve the source and verify the forwarder can actually read it —
    // this is the provenance check. Threads inherit their parent channel's
    // permission overrides.
    let source_channel = target.as_channel(db).await?;
    let source_message = msg.as_message_in_channel(db, source_channel.id()).await?;

    let source_permission_channel = source_channel.permission_target(db).await?.into_owned();
    let mut source_query =
        DatabasePermissionQuery::new(db, &user).channel(&source_permission_channel);
    let source_permissions = calculate_channel_permissions(&mut source_query).await;
    source_permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;
    source_permissions
        .throw_if_lacking_channel_permission(ChannelPermission::ReadMessageHistory)?;

    // A protected source never leaves its channel as a server-built
    // plaintext snapshot. Refused only once the forwarder can read the
    // source, so a caller who cannot learns nothing about its protection.
    // A thread is judged by its parent (W2 audit B1).
    if source_channel.is_protected()
        || source_permission_channel.is_protected()
        || source_message.encrypted.is_some()
    {
        return Err(create_error!(ChannelProtected));
    }

    // A timed message never leaves its DM as a snapshot that would outlive
    // it. Refused once the forwarder can read the source (so a caller who
    // cannot learns nothing about it) and before the destination checks,
    // the nonce and the attachment copies.
    if source_message.ephemeral.is_some() {
        return Err(create_error!(FailedValidation {
            error: "ephemeral messages cannot be forwarded".to_string()
        }));
    }

    // System messages and polls don't forward (poll state wouldn't travel
    // with the snapshot; system messages are channel-local narration).
    if source_message.system.is_some() || source_message.poll.is_some() {
        return Err(create_error!(InvalidOperation));
    }

    // Resolve the destination and run the same gates as sending a message.
    // (Forwarding into the source channel itself is allowed — it's a plain
    // re-post and all gates apply uniformly.)
    let destination = Reference::from_unchecked(&data.destination)
        .as_channel(db)
        .await?;

    // Forum channels have no message stream of their own — fail closed like
    // message_send.
    if matches!(destination, Channel::Forum { .. }) {
        return Err(create_error!(InvalidOperation));
    }

    let permission_channel = destination.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;

    // A voice channel without a text chat takes no forward. Before slowmode,
    // the nonce and the attachment copies.
    permission_channel.refuse_no_text()?;

    // A protected channel only takes encrypted messages, and a forward is a
    // plaintext snapshot. Refused after the send check (same reasoning as
    // the source) and before the slowmode claim, the nonce and the
    // attachment copies. A thread is judged by its parent (W2 audit B1).
    if destination.is_protected() || permission_channel.is_protected() {
        return Err(create_error!(ChannelProtected));
    }

    // A forward is a plain snapshot, which an encrypted-only account or
    // group never takes. The destination decides: that is where the
    // snapshot is written. Refused in the same place as above, before the
    // slowmode claim, the nonce and the attachment copies.
    let e2ee_config = config().await.features.e2ee.clone();
    e2ee_only::plain_write_allowed(
        db,
        &e2ee_config,
        &user,
        &destination,
        None,
        session.as_ref(),
    )
    .await?;

    // Archived or locked threads reject forwards exactly like normal
    // messages.
    crate::util::threads::ensure_thread_writable(&destination, &permissions)?;

    // An account paused for copy-paste DMs cannot forward into a DM with a
    // stranger who never wrote back either, exactly like a live send.
    // Checked before any side effect (slowmode, nonce, minted files).
    let antispam_config = config().await.features.antispam.clone();
    let dm_peer = if let Channel::DirectMessage { recipients, .. } = &destination {
        recipients.iter().find(|id| *id != &user.id).cloned()
    } else {
        None
    };

    if let Some(peer) = &dm_peer {
        antispam::dm_send_allowed(db, &antispam_config, &user, destination.id(), peer).await?;
    }

    crate::util::slowmode::enforce_slowmode(&user, &destination, &permissions).await?;

    // Forward-of-forward keeps FIRST-hop provenance (Discord semantics):
    // copy the original snapshot rather than snapshotting the forward.
    let (base_content, base_attachments, origin_message_id, origin_channel_id, origin_server_id, origin_author_id, original_sent_at) =
        if let Some(original) = source_message.forwarded {
            (
                original.content,
                original.attachments,
                original.message_id,
                original.channel_id,
                original.server_id,
                original.author_id,
                original.original_sent_at,
            )
        } else {
            let server_id = match &source_channel {
                Channel::TextChannel { server, .. }
                | Channel::Thread { server, .. }
                | Channel::Forum { server, .. } => Some(server.clone()),
                _ => None,
            };

            // Webhook-authored messages have no user author to attribute.
            let author_id = if source_message.webhook.is_some() {
                None
            } else {
                Some(source_message.author.clone())
            };

            let sent_at = Ulid::from_string(&source_message.id)
                .map(|ulid| ulid.timestamp_ms() as i64)
                .unwrap_or_default();

            (
                source_message.content,
                source_message.attachments.unwrap_or_default(),
                source_message.id,
                source_message.channel,
                server_id,
                author_id,
                sent_at,
            )
        };

    // Nothing to carry — embed-only or component-only sources don't
    // snapshot meaningfully.
    if base_content.as_ref().is_none_or(|content| content.is_empty())
        && base_attachments.is_empty()
    {
        return Err(create_error!(InvalidOperation));
    }

    if !base_attachments.is_empty() {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::UploadFiles)?;
    }

    let mut idempotency = idempotency;
    idempotency
        .consume_nonce(data.nonce)
        .await
        .map_err(|_| create_error!(InvalidOperation))?;

    let forward_message_id = Ulid::new().to_string();

    // Mint NEW file documents for the snapshot rather than sharing the
    // source's: `used_for` is single-owner, so sharing would make deleting
    // either message S3-delete what the other still displays. Fresh docs +
    // hash refcounting keep the object alive while either side references
    // it.
    let mut snapshot_attachments = Vec::with_capacity(base_attachments.len());
    for source_file in &base_attachments {
        let file = File {
            id: Ulid::new().to_string(),
            tag: source_file.tag.clone(),
            filename: source_file.filename.clone(),
            hash: source_file.hash.clone(),
            uploaded_at: Some(Timestamp::now_utc()),
            uploader_id: Some(user.id.clone()),
            used_for: Some(FileUsedFor {
                object_type: FileUsedForType::Message,
                id: forward_message_id.clone(),
            }),
            deleted: None,
            reported: None,
            metadata: source_file.metadata.clone(),
            content_type: source_file.content_type.clone(),
            size: source_file.size,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        };

        db.insert_attachment(&file).await?;
        snapshot_attachments.push(file);
    }

    // Build author objects for the event fan-out
    let author: v0::User = user.clone().into(db, Some(&user)).await;

    // Make sure we have server member (edge case if server owner)
    query.are_we_a_member().await;

    let model_user = user
        .clone()
        .into_known_static(revolt_presence::is_online(&user.id).await)
        .await;

    let model_member: Option<v0::Member> = query
        .member_ref()
        .as_ref()
        .map(|member| member.clone().into_owned().into());

    let mut message = Message {
        id: forward_message_id,
        channel: destination.id().to_string(),
        author: user.id.clone(),
        forwarded: Some(ForwardedSnapshot {
            message_id: origin_message_id,
            channel_id: origin_channel_id,
            server_id: origin_server_id,
            author_id: origin_author_id,
            content: base_content,
            attachments: snapshot_attachments,
            original_sent_at,
        }),
        nonce: Some(idempotency.into_key()),
        ..Default::default()
    };

    if let Err(error) = message
        .send(
            db,
            Some(amqp),
            v0::MessageAuthor::User(&author),
            Some(model_user.clone()),
            model_member.clone(),
            &destination,
            false,
        )
        .await
    {
        // Never leave minted file copies pointing at a message that was
        // never persisted — they carry `used_for`, so no pruner would
        // ever collect them.
        if let Some(snapshot) = &message.forwarded {
            let minted: Vec<String> = snapshot
                .attachments
                .iter()
                .map(|file| file.id.clone())
                .collect();
            if !minted.is_empty() {
                db.mark_attachments_as_deleted(&minted).await.ok();
            }
        }
        return Err(error);
    }

    // Count the forwarded text toward copy-paste DM detection (it lives in
    // `forwarded.content`, which `dm_text` reads). Spawned so it never fails
    // or delays the forward. A forward is always a server-built plaintext
    // snapshot, never an end-to-end encrypted envelope.
    if let Some(peer) = dm_peer {
        let (db, user, message, channel_id) = (
            db.inner().clone(),
            user.clone(),
            message.clone(),
            destination.id().to_string(),
        );

        tokio::spawn(async move {
            antispam::observe_dm_message(
                &db,
                &antispam_config,
                &user,
                &channel_id,
                &peer,
                &message,
            )
            .await;
        });
    }

    // Forwarding into a thread joins you to it, exactly like a live send
    // (Discord parity — you start receiving its notifications).
    if let Channel::Thread { server, .. } = &destination {
        if db
            .join_thread_if_absent(destination.id(), &user.id)
            .await?
        {
            EventV1::ThreadMemberJoin {
                id: destination.id().to_string(),
                user: user.id.clone(),
            }
            .p(server.clone())
            .await;
        }
    }

    let expiry =
        revolt_database::AttachmentExpiry::for_message(db, &message, Some(&destination)).await;
    Ok(Json(message.into_model(
        Some(model_user),
        model_member,
        expiry,
    )))
}

#[cfg(test)]
mod test {
    use std::time::{Duration, Instant};

    use crate::{rocket, util::test::TestHarness};
    use revolt_config::config;
    use revolt_database::events::client::EventV1;
    use revolt_database::iso8601_timestamp::Timestamp;
    use revolt_database::{
        Channel, Database, DmGuard, Member, Message, MessageFilter, MessageQuery,
        MessageTimePeriod, Session, User, SYSTEM_USER_ID,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_dm, e2ee_marked_group, e2ee_messages_in,
        e2ee_request, set_e2ee_only,
    };

    #[test]
    fn forward_carries_snapshot_and_requires_source_read() {
        crate::util::test::rt().block_on(forward_carries_snapshot_and_requires_source_read_case())
    }

    async fn forward_carries_snapshot_and_requires_source_read_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, channels) = harness.new_server(&user).await;
        let destination = harness.new_channel(&server).await;
        let (_, _, message) = harness.new_message(&user, &server, channels.clone()).await;
        let source_channel = &channels[0];

        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/forward",
                source_channel.id(),
                message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "destination": destination.id() }).to_string())
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::Ok);

        let forwarded: v0::Message = response.into_json().await.expect("`Message`");
        assert_eq!(forwarded.author, user.id);
        assert_eq!(forwarded.channel, destination.id());
        assert!(forwarded.content.is_none());

        let snapshot = forwarded.forwarded.expect("snapshot");
        assert_eq!(snapshot.message_id, message.id);
        assert_eq!(snapshot.channel_id, source_channel.id());
        assert_eq!(snapshot.author_id.as_deref(), Some(user.id.as_str()));
        assert_eq!(snapshot.content, message.content);
        assert!(snapshot.original_sent_at > 0);
    }

    #[test]
    fn forward_of_forward_keeps_first_hop_provenance() {
        crate::util::test::rt().block_on(forward_of_forward_keeps_first_hop_provenance_case())
    }

    async fn forward_of_forward_keeps_first_hop_provenance_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, channels) = harness.new_server(&user).await;
        let hop1 = harness.new_channel(&server).await;
        let hop2 = harness.new_channel(&server).await;
        let (_, _, original) = harness.new_message(&user, &server, channels.clone()).await;
        let source_channel = &channels[0];

        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/forward",
                source_channel.id(),
                original.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "destination": hop1.id() }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let first: v0::Message = response.into_json().await.expect("`Message`");

        // Forward the forward
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/forward",
                hop1.id(),
                first.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "destination": hop2.id() }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let second: v0::Message = response.into_json().await.expect("`Message`");

        // Provenance still points at the ORIGINAL message, not the forward
        let snapshot = second.forwarded.expect("snapshot");
        assert_eq!(snapshot.message_id, original.id);
        assert_eq!(snapshot.channel_id, source_channel.id());
    }

    #[test]
    fn forward_denied_without_source_visibility() {
        crate::util::test::rt().block_on(forward_denied_without_source_visibility_case())
    }

    async fn forward_denied_without_source_visibility_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, other_session, other_user) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        let (_, _, message) = harness.new_message(&owner, &server, channels.clone()).await;
        let source_channel = &channels[0];

        // A destination the outsider CAN send to: their own group.
        let group = revolt_database::Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "Test Group".to_string(),
                ..Default::default()
            },
            other_user.id.clone(),
        )
        .await
        .expect("Failed to create group");

        // The outsider is not a member of the server, so they cannot read
        // the source channel — the forward must be denied.
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/forward",
                source_channel.id(),
                message.id
            ))
            .header(Header::new(
                "x-session-token",
                other_session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(json!({ "destination": group.id() }).to_string())
            .dispatch()
            .await;

        assert_ne!(
            response.status(),
            Status::Ok,
            "forward must require read access on the source"
        );
    }

    #[test]
    fn regular_send_cannot_forge_forwarded_snapshot() {
        crate::util::test::rt().block_on(regular_send_cannot_forge_forwarded_snapshot_case())
    }

    async fn regular_send_cannot_forge_forwarded_snapshot_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        // Attempt to send a normal message with a `forwarded` field — the
        // field is not part of DataMessageSend, so serde ignores it and no
        // snapshot may appear on the resulting message.
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "fake forward",
                    "forwarded": {
                        "message_id": "01FAKE00000000000000000000",
                        "channel_id": "01FAKE00000000000000000000",
                        "original_sent_at": 0
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");
        assert!(
            message.forwarded.is_none(),
            "regular send must not accept a forwarded snapshot"
        );
    }

    /// Long enough to fingerprint: the copy-paste scam the detector targets
    const SCAM: &str = "Hi! I love your profile picture, can I use it for an art project for my client? I'll pay you and credit you.";

    struct ForwardFixture {
        session: Session,
        sender: User,
        /// Server channel holding the message to forward
        source: Channel,
        message_id: String,
        /// Users who share only the server with the sender (so DMs are
        /// allowed, but they are not friends), each with their session and
        /// their DM with the sender
        strangers: Vec<(Session, User, Channel)>,
    }

    async fn forward_fixture(harness: &TestHarness, strangers: usize) -> ForwardFixture {
        let (_, session, sender) = harness.new_user().await;
        let (server, channels) = harness.new_server(&sender).await;
        Member::create(&harness.db, &server, &sender, Some(channels.clone()))
            .await
            .expect("sender membership");
        let source = channels[0].clone();

        let response = harness
            .client
            .post(format!("/channels/{}/messages", source.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": SCAM }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");

        let mut dms = Vec::with_capacity(strangers);
        for _ in 0..strangers {
            let (_, stranger_session, stranger) = harness.new_user().await;
            Member::create(&harness.db, &server, &stranger, None)
                .await
                .expect("stranger membership");
            let dm = Channel::create_dm(&harness.db, &sender, &stranger)
                .await
                .expect("DM channel");
            dms.push((stranger_session, stranger, dm));
        }

        ForwardFixture {
            session,
            sender,
            source,
            message_id: message.id,
            strangers: dms,
        }
    }

    async fn forward_to(
        harness: &TestHarness,
        fixture: &ForwardFixture,
        destination: &str,
    ) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/forward",
                fixture.source.id(),
                fixture.message_id
            ))
            .header(Header::new(
                "x-session-token",
                fixture.session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(json!({ "destination": destination }).to_string())
            .dispatch()
            .await;

        let status = response.status();
        let body = response
            .into_json::<serde_json::Value>()
            .await
            .unwrap_or_default();
        (status, body)
    }

    async fn messages_in(harness: &TestHarness, channel_id: &str, author: &str) -> usize {
        harness
            .db
            .fetch_messages(MessageQuery {
                limit: Some(10),
                filter: MessageFilter {
                    channel: Some(channel_id.to_string()),
                    author: Some(author.to_string()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("messages")
            .len()
    }

    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_forward_paused_refused() {
        crate::util::test::rt().block_on(antispam_route_forward_paused_refused_case())
    }

    async fn antispam_route_forward_paused_refused_case() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let fixture = forward_fixture(&harness, 2).await;
        let (_, _, silent_dm) = &fixture.strangers[0];
        let (replier_session, _, replier_dm) = &fixture.strangers[1];

        // The second stranger wrote first: a real conversation
        let response = harness
            .client
            .post(format!("/channels/{}/messages", replier_dm.id()))
            .header(Header::new(
                "x-session-token",
                replier_session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(json!({ "content": "hello there" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Pause the sender directly; the route re-reads the user per request
        let now = Timestamp::now_utc();
        let claimed = harness
            .db
            .claim_dm_guard(
                &fixture.sender.id,
                &DmGuard {
                    report_id: ulid::Ulid::new().to_string(),
                    flagged_at: now,
                    paused: true,
                    cleared_at: None,
                    recipients: 3,
                    fingerprint: "test".into(),
                },
                now,
            )
            .await
            .expect("claim");
        assert!(claimed);

        // Silent stranger: refused, and nothing was written into the DM
        let (status, body) = forward_to(&harness, &fixture, silent_dm.id()).await;
        assert_eq!(status, Status::Forbidden, "body: {body}");
        assert_eq!(body["type"], "DirectMessagesPaused", "body: {body}");
        assert_eq!(
            messages_in(&harness, silent_dm.id(), &fixture.sender.id).await,
            0
        );

        // A stranger who wrote back stays reachable
        let (status, body) = forward_to(&harness, &fixture, replier_dm.id()).await;
        assert_eq!(status, Status::Ok, "body: {body}");
        assert_eq!(
            messages_in(&harness, replier_dm.id(), &fixture.sender.id).await,
            1
        );

        // The pause is about DMs only: a server channel still takes forwards
        let (status, body) = forward_to(&harness, &fixture, fixture.source.id()).await;
        assert_eq!(status, Status::Ok, "body: {body}");
    }

    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_forward_counts_toward_flag() {
        crate::util::test::rt().block_on(antispam_route_forward_counts_toward_flag_case())
    }

    async fn antispam_route_forward_counts_toward_flag_case() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let fixture = forward_fixture(&harness, 4).await;

        // Forward the same text into three silent strangers' DMs
        for (_, _, dm) in &fixture.strangers[..3] {
            let (status, body) = forward_to(&harness, &fixture, dm.id()).await;
            assert_eq!(status, Status::Ok, "body: {body}");
        }

        // The observer is spawned: wait for the guard it claims
        let deadline = Instant::now() + Duration::from_secs(15);
        let guard = loop {
            let sender = harness
                .db
                .fetch_user(&fixture.sender.id)
                .await
                .expect("sender");
            if let Some(guard) = sender.dm_guard {
                break guard;
            }

            assert!(
                Instant::now() < deadline,
                "no DM guard after forwarding into 3 silent strangers' DMs"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(guard.recipients, 3);
        assert!(guard.cleared_at.is_none());

        // The system report behind the guard is in the staff queue. The
        // observer claims the guard BEFORE it files the report, so the report
        // can lag the guard: wait for it too
        let deadline = Instant::now() + Duration::from_secs(15);
        let report = loop {
            if let Ok(report) = harness.db.fetch_report(&guard.report_id).await {
                break report;
            }

            assert!(
                Instant::now() < deadline,
                "no system report {} behind the DM guard",
                guard.report_id
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(report.author_id, SYSTEM_USER_ID);
        let v0::ReportedContent::User { id, .. } = &report.content else {
            panic!("report must name a user: {:?}", report.content);
        };
        assert_eq!(id, &fixture.sender.id);

        // With pausing configured, the next silent stranger is refused
        if guard.paused {
            let (_, _, fourth_dm) = &fixture.strangers[3];
            let (status, body) = forward_to(&harness, &fixture, fourth_dm.id()).await;
            assert_eq!(status, Status::Forbidden, "body: {body}");
            assert_eq!(body["type"], "DirectMessagesPaused", "body: {body}");
        }
    }

    // Protected channels (decision 18, W2): a protected source or destination
    // is refused after that side's first authorization and before any side
    // effect.

    /// Set `protected` on a stored TextChannel through the driver, under any
    /// rows it already holds
    async fn set_protected(db: &Database, channel_id: &str, value: bool) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::TextChannel { protected, .. }) => *protected = value,
                    other => panic!("expected a text channel, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "protected": value } },
                    )
                    .await
                    .expect("raw protect");
                assert_eq!(result.matched_count, 1);
            }
        }

        assert_eq!(
            db.fetch_channel(channel_id)
                .await
                .expect("channel")
                .is_protected(),
            value
        );
    }

    /// A plaintext row by `author` in `channel`, stored through the driver
    async fn insert_plaintext(db: &Database, channel: &Channel, author: &str) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: author.to_string(),
            content: Some("Test message".to_string()),
            ..Default::default()
        };
        db.insert_message(&message)
            .await
            .expect("Failed to store test plaintext message");
        message
    }

    /// Forward `message_id` out of `channel_id` as `session` with `body`
    async fn forward(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        message_id: &str,
        body: Value,
    ) -> (Status, String) {
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/forward",
                channel_id, message_id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    fn body(answer: &(Status, String)) -> Value {
        serde_json::from_str(&answer.1).expect("a JSON body")
    }

    /// This route's `ChannelProtected` refusal. The database floor answers
    /// `ProtectedFieldRefused` instead, so the type tells the two apart; the
    /// body no longer carries the error's `location`.
    fn assert_refused_here(answer: &(Status, String), case: &str) {
        assert_eq!(answer.0, Status::BadRequest, "{}: {:?}", case, answer);
        let value = body(answer);
        assert_eq!(value["type"], "ChannelProtected", "{}: {}", case, answer.1);
        assert!(
            value.get("location").is_none(),
            "{}: the body must not carry the error location: {}",
            case,
            answer.1
        );
    }

    /// Wait for the `Message` event of `message_id` on `channel_id`. The
    /// harness reads every topic through one subscription, FIFO, so anything
    /// published before it is then in the event buffer.
    async fn wait_for_message_event(harness: &mut TestHarness, channel_id: &str, message_id: &str) {
        harness
            .wait_for_event(channel_id, |event| match event {
                EventV1::Message(message) => message.id == message_id,
                _ => false,
            })
            .await;
    }

    #[test]
    fn forward_from_a_protected_source_is_refused() {
        crate::util::test::rt().block_on(forward_from_a_protected_source_is_refused_case())
    }

    async fn forward_from_a_protected_source_is_refused_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let encrypted = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;

        // A plaintext stray: a forward of it would otherwise succeed, so the
        // refusal below is the protection and nothing else
        let flipped = harness.new_channel(&protected.server).await;
        let stray = insert_plaintext(&harness.db, &flipped, &owner.id).await;
        set_protected(&harness.db, flipped.id(), true).await;

        let destination = harness.new_channel(&protected.server).await;
        let open = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, &open, &owner.id).await;

        for (case, channel_id, message_id) in [
            ("encrypted", protected.channel.id(), &encrypted.id),
            ("stray", flipped.id(), &stray.id),
        ] {
            let answer = forward(
                &harness,
                &session,
                channel_id,
                message_id,
                json!({ "destination": destination.id() }),
            )
            .await;
            assert_refused_here(&answer, case);
        }

        // Marker: a forward that lands in the same destination. Once its
        // event is seen, a refused forward's event would be buffered too.
        let marker = forward(
            &harness,
            &session,
            open.id(),
            &plaintext.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(marker.0, Status::Ok, "{:?}", marker);
        let marker_id = body(&marker)["_id"]
            .as_str()
            .expect("the marker id")
            .to_string();
        wait_for_message_event(&mut harness, destination.id(), &marker_id).await;

        harness.assert_no_buffered_event(destination.id(), |event| match event {
            EventV1::Message(message) => message.id != marker_id,
            _ => false,
        });
    }

    #[test]
    fn forward_of_an_encrypted_message_is_refused_in_an_unprotected_channel() {
        crate::util::test::rt()
            .block_on(forward_of_an_encrypted_message_is_refused_in_an_unprotected_channel_case())
    }

    async fn forward_of_an_encrypted_message_is_refused_in_an_unprotected_channel_case() {
        // The message is checked on its own: an encrypted row is refused
        // even where the channel no longer answers protected
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let encrypted = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;
        set_protected(&harness.db, protected.channel.id(), false).await;

        let destination = harness.new_channel(&protected.server).await;
        let answer = forward(
            &harness,
            &session,
            protected.channel.id(),
            &encrypted.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_refused_here(&answer, "encrypted row");
    }

    #[test]
    fn forward_from_an_unprotected_source_succeeds() {
        crate::util::test::rt().block_on(forward_from_an_unprotected_source_succeeds_case())
    }

    async fn forward_from_an_unprotected_source_succeeds_case() {
        // Positive control: the same request as the refused one, from an
        // unprotected channel of a server that also holds a protected one
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let source = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, &source, &owner.id).await;
        let destination = harness.new_channel(&protected.server).await;

        let answer = forward(
            &harness,
            &session,
            source.id(),
            &plaintext.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        let value = body(&answer);
        assert_eq!(value["channel"], destination.id());
        assert_eq!(value["forwarded"]["message_id"], plaintext.id.as_str());
    }

    #[test]
    fn non_readers_get_the_same_answer_from_a_protected_source() {
        crate::util::test::rt()
            .block_on(non_readers_get_the_same_answer_from_a_protected_source_case())
    }

    async fn non_readers_get_the_same_answer_from_a_protected_source_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, session, outsider) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let encrypted = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;
        let open = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, &open, &owner.id).await;

        // A destination the outsider can send to: their own group
        let destination = revolt_database::Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "Test Group".to_string(),
                ..Default::default()
            },
            outsider.id.clone(),
        )
        .await
        .expect("Failed to create group");

        let baseline = forward(
            &harness,
            &session,
            open.id(),
            &plaintext.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(baseline.0, Status::Forbidden, "{:?}", baseline);
        assert_eq!(
            body(&baseline)["type"],
            "MissingPermission",
            "{}",
            baseline.1
        );

        let answer = forward(
            &harness,
            &session,
            protected.channel.id(),
            &encrypted.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(answer, baseline);
    }

    #[test]
    fn forward_into_a_protected_channel_is_refused_before_the_nonce() {
        crate::util::test::rt()
            .block_on(forward_into_a_protected_channel_is_refused_before_the_nonce_case())
    }

    async fn forward_into_a_protected_channel_is_refused_before_the_nonce_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let source = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, &source, &owner.id).await;
        let open = harness.new_channel(&protected.server).await;
        let nonce = Ulid::new().to_string();

        let answer = forward(
            &harness,
            &session,
            source.id(),
            &plaintext.id,
            json!({ "destination": protected.channel.id(), "nonce": nonce }),
        )
        .await;
        assert_refused_here(&answer, "protected destination");

        // The refusal consumed nothing: the same nonce still sends, and that
        // forward is the marker for the event check below
        let marker = forward(
            &harness,
            &session,
            source.id(),
            &plaintext.id,
            json!({ "destination": open.id(), "nonce": nonce }),
        )
        .await;
        assert_eq!(marker.0, Status::Ok, "{:?}", marker);
        let marker_id = body(&marker)["_id"]
            .as_str()
            .expect("the marker id")
            .to_string();
        wait_for_message_event(&mut harness, open.id(), &marker_id).await;

        harness.assert_no_buffered_event(protected.channel.id(), |event| {
            matches!(event, EventV1::Message(_))
        });
    }

    #[test]
    fn forward_into_an_unprotected_channel_succeeds() {
        crate::util::test::rt().block_on(forward_into_an_unprotected_channel_succeeds_case())
    }

    async fn forward_into_an_unprotected_channel_succeeds_case() {
        // Positive control: the same request as the refused one, into an
        // unprotected channel of the server that holds the protected one
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let source = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, &source, &owner.id).await;
        let destination = harness.new_channel(&protected.server).await;

        let answer = forward(
            &harness,
            &session,
            source.id(),
            &plaintext.id,
            json!({ "destination": destination.id(), "nonce": Ulid::new().to_string() }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer)["channel"], destination.id());
    }

    #[test]
    fn non_senders_get_the_same_answer_into_a_protected_channel() {
        crate::util::test::rt()
            .block_on(non_senders_get_the_same_answer_into_a_protected_channel_case())
    }

    async fn non_senders_get_the_same_answer_into_a_protected_channel_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, session, outsider) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let open = harness.new_channel(&protected.server).await;

        // A source the outsider can read: a message in their own server
        let (outsider_server, outsider_channels) = harness.new_server(&outsider).await;
        let (source, _, message) = harness
            .new_message(&outsider, &outsider_server, outsider_channels)
            .await;

        let baseline = forward(
            &harness,
            &session,
            source.id(),
            &message.id,
            json!({ "destination": open.id() }),
        )
        .await;
        assert_eq!(baseline.0, Status::Forbidden, "{:?}", baseline);
        assert_eq!(
            body(&baseline)["type"],
            "MissingPermission",
            "{}",
            baseline.1
        );

        let answer = forward(
            &harness,
            &session,
            source.id(),
            &message.id,
            json!({ "destination": protected.channel.id() }),
        )
        .await;
        assert_eq!(answer, baseline);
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

    /// A forward never carries the source's `blob_ids` (S3): the produced row
    /// and the answer have none, even when a stray source row does. From a
    /// protected channel such a row is refused like any other.
    #[test]
    fn forward_never_carries_blob_ids() {
        crate::util::test::rt().block_on(Box::pin(forward_never_carries_blob_ids_case()))
    }

    async fn forward_never_carries_blob_ids_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, source) = harness.new_protectable_channel(&owner).await;
        let destination = harness.new_channel(&server).await;
        let origin = insert_plaintext(&harness.db, &source, &owner.id).await;
        let ids = vec![Ulid::new().to_string(), Ulid::new().to_string()];
        store_blob_ids(&harness.db, &origin.id, &ids).await;

        let answer = forward(
            &harness,
            &session,
            source.id(),
            &origin.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        let value = body(&answer);
        assert!(value.get("blob_ids").is_none(), "{}", answer.1);
        for id in &ids {
            assert!(!answer.1.contains(id.as_str()), "{}", answer.1);
        }

        let produced = harness
            .db
            .fetch_message(value["_id"].as_str().expect("a message id"))
            .await
            .expect("the forward");
        assert_eq!(produced.channel, destination.id());
        assert!(produced.forwarded.is_some());
        assert_eq!(produced.blob_ids, None);

        // The same row once its channel is protected
        set_protected(&harness.db, source.id(), true).await;
        let answer = forward(
            &harness,
            &session,
            source.id(),
            &origin.id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_refused_here(&answer, "a protected source with blob_ids");
        assert_eq!(messages_in(&harness, destination.id(), &owner.id).await, 1);
    }

    /// A thread under `parent`, stored directly. With the parent protected
    /// afterwards it stands for the thread `create_thread` leaves behind
    /// when its delete after a refused hold fails (W2 audit B1).
    async fn orphan_thread(harness: &TestHarness, parent: &Channel, creator: &str) -> Channel {
        let thread = Channel::Thread {
            id: Ulid::new().to_string(),
            server: parent.server().expect("a server channel").to_string(),
            parent_channel: parent.id().to_string(),
            name: "Thread".to_string(),
            creator: creator.to_string(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        harness.db.insert_channel(&thread).await.expect("thread");
        thread
    }

    /// W2 audit B1: a thread is judged by its parent, both as the source
    /// and as the destination. Out of a thread under a protected parent (a
    /// plaintext row written before the flag) and into one: the route's own
    /// `ChannelProtected`, before the nonce. A thread under an open parent
    /// takes the forward (positive control, with the same nonce).
    ///
    /// Control: the `2acdf5f0` route (judges the thread itself) → the
    /// forward out succeeds and the forward in reaches the floor
    /// (`ProtectedFieldRefused`).
    #[test]
    fn forward_out_of_and_into_a_thread_under_a_protected_parent_is_refused() {
        crate::util::test::rt()
            .block_on(forward_out_of_and_into_a_thread_under_a_protected_parent_is_refused_case())
    }

    async fn forward_out_of_and_into_a_thread_under_a_protected_parent_is_refused_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, parent) = harness.new_protectable_channel(&owner).await;
        let orphan = orphan_thread(&harness, &parent, &owner.id).await;
        let stray = insert_plaintext(&harness.db, &orphan, &owner.id).await;
        set_protected(&harness.db, parent.id(), true).await;

        let open = harness.new_channel(&server).await;
        let plaintext = insert_plaintext(&harness.db, &open, &owner.id).await;
        let open_thread = orphan_thread(&harness, &open, &owner.id).await;
        let nonce = Ulid::new().to_string();

        let answer = forward(
            &harness,
            &session,
            orphan.id(),
            &stray.id,
            json!({ "destination": open.id() }),
        )
        .await;
        assert_refused_here(&answer, "out of the orphan");

        let answer = forward(
            &harness,
            &session,
            open.id(),
            &plaintext.id,
            json!({ "destination": orphan.id(), "nonce": nonce }),
        )
        .await;
        assert_refused_here(&answer, "into the orphan");
        assert_eq!(messages_in(&harness, orphan.id(), &owner.id).await, 1);

        let answer = forward(
            &harness,
            &session,
            open.id(),
            &plaintext.id,
            json!({ "destination": open_thread.id(), "nonce": nonce }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer)["channel"], open_thread.id());
    }

    /// A message the author can forward: theirs, in a server channel of
    /// their own. Returns the forward route's path for it.
    async fn e2ee_forward_source(
        harness: &TestHarness,
        author: &User,
        session: &Session,
    ) -> String {
        let (server, _) = harness.new_server(author).await;
        let source = harness.new_channel(&server).await;
        let answer = e2ee_request(
            harness,
            Method::Post,
            &format!("/channels/{}/messages", source.id()),
            session,
            Some(&json!({ "content": "worth forwarding" })),
        )
        .await;
        assert_accepted(&answer, "the source message");
        let message_id = answer.1["_id"].as_str().expect("message id");
        format!("/channels/{}/messages/{message_id}/forward", source.id())
    }

    /// A forward is judged by its destination: into a direct message or
    /// group with an encrypted-only side it is refused, stores nothing and
    /// spends no nonce. Control: with the flags lifted the same forward,
    /// nonce included, is sent.
    #[test]
    fn e2ee_only_forward_refused_without_side_effects() {
        crate::util::test::rt().block_on(Box::pin(
            e2ee_only_forward_refused_without_side_effects_case(),
        ))
    }

    async fn e2ee_only_forward_refused_without_side_effects_case() {
        let harness = TestHarness::new().await;
        let (author_session, mut author, _, mut peer, dm) = e2ee_dm(&harness).await;
        let group = e2ee_marked_group(&harness, &author, &peer).await;
        let path = e2ee_forward_source(&harness, &author, &author_session).await;
        let nonce = Ulid::new().to_string();
        let to_dm = json!({ "destination": dm.id(), "nonce": nonce });
        let to_group = json!({ "destination": group.id(), "nonce": nonce });

        set_e2ee_only(&harness, &mut author, true).await;
        let answer =
            e2ee_request(&harness, Method::Post, &path, &author_session, Some(&to_dm)).await;
        assert_encryption_required(&answer, "sender", "an encrypted-only author");

        set_e2ee_only(&harness, &mut author, false).await;
        set_e2ee_only(&harness, &mut peer, true).await;
        let answer =
            e2ee_request(&harness, Method::Post, &path, &author_session, Some(&to_dm)).await;
        assert_encryption_required(&answer, "recipient", "an encrypted-only peer");

        let answer = e2ee_request(
            &harness,
            Method::Post,
            &path,
            &author_session,
            Some(&to_group),
        )
        .await;
        assert_encryption_required(&answer, "group", "a marked group");

        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 0, "the DM");
        assert_eq!(e2ee_messages_in(&harness, group.id()).await, 0, "the group");

        // Control: no flags, the same forward and nonce
        set_e2ee_only(&harness, &mut peer, false).await;
        let answer =
            e2ee_request(&harness, Method::Post, &path, &author_session, Some(&to_dm)).await;
        assert_accepted(&answer, "no flags, the refused forwards' nonce");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 1);
    }

    /// With `only_enforced = false` the same forwards are sent
    #[test]
    fn e2ee_only_forward_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee.only_enforced = false;
            })
            .await;
            Box::pin(e2ee_only_forward_allowed_when_not_enforced_case()).await
        })
    }

    async fn e2ee_only_forward_allowed_when_not_enforced_case() {
        assert!(
            !config().await.features.e2ee.only_enforced,
            "precondition: the refusals are switched off"
        );

        let harness = TestHarness::new().await;
        let (author_session, mut author, _, mut peer, dm) = e2ee_dm(&harness).await;
        let group = e2ee_marked_group(&harness, &author, &peer).await;
        let path = e2ee_forward_source(&harness, &author, &author_session).await;
        set_e2ee_only(&harness, &mut author, true).await;
        set_e2ee_only(&harness, &mut peer, true).await;

        for (destination, case) in [
            (dm.id(), "an encrypted-only author and peer"),
            (group.id(), "a marked group"),
        ] {
            let answer = e2ee_request(
                &harness,
                Method::Post,
                &path,
                &author_session,
                Some(&json!({ "destination": destination })),
            )
            .await;
            assert_accepted(&answer, case);
        }

        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 1);
        assert_eq!(e2ee_messages_in(&harness, group.id()).await, 1);
    }

    /// Send `body` into the DM `dm` as `session` through the send route; the
    /// new message's id
    async fn dm_send(
        harness: &TestHarness,
        session: &Session,
        dm: &Channel,
        body: Value,
    ) -> String {
        let answer = e2ee_request(
            harness,
            Method::Post,
            &format!("/channels/{}/messages", dm.id()),
            session,
            Some(&body),
        )
        .await;
        assert_accepted(&answer, "the DM message");
        answer.1["_id"].as_str().expect("message id").to_string()
    }

    /// A timed DM message is never forwarded, into a server channel or back
    /// into its own DM: the route's own `FailedValidation`, nothing stored
    /// in either destination and the nonce unspent. Positive control: the
    /// same request for a plain message of the same DM, with the refused
    /// forwards' nonce, is sent.
    ///
    /// Control: the check removed → the timed forward answers 200.
    #[test]
    fn forward_of_a_timed_message_is_refused_without_side_effects() {
        crate::util::test::rt().block_on(Box::pin(
            forward_of_a_timed_message_is_refused_without_side_effects_case(),
        ))
    }

    async fn forward_of_a_timed_message_is_refused_without_side_effects_case() {
        let harness = TestHarness::new().await;
        let (session, author, _, _, dm) = e2ee_dm(&harness).await;
        let (server, _) = harness.new_server(&author).await;
        let destination = harness.new_channel(&server).await;

        let timed_id = dm_send(
            &harness,
            &session,
            &dm,
            json!({ "content": "timed", "ephemeral": { "ttl_s": 60 } }),
        )
        .await;
        let plain_id = dm_send(&harness, &session, &dm, json!({ "content": "plain" })).await;
        assert!(
            harness
                .db
                .fetch_message(&timed_id)
                .await
                .expect("stored")
                .ephemeral
                .is_some(),
            "precondition: a timed message"
        );
        assert_eq!(messages_in(&harness, dm.id(), &author.id).await, 2);

        let nonce = Ulid::new().to_string();
        for (case, target) in [("server channel", destination.id()), ("own DM", dm.id())] {
            let answer = forward(
                &harness,
                &session,
                dm.id(),
                &timed_id,
                json!({ "destination": target, "nonce": nonce }),
            )
            .await;
            assert_eq!(answer.0, Status::BadRequest, "{}: {:?}", case, answer);
            let value = body(&answer);
            assert_eq!(value["type"], "FailedValidation", "{}: {}", case, answer.1);
            assert_eq!(
                value["error"], "ephemeral messages cannot be forwarded",
                "{}: {}",
                case, answer.1
            );
        }
        assert_eq!(messages_in(&harness, destination.id(), &author.id).await, 0);
        assert_eq!(messages_in(&harness, dm.id(), &author.id).await, 2);

        let answer = forward(
            &harness,
            &session,
            dm.id(),
            &plain_id,
            json!({ "destination": destination.id(), "nonce": nonce }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer)["forwarded"]["message_id"], plain_id.as_str());
        assert_eq!(messages_in(&harness, destination.id(), &author.id).await, 1);
    }

    /// A caller who cannot read the DM gets the same answer for a timed
    /// message as for a plain one: the timer is never disclosed to them
    #[test]
    fn non_readers_get_the_same_answer_for_a_timed_message() {
        crate::util::test::rt().block_on(Box::pin(
            non_readers_get_the_same_answer_for_a_timed_message_case(),
        ))
    }

    async fn non_readers_get_the_same_answer_for_a_timed_message_case() {
        let harness = TestHarness::new().await;
        let (session, _, _, _, dm) = e2ee_dm(&harness).await;
        let (_, outsider_session, outsider) = harness.new_user().await;
        let (server, _) = harness.new_server(&outsider).await;
        let destination = harness.new_channel(&server).await;

        let timed_id = dm_send(
            &harness,
            &session,
            &dm,
            json!({ "content": "timed", "ephemeral": { "ttl_s": 60 } }),
        )
        .await;
        let plain_id = dm_send(&harness, &session, &dm, json!({ "content": "plain" })).await;

        let baseline = forward(
            &harness,
            &outsider_session,
            dm.id(),
            &plain_id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(baseline.0, Status::Forbidden, "{:?}", baseline);
        assert_eq!(
            body(&baseline)["type"],
            "MissingPermission",
            "{}",
            baseline.1
        );

        let answer = forward(
            &harness,
            &outsider_session,
            dm.id(),
            &timed_id,
            json!({ "destination": destination.id() }),
        )
        .await;
        assert_eq!(answer, baseline);
    }
}

/// The encrypted mark on a direct message: a forward into a marked DM is a
/// plain write like a send. Every flag case is its own `#[test]`
/// (`overwrite_config` runs once per process).
#[cfg(test)]
mod passkey_first_dm_mark_tests {
    use revolt_database::{Session, User};
    use rocket::http::Method;
    use serde_json::json;

    use super::super::message_send::passkey_first_dm_mark_tests::{
        assert_dm_mark_off, dm_mark_on, dm_with_author_device, is_marked, mark,
    };
    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_messages_in, e2ee_request,
    };
    use crate::util::test::TestHarness;

    /// A message of the author's in a server channel of their own. Returns
    /// the forward route's path for it.
    async fn forward_source(harness: &TestHarness, author: &User, session: &Session) -> String {
        let (server, _) = harness.new_server(author).await;
        let source = harness.new_channel(&server).await;
        let answer = e2ee_request(
            harness,
            Method::Post,
            &format!("/channels/{}/messages", source.id()),
            session,
            Some(&json!({ "content": "worth forwarding" })),
        )
        .await;
        assert_accepted(&answer, "the source message");
        let message_id = answer.1["_id"].as_str().expect("message id");
        format!("/channels/{}/messages/{message_id}/forward", source.id())
    }

    /// With the switch on, a forward into a marked DM is refused with side
    /// `dm` for the author's unbound session and stores nothing; from the
    /// author's bound session it is sent, and a forward never ends the mark.
    ///
    /// Controls: `None` passed instead of the route's session → the bound
    /// forward is refused too; a mark clear added to the forward route →
    /// the mark is gone after the bound forward.
    #[test]
    fn dm_mark_forward_needs_a_bound_session() {
        crate::util::test::rt().block_on(async {
            dm_mark_on().await;
            Box::pin(dm_mark_forward_needs_a_bound_session_case()).await
        })
    }

    async fn dm_mark_forward_needs_a_bound_session_case() {
        let harness = TestHarness::new().await;
        let (bound, unbound, author, _, _, dm) = dm_with_author_device(&harness).await;
        let path = forward_source(&harness, &author, &bound).await;
        let to_dm = json!({ "destination": dm.id() });
        mark(&harness, &dm).await;

        let answer = e2ee_request(&harness, Method::Post, &path, &unbound, Some(&to_dm)).await;
        assert_encryption_required(&answer, "dm", "the author's unbound session");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 0);

        let answer = e2ee_request(&harness, Method::Post, &path, &bound, Some(&to_dm)).await;
        assert_accepted(&answer, "the author's bound session");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 1);
        assert!(is_marked(&harness, &dm).await, "a forward ended the mark");
    }

    /// With the switch off (as shipped) the unbound forward is sent.
    /// Control: a guard that ignores `dm_mark` → refused with `dm`.
    #[test]
    fn dm_mark_off_forward_as_today() {
        crate::util::test::rt().block_on(Box::pin(dm_mark_off_forward_as_today_case()))
    }

    async fn dm_mark_off_forward_as_today_case() {
        assert_dm_mark_off().await;

        let harness = TestHarness::new().await;
        let (bound, unbound, author, _, _, dm) = dm_with_author_device(&harness).await;
        let path = forward_source(&harness, &author, &bound).await;
        mark(&harness, &dm).await;

        let answer = e2ee_request(
            &harness,
            Method::Post,
            &path,
            &unbound,
            Some(&json!({ "destination": dm.id() })),
        )
        .await;
        assert_accepted(&answer, "the author's unbound session");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 1);
        assert!(is_marked(&harness, &dm).await);
    }
}
