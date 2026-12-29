use std::time::{SystemTime, UNIX_EPOCH};

use revolt_config::config;
use revolt_database::util::antispam;
use revolt_database::util::e2ee_only;
use revolt_database::util::idempotency::IdempotencyKey;
use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::util::reference::Reference;
use revolt_database::{
    events::client::EventV1, Channel, Database, File, Interactions, Message, ScheduledMessage,
    ScheduledMessageStatus, User,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, ErrorType, Result};
use rocket::serde::json::Json;
use rocket::State;
use ulid::Ulid;
use validator::Validate;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// # Schedule Message
///
/// Schedules a message for later delivery to the given channel.
///
/// The composed payload is stored server-side and sent through the normal
/// message path when due (with up to ~30s of tick jitter). Permissions are
/// checked BOTH now and again at fire time — scheduling is never a way to
/// outlive a revoked permission. Slowmode does not apply to the delivery
/// (it fires as the daemon, not as a user request burst).
///
/// Pending scheduled messages are strictly private to their author.
///
/// A protected channel (or a thread under one) refuses scheduling, and an
/// encrypted payload or `blob_ids` is refused on every channel.
#[openapi(tag = "Messaging")]
#[post("/<target>/scheduled_messages", data = "<data>")]
pub async fn message_schedule(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
    data: Json<v0::DataScheduleMessage>,
    idempotency: IdempotencyKey,
) -> Result<Json<v0::ScheduledMessage>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    let config = config().await;
    let limits = user.limits().await;

    let v0::DataScheduleMessage {
        message: mut payload,
        scheduled_at,
    } = data;

    // An encrypted payload is bound to the group and epoch it was sealed
    // under, so it cannot wait in a queue; it is refused on every channel.
    // This depends on the request alone, so it tells a caller nothing about
    // the channel.
    if payload.encrypted.is_some() {
        return Err(create_error!(ProtectedFieldRefused {
            field: "encrypted".to_string()
        }));
    }

    // A timed message is never scheduled: its deadline runs from the send,
    // and the delivery daemon refuses a timer as well. Depends on the
    // request alone, like the check above.
    if payload.ephemeral.is_some() {
        return Err(create_error!(FailedValidation {
            error: "ephemeral messages cannot be scheduled".to_string()
        }));
    }

    // The files of a protected channel (`blob_ids`, S3) ride an encrypted
    // send only, and a scheduled message is never one. Refused on every
    // channel, from the request alone like the payload above, before the
    // nonce, the attachment claims and the insert.
    if payload.blob_ids.is_some() {
        return Err(create_error!(ProtectedFieldRefused {
            field: "blob_ids".to_string()
        }));
    }

    // Delivery window: between 30 seconds and 30 days out.
    let now = now_ms();
    if scheduled_at < now + v0::MIN_SCHEDULE_LEAD_MS
        || scheduled_at > now + v0::MAX_SCHEDULE_HORIZON_MS
    {
        return Err(create_error!(FailedValidation {
            error: "scheduled_at must be between 30 seconds and 30 days from now".to_string()
        }));
    }

    // Same shape validation as a live send.
    Message::validate_sum(
        &payload.content,
        payload.embeds.as_deref().unwrap_or_default(),
        limits.message_length,
    )?;

    if (payload.content.as_ref().is_none_or(|v| v.is_empty()))
        && (payload.attachments.as_ref().is_none_or(|v| v.is_empty()))
        && (payload.embeds.as_ref().is_none_or(|v| v.is_empty()))
        && (payload.sticker_ids.as_ref().is_none_or(|v| v.is_empty()))
    {
        return Err(create_error!(EmptyMessage));
    }

    // Same client-flag boundary as the live send path.
    if payload.flags.as_ref().is_some_and(|flags| *flags > 7) {
        return Err(create_error!(InvalidProperty));
    }

    if payload
        .replies
        .as_ref()
        .is_some_and(|replies| replies.len() > config.features.limits.global.message_replies)
    {
        return Err(create_error!(TooManyReplies {
            max: config.features.limits.global.message_replies,
        }));
    }

    if payload
        .attachments
        .as_ref()
        .is_some_and(|v| v.len() > limits.message_attachments)
    {
        return Err(create_error!(TooManyAttachments {
            max: limits.message_attachments,
        }));
    }

    if payload
        .embeds
        .as_ref()
        .is_some_and(|v| v.len() > config.features.limits.global.message_embeds)
    {
        return Err(create_error!(TooManyEmbeds {
            max: config.features.limits.global.message_embeds,
        }));
    }

    // Components are bot-only on the live path; a user scheduling them
    // would only discover the rejection at fire time — fail fast instead.
    if payload.components.is_some() && user.bot.is_none() {
        return Err(create_error!(IsNotBot));
    }

    // Ensure we have permission to send in this channel, now.
    let channel = target.as_channel(db).await?;

    // Forum channels have no message stream of their own.
    if matches!(channel, Channel::Forum { .. }) {
        return Err(create_error!(InvalidOperation));
    }

    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;

    // A voice channel without a text chat takes no message, now or later.
    // Nothing is stored and no file is claimed.
    permission_channel.refuse_no_text()?;

    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;

    if let Some(masq) = &payload.masquerade {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::Masquerade)?;

        if masq.colour.is_some() {
            permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageRole)?;
        }
    }

    if payload.embeds.as_ref().is_some_and(|v| !v.is_empty()) {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::SendEmbeds)?;
    }

    if payload.attachments.as_ref().is_some_and(|v| !v.is_empty()) {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::UploadFiles)?;
    }

    if let Some(interactions) = &payload.interactions {
        let interactions: Interactions = interactions.clone().into();
        interactions.validate(db, &permissions).await?;
    }

    // A scheduled message is stored plaintext and delivered later as
    // plaintext, so a protected channel (or a thread under one) refuses it.
    // After the permission checks, so a caller who cannot view the channel
    // gets the same answer for a protected channel as for any other
    // (decision 18 (W2)); before the nonce and attachment claims and the
    // insert.
    if channel.is_protected() || permission_channel.is_protected() {
        return Err(create_error!(ChannelProtected));
    }

    // The same holds for an encrypted-only account or group: the row would
    // be stored plain and delivered plain. Refused in the same place, before
    // the nonce, the attachment claims and the insert; the files the request
    // named will never be claimed, so they are released at once. Delivery
    // checks again, as the setting can be turned on in between.
    if let Err(error) = e2ee_only::plain_write_allowed(
        db,
        &config.features.e2ee,
        &user,
        &channel,
        None,
        // No session: delivery has none, so a marked DM would always drop it
        None,
    )
    .await
    {
        if matches!(error.error_type, ErrorType::EncryptionRequired { .. }) {
            let mut named: Vec<String> = payload.attachments.clone().unwrap_or_default();
            named.extend(
                payload
                    .embeds
                    .iter()
                    .flatten()
                    .filter_map(|embed| embed.media.clone()),
            );
            e2ee_only::release_refused_attachments(db, &user.id, &named).await;
        }

        return Err(error);
    }

    // A paused account may not queue DMs to strangers who never wrote
    // back. Checked before the nonce, attachments or row are touched;
    // delivery checks again, as a pause can start in between.
    if let Channel::DirectMessage { recipients, .. } = &channel {
        if let Some(peer) = recipients.iter().find(|id| *id != &user.id) {
            antispam::dm_send_allowed(db, &config.features.antispam, &user, channel.id(), peer)
                .await?;
        }
    }

    // Pending caps (per channel and overall).
    let per_channel = config.features.limits.global.scheduled_messages_per_channel;
    if db
        .count_pending_scheduled_messages(&user.id, Some(channel.id()))
        .await?
        >= per_channel
    {
        return Err(create_error!(TooManyScheduledMessages { max: per_channel }));
    }

    let per_user = config.features.limits.global.scheduled_messages_per_user;
    if db.count_pending_scheduled_messages(&user.id, None).await? >= per_user {
        return Err(create_error!(TooManyScheduledMessages { max: per_user }));
    }

    let mut idempotency = idempotency;
    idempotency
        .consume_nonce(payload.nonce.take())
        .await
        .map_err(|_| create_error!(InvalidOperation))?;

    let row_id = Ulid::new().to_string();

    // Claim attachments against the ROW id now: unclaimed files are swept
    // by the dangling-file pruner after an hour, which would eat anything
    // scheduled further out. Delivery retargets them to the real message.
    let mut claimed: Vec<String> = Vec::new();
    for attachment_id in payload.attachments.as_deref().unwrap_or_default() {
        match File::use_attachment(db, attachment_id, &row_id, &user.id).await {
            Ok(_) => claimed.push(attachment_id.clone()),
            Err(error) => {
                // Release anything claimed so far into the deletion sweep.
                if !claimed.is_empty() {
                    db.mark_attachments_as_deleted(&claimed).await.ok();
                }
                return Err(error);
            }
        }
    }

    let server = match &channel {
        Channel::TextChannel { server, .. }
        | Channel::Thread { server, .. }
        | Channel::Forum { server, .. } => Some(server.clone()),
        _ => None,
    };

    let row = ScheduledMessage {
        id: row_id,
        author: user.id.clone(),
        channel: channel.id().to_string(),
        server,
        scheduled_at,
        data: payload,
        status: ScheduledMessageStatus::Pending,
        failure_reason: None,
    };

    if let Err(error) = db.insert_scheduled_message(&row).await {
        // Never leave claimed files pointing at a row that doesn't exist.
        if !claimed.is_empty() {
            db.mark_attachments_as_deleted(&claimed).await.ok();
        }
        return Err(error);
    }

    let model = row.into_model();

    EventV1::MessageScheduled {
        message: model.clone(),
    }
    .private(user.id.clone())
    .await;

    Ok(Json(model))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        events::client::EventV1, Channel, DmGuard, Member, Message, PartialChannel, Session, User,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use revolt_result::{Error, ErrorType};
    use rocket::http::{ContentType, Header, Method, Status};
    use rocket::local::asynchronous::LocalResponse;
    use serde_json::{json, Value};
    use std::time::{SystemTime, UNIX_EPOCH};
    use ulid::Ulid;

    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_dm, e2ee_marked_group, e2ee_released,
        e2ee_request, e2ee_upload, set_e2ee_only,
    };

    fn in_ms(offset: i64) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
            + offset
    }

    #[test]
    fn schedule_inserts_pending_row() {
        crate::util::test::rt().block_on(schedule_inserts_pending_row_case())
    }

    async fn schedule_inserts_pending_row_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let response = harness
            .client
            .post(format!("/channels/{}/scheduled_messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "see you tomorrow",
                    "scheduled_at": in_ms(60 * 60 * 1000)
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::Ok);

        let scheduled: v0::ScheduledMessage = response.into_json().await.expect("row");
        assert_eq!(scheduled.author, user.id);
        assert_eq!(scheduled.channel, channel.id());
        assert!(matches!(
            scheduled.status,
            v0::ScheduledMessageStatus::Pending
        ));
        assert_eq!(scheduled.data.content.as_deref(), Some("see you tomorrow"));

        // Present in the author's pending list
        let rows = harness
            .db
            .fetch_scheduled_messages_by_author(channel.id(), &user.id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn schedule_rejects_bad_windows_and_shapes() {
        crate::util::test::rt().block_on(schedule_rejects_bad_windows_and_shapes_case())
    }

    async fn schedule_rejects_bad_windows_and_shapes_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        for body in [
            // Too soon
            json!({ "content": "x", "scheduled_at": in_ms(1_000) }),
            // In the past
            json!({ "content": "x", "scheduled_at": in_ms(-60_000) }),
            // Too far out (31 days)
            json!({ "content": "x", "scheduled_at": in_ms(31 * 24 * 60 * 60 * 1000) }),
            // Empty message
            json!({ "scheduled_at": in_ms(60 * 60 * 1000) }),
            // Forged high flag bits
            json!({ "content": "x", "flags": 64, "scheduled_at": in_ms(60 * 60 * 1000) }),
        ] {
            let response = harness
                .client
                .post(format!("/channels/{}/scheduled_messages", channel.id()))
                .header(Header::new("x-session-token", session.token.to_string()))
                .header(ContentType::JSON)
                .body(body.to_string())
                .dispatch()
                .await;

            assert_ne!(response.status(), Status::Ok, "should be rejected: {body}");
        }
    }

    #[test]
    fn schedule_enforces_pending_caps() {
        crate::util::test::rt().block_on(schedule_enforces_pending_caps_case())
    }

    async fn schedule_enforces_pending_caps_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let per_channel = revolt_config::config()
            .await
            .features
            .limits
            .global
            .scheduled_messages_per_channel;

        // Seed the cap directly (the route's own ratelimit bucket is
        // tighter than the cap, so filling it via HTTP would 429 first).
        for i in 0..per_channel {
            harness
                .db
                .insert_scheduled_message(&revolt_database::ScheduledMessage {
                    id: format!("01CAPSEED0000000000000000{i:02}"),
                    author: user.id.clone(),
                    channel: channel.id().to_string(),
                    server: None,
                    scheduled_at: in_ms(60 * 60 * 1000),
                    data: v0::DataMessageSend {
                        nonce: None,
                        content: Some(format!("n{i}")),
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
                    status: revolt_database::ScheduledMessageStatus::Pending,
                    failure_reason: None,
                })
                .await
                .expect("seed row");
        }

        // One over the per-channel cap
        let response = harness
            .client
            .post(format!("/channels/{}/scheduled_messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "over cap",
                    "scheduled_at": in_ms(60 * 60 * 1000)
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);
    }

    /// An author whose DMs to strangers are paused, a stranger they share a
    /// server with (so the DM itself is permitted) who never wrote back, and
    /// the DM between them. Returns the author's session token, the author,
    /// the stranger and the DM.
    async fn paused_author_and_silent_stranger(
        harness: &TestHarness,
    ) -> (String, User, User, Channel) {
        let (_, session, author) = harness.new_user().await;
        let (_, _, stranger) = harness.new_user().await;
        let (server, _) = harness.new_server(&author).await;
        Member::create(&harness.db, &server, &stranger, None)
            .await
            .expect("stranger member");

        let dm = Channel::create_dm(&harness.db, &author, &stranger)
            .await
            .expect("dm");
        assert!(matches!(dm, Channel::DirectMessage { .. }), "a real DM");

        // The route loads the author from the session on every request,
        // so the guard is picked up without re-fetching here.
        let claimed = harness
            .db
            .claim_dm_guard(
                &author.id,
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
        assert!(claimed, "guard set");

        (session.token.to_string(), author, stranger, dm)
    }

    async fn schedule_into<'a>(
        harness: &'a TestHarness,
        token: &str,
        channel_id: &str,
        nonce: &str,
    ) -> LocalResponse<'a> {
        harness
            .client
            .post(format!("/channels/{channel_id}/scheduled_messages"))
            .header(Header::new("x-session-token", token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "can I use your profile picture for an art project, I'll pay you",
                    "nonce": nonce,
                    "scheduled_at": in_ms(60 * 60 * 1000)
                })
                .to_string(),
            )
            .dispatch()
            .await
    }

    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_schedule_paused_refused() {
        crate::util::test::rt().block_on(antispam_route_schedule_paused_refused_case())
    }

    async fn antispam_route_schedule_paused_refused_case() {
        assert!(
            revolt_config::config()
                .await
                .features
                .antispam
                .dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let (token, author, stranger, dm) = paused_author_and_silent_stranger(&harness).await;
        let nonce = Ulid::new().to_string();

        // A paused author cannot queue a DM to a stranger who never wrote
        let response = schedule_into(&harness, &token, dm.id(), &nonce).await;
        assert_eq!(response.status(), Status::Forbidden);
        assert!(matches!(
            response.into_json::<Error>().await.unwrap().error_type,
            ErrorType::DirectMessagesPaused
        ));

        // Nothing was queued
        assert_eq!(
            harness
                .db
                .count_pending_scheduled_messages(&author.id, None)
                .await
                .unwrap(),
            0
        );

        // Once the stranger has written in the DM it is a real
        // conversation and scheduling works; the same nonce is accepted,
        // so the refusal consumed nothing.
        harness
            .db
            .insert_message(&Message {
                id: Ulid::new().to_string(),
                channel: dm.id().to_string(),
                author: stranger.id.clone(),
                content: Some("sure, who is this?".to_string()),
                ..Default::default()
            })
            .await
            .expect("reply");

        let response = schedule_into(&harness, &token, dm.id(), &nonce).await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);
        let rows = harness
            .db
            .fetch_scheduled_messages_by_author(dm.id(), &author.id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn schedule_into_dm_allowed_while_antispam_off() {
        crate::util::test::rt().block_on(schedule_into_dm_allowed_while_antispam_off_case())
    }

    async fn schedule_into_dm_allowed_while_antispam_off_case() {
        // The switched-off detector lifts the pause everywhere (the kill
        // switch); this cannot be checked with it on.
        assert!(
            !revolt_config::config()
                .await
                .features
                .antispam
                .dm_dupe_enabled,
            "run without REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED"
        );

        let harness = TestHarness::new().await;
        let (token, author, _, dm) = paused_author_and_silent_stranger(&harness).await;

        let response = schedule_into(&harness, &token, dm.id(), &Ulid::new().to_string()).await;
        assert_eq!(response.status(), Status::Ok);
        let scheduled: v0::ScheduledMessage = response.into_json().await.expect("row");
        assert_eq!(scheduled.channel, dm.id());

        let rows = harness
            .db
            .fetch_scheduled_messages_by_author(dm.id(), &author.id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    /// POST a schedule as `session`. Returns the status and the JSON body
    /// (`Null` when there is none).
    async fn schedule(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        body: &Value,
    ) -> (Status, Value) {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/scheduled_messages"))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
        (status, body)
    }

    async fn pending_rows(harness: &TestHarness, channel_id: &str, user: &User) -> usize {
        harness
            .db
            .fetch_scheduled_messages_by_author(channel_id, &user.id)
            .await
            .expect("scheduled messages")
            .len()
    }

    async fn deny_view(harness: &TestHarness, channel: &Channel) {
        channel
            .clone()
            .update(
                &harness.db,
                PartialChannel {
                    default_permissions: Some(OverrideField {
                        a: 0,
                        d: ChannelPermission::ViewChannel as i64,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny view");
    }

    fn thread_under(parent: &Channel, server_id: &str, creator: &User) -> Channel {
        Channel::Thread {
            id: Ulid::new().to_string(),
            server: server_id.to_string(),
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
        }
    }

    /// A protected channel, and a thread under one, refuse scheduling with
    /// `ChannelProtected`: no row, no `MessageScheduled`, and the nonce is
    /// not consumed. The same request then succeeds on an ordinary channel.
    #[test]
    fn schedule_refused_on_a_protected_channel() {
        crate::util::test::rt().block_on(Box::pin(schedule_refused_on_a_protected_channel_case()))
    }

    async fn schedule_refused_on_a_protected_channel_case() {
        let mut harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let ordinary = harness.new_channel(&protected.server).await;
        let thread = thread_under(&protected.channel, &protected.server.id, &owner);
        harness.db.insert_channel(&thread).await.expect("thread");

        let body = json!({
            "content": "see you tomorrow",
            "nonce": Ulid::new().to_string(),
            "scheduled_at": in_ms(60 * 60 * 1000)
        });

        for (channel_id, case) in [
            (protected.channel.id(), "a protected channel"),
            (thread.id(), "a thread under a protected channel"),
        ] {
            let answer = schedule(&harness, &owner_session, channel_id, &body).await;
            assert_eq!(answer.0, Status::BadRequest, "{case}: {}", answer.1);
            assert_eq!(answer.1["type"], "ChannelProtected", "{case}: {}", answer.1);
            assert_eq!(
                pending_rows(&harness, channel_id, &owner).await,
                0,
                "{case}"
            );
        }

        // Positive control, with the same nonce: the refusals consumed none
        let answer = schedule(&harness, &owner_session, ordinary.id(), &body).await;
        assert_eq!(answer.0, Status::Ok, "an ordinary channel: {}", answer.1);
        assert_eq!(pending_rows(&harness, ordinary.id(), &owner).await, 1);

        // The ordinary row's event is the marker: anything the refused
        // requests published is buffered by the time it arrives.
        let topic = format!("{}!", owner.id);
        let ordinary_id = ordinary.id().to_string();
        harness
            .wait_for_event(&topic, |event| {
                matches!(event, EventV1::MessageScheduled { message } if message.channel == ordinary_id)
            })
            .await;
        harness.assert_no_buffered_event(&topic, |event| {
            matches!(event, EventV1::MessageScheduled { message } if message.channel != ordinary_id)
        });
    }

    /// Decision 18 (W2): a caller who cannot view the channel gets the
    /// pre-W2 answer, byte-identical for a protected and an ordinary channel
    #[test]
    fn schedule_non_viewer_same_answer_protected_or_not() {
        crate::util::test::rt().block_on(Box::pin(
            schedule_non_viewer_same_answer_protected_or_not_case(),
        ))
    }

    async fn schedule_non_viewer_same_answer_protected_or_not_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        let ordinary = harness.new_channel(&protected.server).await;
        deny_view(&harness, &protected.channel).await;
        deny_view(&harness, &ordinary).await;

        let body = json!({
            "content": "see you tomorrow",
            "scheduled_at": in_ms(60 * 60 * 1000)
        });
        let protected_answer =
            schedule(&harness, &member_session, protected.channel.id(), &body).await;
        let ordinary_answer = schedule(&harness, &member_session, ordinary.id(), &body).await;

        assert_eq!(
            ordinary_answer.0,
            Status::Forbidden,
            "{}",
            ordinary_answer.1
        );
        assert_eq!(
            ordinary_answer.1["type"], "MissingPermission",
            "{}",
            ordinary_answer.1
        );
        assert_eq!(protected_answer, ordinary_answer);
        assert_eq!(
            pending_rows(&harness, protected.channel.id(), &member).await,
            0
        );
    }

    /// An encrypted payload is refused with `ProtectedFieldRefused` on an
    /// ordinary channel and on a protected one, alone or beside content,
    /// and stores nothing
    #[test]
    fn schedule_refuses_encrypted_on_any_channel() {
        crate::util::test::rt().block_on(Box::pin(schedule_refuses_encrypted_on_any_channel_case()))
    }

    async fn schedule_refuses_encrypted_on_any_channel_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let ordinary = harness.new_channel(&protected.server).await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let payload = protected.owner_device.encrypted_payload(&group);

        let alone = json!({
            "encrypted": payload,
            "scheduled_at": in_ms(60 * 60 * 1000)
        });
        let with_content = json!({
            "content": "see you tomorrow",
            "encrypted": payload,
            "scheduled_at": in_ms(60 * 60 * 1000)
        });

        for (channel_id, body, case) in [
            (ordinary.id(), &alone, "ordinary, a payload alone"),
            (
                ordinary.id(),
                &with_content,
                "ordinary, a payload and content",
            ),
            (protected.channel.id(), &alone, "protected, a payload alone"),
        ] {
            let answer = schedule(&harness, &owner_session, channel_id, body).await;
            assert_eq!(answer.0, Status::BadRequest, "{case}: {}", answer.1);
            assert_eq!(
                answer.1["type"], "ProtectedFieldRefused",
                "{case}: {}",
                answer.1
            );
            assert_eq!(answer.1["field"], "encrypted", "{case}: {}", answer.1);
            assert_eq!(
                pending_rows(&harness, channel_id, &owner).await,
                0,
                "{case}"
            );
        }
    }

    /// Scheduling into a direct message or group with an encrypted-only
    /// side is refused, queues nothing, spends no nonce and releases the
    /// files the request named. Control: with the flags lifted the same
    /// request, nonce included, is queued.
    #[test]
    fn e2ee_only_schedule_refused_without_side_effects() {
        crate::util::test::rt().block_on(Box::pin(
            e2ee_only_schedule_refused_without_side_effects_case(),
        ))
    }

    async fn e2ee_only_schedule_refused_without_side_effects_case() {
        let harness = TestHarness::new().await;
        let (author_session, mut author, peer_session, mut peer, dm) = e2ee_dm(&harness).await;
        let group = e2ee_marked_group(&harness, &author, &peer).await;
        let dm_path = format!("/channels/{}/scheduled_messages", dm.id());
        let group_path = format!("/channels/{}/scheduled_messages", group.id());
        let body = json!({
            "content": "see you tomorrow",
            "nonce": Ulid::new().to_string(),
            "scheduled_at": in_ms(60 * 60 * 1000)
        });

        set_e2ee_only(&harness, &mut author, true).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&body),
        )
        .await;
        assert_encryption_required(&answer, "sender", "an encrypted-only author");

        // The files a refused request named are released
        let attachment = e2ee_upload(&harness, &author).await;
        let media = e2ee_upload(&harness, &author).await;
        let with_files = json!({
            "content": "see you tomorrow",
            "attachments": [attachment],
            "embeds": [{ "title": "embed", "media": media }],
            "scheduled_at": in_ms(60 * 60 * 1000)
        });
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&with_files),
        )
        .await;
        assert_encryption_required(&answer, "sender", "an encrypted-only author with files");
        assert!(
            e2ee_released(&harness, &attachment).await,
            "the attachment was not released"
        );
        assert!(
            e2ee_released(&harness, &media).await,
            "the embed media was not released"
        );

        set_e2ee_only(&harness, &mut author, false).await;
        set_e2ee_only(&harness, &mut peer, true).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&body),
        )
        .await;
        assert_encryption_required(&answer, "recipient", "an encrypted-only peer");
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &peer_session,
            Some(&json!({
                "content": "see you tomorrow",
                "scheduled_at": in_ms(60 * 60 * 1000)
            })),
        )
        .await;
        assert_encryption_required(&answer, "sender", "the encrypted-only peer writing back");

        let answer = e2ee_request(
            &harness,
            Method::Post,
            &group_path,
            &author_session,
            Some(&body),
        )
        .await;
        assert_encryption_required(&answer, "group", "a marked group");

        assert_eq!(pending_rows(&harness, dm.id(), &author).await, 0);
        assert_eq!(pending_rows(&harness, dm.id(), &peer).await, 0);
        assert_eq!(pending_rows(&harness, group.id(), &author).await, 0);

        // Control: no flags, the same request and nonce
        set_e2ee_only(&harness, &mut peer, false).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&body),
        )
        .await;
        assert_accepted(&answer, "no flags, the refused requests' nonce");
        assert_eq!(pending_rows(&harness, dm.id(), &author).await, 1);
    }

    /// With `only_enforced = false` the same requests are queued
    #[test]
    fn e2ee_only_schedule_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee.only_enforced = false;
            })
            .await;
            Box::pin(e2ee_only_schedule_allowed_when_not_enforced_case()).await
        })
    }

    async fn e2ee_only_schedule_allowed_when_not_enforced_case() {
        assert!(
            !revolt_config::config().await.features.e2ee.only_enforced,
            "precondition: the refusals are switched off"
        );

        let harness = TestHarness::new().await;
        let (author_session, mut author, peer_session, mut peer, dm) = e2ee_dm(&harness).await;
        let group = e2ee_marked_group(&harness, &author, &peer).await;
        set_e2ee_only(&harness, &mut author, true).await;
        set_e2ee_only(&harness, &mut peer, true).await;

        for (session, channel_id, case) in [
            (
                &author_session,
                dm.id(),
                "an encrypted-only author and peer",
            ),
            (&peer_session, dm.id(), "the peer writing back"),
            (&author_session, group.id(), "a marked group"),
        ] {
            let answer = e2ee_request(
                &harness,
                Method::Post,
                &format!("/channels/{channel_id}/scheduled_messages"),
                session,
                Some(&json!({
                    "content": "see you tomorrow",
                    "scheduled_at": in_ms(60 * 60 * 1000)
                })),
            )
            .await;
            assert_accepted(&answer, case);
        }

        assert_eq!(pending_rows(&harness, dm.id(), &author).await, 1);
        assert_eq!(pending_rows(&harness, dm.id(), &peer).await, 1);
        assert_eq!(pending_rows(&harness, group.id(), &author).await, 1);
    }

    /// `blob_ids` is refused with `ProtectedFieldRefused` on an ordinary
    /// channel and on a protected one, whatever the list holds: no row, and
    /// the nonce is not consumed
    async fn schedule_refuses_blob_ids_on_any_channel_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let ordinary = harness.new_channel(&protected.server).await;

        let nonce = Ulid::new().to_string();
        let with_ids = |ids: Value| {
            json!({
                "content": "see you tomorrow",
                "nonce": nonce,
                "blob_ids": ids,
                "scheduled_at": in_ms(60 * 60 * 1000)
            })
        };
        let one = with_ids(json!([Ulid::new().to_string()]));
        let empty = with_ids(json!([]));

        for (channel_id, body, case) in [
            (ordinary.id(), &one, "ordinary, one id"),
            (ordinary.id(), &empty, "ordinary, an empty list"),
            (protected.channel.id(), &one, "protected, one id"),
        ] {
            let answer = schedule(&harness, &owner_session, channel_id, body).await;
            assert_eq!(answer.0, Status::BadRequest, "{case}: {}", answer.1);
            assert_eq!(
                answer.1["type"], "ProtectedFieldRefused",
                "{case}: {}",
                answer.1
            );
            assert_eq!(answer.1["field"], "blob_ids", "{case}: {}", answer.1);
            assert_eq!(
                pending_rows(&harness, channel_id, &owner).await,
                0,
                "{case}"
            );
        }

        // Positive control, with the same nonce: the refusals consumed none
        let plain = json!({
            "content": "see you tomorrow",
            "nonce": nonce,
            "scheduled_at": in_ms(60 * 60 * 1000)
        });
        let answer = schedule(&harness, &owner_session, ordinary.id(), &plain).await;
        assert_eq!(answer.0, Status::Ok, "no ids: {}", answer.1);
        assert_eq!(pending_rows(&harness, ordinary.id(), &owner).await, 1);
    }

    #[test]
    fn schedule_refuses_blob_ids_on_any_channel() {
        crate::util::test::rt().block_on(Box::pin(schedule_refuses_blob_ids_on_any_channel_case()))
    }

    /// The same with the channel files flag on: the flag opens `blob_ids`
    /// for a live protected send only
    #[test]
    fn schedule_refuses_blob_ids_with_attachments_on() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.attachments = true;
            })
            .await;
            Box::pin(schedule_refuses_blob_ids_on_any_channel_case()).await
        })
    }
}

/// The encrypted mark on a direct message: a scheduled message is stored
/// plain and delivered plain, so scheduling into a marked DM is a plain
/// write like a send. Delivery has no session (crond drops such a row, see
/// `scheduled_messages.rs`), so the route decides without one: refused
/// whatever session asks. Every flag case is its own `#[test]`
/// (`overwrite_config` runs once per process).
#[cfg(test)]
mod passkey_first_dm_mark_tests {
    use revolt_database::{E2EEIdentity, User};
    use rocket::http::Method;
    use serde_json::{json, Value};

    use super::super::message_send::passkey_first_dm_mark_tests::{
        assert_dm_mark_off, dm_mark_on, dm_with_author_device, is_marked, mark,
    };
    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_request,
    };
    use super::now_ms;
    use crate::util::test::TestHarness;

    /// A plain message due in an hour
    fn in_an_hour() -> Value {
        json!({ "content": "see you tomorrow", "scheduled_at": now_ms() + 60 * 60 * 1000 })
    }

    async fn pending(harness: &TestHarness, channel_id: &str, author: &User) -> usize {
        harness
            .db
            .fetch_scheduled_messages_by_author(channel_id, &author.id)
            .await
            .expect("scheduled messages")
            .len()
    }

    /// With the switch on, scheduling into a marked DM is refused with side
    /// `dm` from every session, the author's bound one included, queues
    /// nothing and keeps the mark. Before the mark, the bound session
    /// schedules into the same DM, so the refusal is the mark's.
    ///
    /// Controls: the route's session passed instead of `None` → the bound
    /// request is queued; the guard's mark rule removed → both are queued.
    #[test]
    fn dm_mark_refuses_a_schedule_from_every_session() {
        crate::util::test::rt().block_on(async {
            dm_mark_on().await;
            Box::pin(dm_mark_refuses_a_schedule_from_every_session_case()).await
        })
    }

    async fn dm_mark_refuses_a_schedule_from_every_session_case() {
        let harness = TestHarness::new().await;
        let (bound, unbound, author, _, _, dm) = dm_with_author_device(&harness).await;
        let path = format!("/channels/{}/scheduled_messages", dm.id());
        E2EEIdentity::require_device_bound_session(&harness.db, &author.id, &bound.id)
            .await
            .expect("the fixture's bound session is bound to a device");

        let answer = e2ee_request(&harness, Method::Post, &path, &bound, Some(&in_an_hour())).await;
        assert_accepted(&answer, "the bound session, before the mark");
        assert_eq!(pending(&harness, dm.id(), &author).await, 1);

        mark(&harness, &dm).await;
        for (session, case) in [
            (&unbound, "the author's unbound session"),
            (&bound, "the author's bound session"),
        ] {
            let answer =
                e2ee_request(&harness, Method::Post, &path, session, Some(&in_an_hour())).await;
            assert_encryption_required(&answer, "dm", case);
            assert_eq!(pending(&harness, dm.id(), &author).await, 1, "{}", case);
        }
        assert!(is_marked(&harness, &dm).await, "a refused schedule ended the mark");
    }

    /// With the switch off (as shipped) the unbound request is queued.
    /// Control: a guard that ignores `dm_mark` → refused with `dm`.
    #[test]
    fn dm_mark_off_schedule_as_today() {
        crate::util::test::rt().block_on(Box::pin(dm_mark_off_schedule_as_today_case()))
    }

    async fn dm_mark_off_schedule_as_today_case() {
        assert_dm_mark_off().await;

        let harness = TestHarness::new().await;
        let (_, unbound, author, _, _, dm) = dm_with_author_device(&harness).await;
        mark(&harness, &dm).await;

        let answer = e2ee_request(
            &harness,
            Method::Post,
            &format!("/channels/{}/scheduled_messages", dm.id()),
            &unbound,
            Some(&in_an_hour()),
        )
        .await;
        assert_accepted(&answer, "the author's unbound session");
        assert_eq!(pending(&harness, dm.id(), &author).await, 1);
    }
}
