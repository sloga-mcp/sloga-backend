use std::time::{Duration, SystemTime, UNIX_EPOCH};

use revolt_config::{AntispamFeatures, E2EEFeatures};
use revolt_database::{
    events::client::EventV1,
    util::{
        antispam, e2ee_only, idempotency::IdempotencyKey, permissions::DatabasePermissionQuery,
    },
    Channel, Database, File, FileUsedForType, Message, MessageFilter, MessageQuery,
    MessageTimePeriod, ScheduledMessage, ScheduledMessageStatus, User, AMQP,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission, PermissionQuery};
use revolt_result::{ErrorType, Result};
use tokio::time::sleep;
use ulid::Ulid;

/// How often the delivery scan runs. Delivery therefore has up to ~30s of
/// jitter past the requested instant (UI copy says "around" the time).
const DELIVERY_TICK: Duration = Duration::from_secs(30);

/// Rows more than this far past their instant are marked Failed instead of
/// fired — delivering a message hours late (after a crond outage) without
/// its temporal context does more harm than dropping it loudly.
const DELIVERY_GRACE_MS: i64 = 5 * 60 * 1000;

/// Finished (Sent / Failed / crash-stuck Sending) rows are retained a day
/// for debugging, then swept.
const RETENTION_MS: i64 = 24 * 60 * 60 * 1000;

/// Failure reason for a scheduled DM refused by the anti-spam pause.
const DM_PAUSED_REASON: &str =
    "your direct messages to people who haven't written back to you are paused pending review";

/// Failure reason for a row whose channel (or a thread's parent) was
/// protected after it was scheduled.
const CHANNEL_PROTECTED_REASON: &str = "the channel is now end-to-end encrypted";

/// Failure reason for a row to a voice channel without a text chat. Delta
/// refuses to schedule one.
const NO_TEXT_REASON: &str = "the channel has no text chat";

/// Failure reason for a row that carries the files of a protected channel
/// (`blob_ids`). Delta refuses to schedule one.
const BLOB_IDS_REASON: &str = "a scheduled message cannot carry encrypted channel files";

/// Failure reason for a row whose conversation only takes end-to-end
/// encrypted messages since it was scheduled (the author's or the DM peer's
/// setting was turned on).
const ENCRYPTION_REQUIRED_REASON: &str =
    "this conversation now only takes end-to-end encrypted messages";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Scheduled-message delivery.
///
/// Each tick claims due rows atomically (`Pending` → `Sending`, so a second
/// crond instance can never double-send), re-runs the full permission
/// calculus as of NOW, and sends through `Message::create_from_api` so
/// validation, mention scrubbing, push fan-out and the `Message` event all
/// happen exactly as for a live send. Any error on a claimed row is
/// permanent: the row is marked Failed (never re-queued) and the author is
/// told why on their private topic.
pub async fn task(db: Database, amqp: AMQP) -> Result<()> {
    loop {
        let now = now_ms();
        let features = revolt_config::config().await.features;
        let antispam = features.antispam;
        let e2ee = features.e2ee;

        match db.fetch_due_scheduled_messages(now).await {
            Ok(due) => {
                for row in due {
                    // Claim first — losing the claim means another instance
                    // (or a previous tick) already owns the row.
                    match db.claim_scheduled_message(&row.id).await {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(err) => {
                            revolt_config::capture_error(&err);
                            continue;
                        }
                    }

                    settle(&db, Some(&amqp), &row, now, &antispam, &e2ee).await;
                }
            }
            Err(err) => {
                revolt_config::capture_error(&err);
            }
        }

        // Bounded storage for finished rows. Rows stuck in `Sending` by a
        // daemon crash still hold attachments claimed against the row id
        // (never retargeted), so release those into the deletion sweep;
        // `Sent`/`Failed` rows already released theirs at delivery/failure.
        match db
            .delete_finished_scheduled_messages_before(now - RETENTION_MS)
            .await
        {
            Ok(removed) => {
                for row in removed {
                    if matches!(row.status, ScheduledMessageStatus::Sending) {
                        if let Some(attachments) = &row.data.attachments {
                            if !attachments.is_empty() {
                                db.mark_attachments_as_deleted(attachments).await.ok();
                            }
                        }
                    }
                }
            }
            Err(err) => {
                revolt_config::capture_error(&err);
            }
        }

        sleep(DELIVERY_TICK).await
    }
}

/// Deliver one claimed row, or mark it permanently failed. `amqp` is only
/// `None` in tests, which then skip the author ack.
async fn settle(
    db: &Database,
    amqp: Option<&AMQP>,
    row: &ScheduledMessage,
    now: i64,
    cfg: &AntispamFeatures,
    e2ee: &E2EEFeatures,
) {
    if row.scheduled_at < now - DELIVERY_GRACE_MS {
        fail(db, row, "missed its delivery window").await;
        return;
    }

    if let Err(reason) = deliver(db, amqp, row, cfg, e2ee).await {
        fail(db, row, &reason).await;
    } else if let Err(err) = db.mark_scheduled_message_sent(&row.id).await {
        // The message IS delivered; a failed mark leaves the
        // row Sending, which the retention sweep collects.
        revolt_config::capture_error(&err);
    }
}

/// Mark a claimed row permanently failed, release its claimed attachments
/// into the deletion sweep, and tell the author why.
async fn fail(db: &Database, row: &ScheduledMessage, reason: &str) {
    if let Err(err) = db.mark_scheduled_message_failed(&row.id, reason).await {
        revolt_config::capture_error(&err);
    }

    if let Some(attachments) = &row.data.attachments {
        if !attachments.is_empty() {
            db.mark_attachments_as_deleted(attachments).await.ok();
        }
    }

    EventV1::ScheduledMessageFailed {
        id: row.id.clone(),
        channel: row.channel.clone(),
        reason: reason.to_string(),
    }
    .private(row.author.clone())
    .await;
}

/// Whether the author has already read everything in the channel.
///
/// A live send acks the channel for its author, but a scheduled delivery
/// happens while the author is absent: acking unconditionally would mark
/// messages other people sent in the meantime as read without the author
/// ever seeing them. So the delivery only keeps the author caught up if they
/// already were — their read pointer is at (or past) the newest message.
///
/// Reads the newest message itself rather than the channel's
/// `last_message_id`, which is written by a debounced worker and can lag. Any
/// error, a missing unread row or an unset pointer answers `false`: the
/// channel then stays unread, which is the safe direction.
async fn author_caught_up(db: &Database, user_id: &str, channel_id: &str) -> bool {
    let last_read = match db.fetch_unread(user_id, channel_id).await {
        Ok(Some(unread)) => unread.last_id,
        Ok(None) => None,
        Err(err) => {
            revolt_config::capture_error(&err);
            return false;
        }
    };

    let newest = match db
        .fetch_messages(MessageQuery {
            limit: Some(1),
            filter: MessageFilter {
                channel: Some(channel_id.to_string()),
                ..Default::default()
            },
            time_period: MessageTimePeriod::Absolute {
                before: None,
                after: None,
                sort: Some(v0::MessageSort::Latest),
            },
        })
        .await
    {
        Ok(messages) => messages.into_iter().next(),
        Err(err) => {
            revolt_config::capture_error(&err);
            return false;
        }
    };

    match newest {
        // Nothing to have missed.
        None => true,
        // Ids are ULIDs, so string order is creation order.
        Some(newest) => last_read.is_some_and(|last_read| last_read >= newest.id),
    }
}

/// Attempt delivery of one claimed row. Any `Err` is a PERMANENT failure
/// reason surfaced to the author — claimed rows are never re-queued.
async fn deliver(
    db: &Database,
    amqp: Option<&AMQP>,
    row: &ScheduledMessage,
    cfg: &AntispamFeatures,
    e2ee: &E2EEFeatures,
) -> std::result::Result<(), String> {
    // The channel may have been deleted since scheduling (the cascade
    // normally cancels rows; this is the backstop for wholesale server
    // deletion, which drops channels without running per-channel deletes).
    let channel = db
        .fetch_channel(&row.channel)
        .await
        .map_err(|_| "the channel no longer exists".to_string())?;

    let user: User = db
        .fetch_user(&row.author)
        .await
        .map_err(|_| "your account no longer exists".to_string())?;

    if user.flags.unwrap_or(0) != 0 {
        return Err("your account is suspended or deactivated".to_string());
    }

    // Author must still be part of the conversation.
    match &channel {
        Channel::TextChannel { server, .. }
        | Channel::Thread { server, .. }
        | Channel::Forum { server, .. } => {
            db.fetch_member(server, &user.id)
                .await
                .map_err(|_| "you are no longer a member of the server".to_string())?;
        }
        Channel::DirectMessage { recipients, .. } | Channel::Group { recipients, .. } => {
            if !recipients.contains(&user.id) {
                return Err("you are no longer part of the conversation".to_string());
            }
        }
        Channel::SavedMessages { user: owner, .. } => {
            if owner != &user.id {
                return Err("you are no longer part of the conversation".to_string());
            }
        }
    }

    // Full permission re-check as of now — scheduling never outlives a
    // revoked permission. Threads inherit the parent channel's overrides.
    let permission_channel = channel
        .permission_target(db)
        .await
        .map_err(|_| "the channel no longer exists".to_string())?
        .into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;

    if !permissions.has_channel_permission(ChannelPermission::SendMessage) {
        return Err("you no longer have permission to send messages here".to_string());
    }

    // A scheduled payload is plaintext, so a channel protected since the row
    // was scheduled (or a thread whose parent was) refuses it. Delta refuses
    // scheduling into one; this covers rows queued before the protect.
    // After the membership and SendMessage re-checks, so an author who left
    // or can no longer see the channel gets the same reason as for any
    // other channel and learns nothing about protection (decision 18 (W2)).
    // Before any attachment hand-over, embed work or insert: the database
    // floor also refuses the insert, but only after the attachments were
    // repointed at a message that is never written, and it reads only the
    // thread, never its parent.
    if channel.is_protected() || permission_channel.is_protected() {
        log::info!(
            "Dropped scheduled message {} to {}: the channel is protected",
            row.id,
            row.channel
        );
        return Err(CHANNEL_PROTECTED_REASON.to_string());
    }

    // A voice channel without a text chat takes no message. Delta refuses to
    // schedule one; placed here for the same reasons as the check above
    if permission_channel.refuse_no_text().is_err() {
        log::info!(
            "Dropped scheduled message {} to {}: the channel has no text chat",
            row.id,
            row.channel
        );
        return Err(NO_TEXT_REASON.to_string());
    }

    // `blob_ids` (S3) belongs to a live encrypted send in a protected
    // channel, never to a stored plaintext row. Delta refuses to schedule
    // one; this covers a row that reached the store some other way. Placed
    // like the protected check: before any attachment hand-over or insert.
    // The database floor refuses the insert too, but only after the
    // attachments were repointed at a message that is never written.
    if row.data.blob_ids.is_some() {
        log::info!(
            "Dropped scheduled message {} to {}: it carries blob_ids",
            row.id,
            row.channel
        );
        return Err(BLOB_IDS_REASON.to_string());
    }

    // The same holds for a direct message or group that only takes
    // encrypted messages: the author's or the DM peer's setting can be
    // turned on after the row was scheduled, so it is checked again as of
    // now, against the freshly fetched author. Placed like the protected
    // check and before the anti-spam check, the attachment hand-over and
    // the insert. A refused row fails like any other and is never retried;
    // `fail` releases the attachments claimed against it, and the embed
    // media (claimed only on delivery) is released here.
    if let Err(error) = e2ee_only::plain_write_allowed(db, e2ee, &user, &channel, None, None).await
    {
        if matches!(error.error_type, ErrorType::EncryptionRequired { .. }) {
            log::info!(
                "Dropped scheduled message {} to {}: encryption required",
                row.id,
                row.channel
            );
            let media: Vec<String> = row
                .data
                .embeds
                .iter()
                .flatten()
                .filter_map(|embed| embed.media.clone())
                .collect();
            e2ee_only::release_refused_attachments(db, &user.id, &media).await;
            return Err(ENCRYPTION_REQUIRED_REASON.to_string());
        }

        return Err(format!(
            "the message could not be sent ({:?})",
            error.error_type
        ));
    }

    // Archived or locked threads reject scheduled sends exactly like live
    // ones (same rule as delta's ensure_thread_writable).
    if let Channel::Thread {
        archived, locked, ..
    } = &channel
    {
        if (*archived || *locked)
            && !permissions.has_channel_permission(ChannelPermission::ManageChannel)
        {
            return Err("the thread is archived or locked".to_string());
        }
    }

    if let Some(masq) = &row.data.masquerade {
        if !permissions.has_channel_permission(ChannelPermission::Masquerade) {
            return Err("you no longer have permission to masquerade".to_string());
        }
        if masq.colour.is_some()
            && !permissions.has_channel_permission(ChannelPermission::ManageRole)
        {
            return Err("you no longer have permission to masquerade with a colour".to_string());
        }
    }

    if row.data.embeds.as_ref().is_some_and(|v| !v.is_empty())
        && !permissions.has_channel_permission(ChannelPermission::SendEmbeds)
    {
        return Err("you no longer have permission to send embeds".to_string());
    }

    if row.data.attachments.as_ref().is_some_and(|v| !v.is_empty())
        && !permissions.has_channel_permission(ChannelPermission::UploadFiles)
    {
        return Err("you no longer have permission to upload files".to_string());
    }

    // The DM peer, if this is a DM. Only DirectMessage channels take part in
    // the anti-spam guard (never groups, saved messages or server channels).
    let dm_peer = if let Channel::DirectMessage { recipients, .. } = &channel {
        recipients.iter().find(|id| *id != &user.id).cloned()
    } else {
        None
    };

    // Same anti-spam pause as a live send, re-checked as of now against the
    // freshly fetched author (the pause may have landed after scheduling).
    // Checked before any side effect (the attachment hand-over below): a
    // refused row is dropped like any other failure, never retried.
    if let Some(peer) = &dm_peer {
        if let Err(error) = antispam::dm_send_allowed(db, cfg, &user, &row.channel, peer).await {
            if matches!(error.error_type, ErrorType::DirectMessagesPaused) {
                log::info!(
                    "Dropped scheduled message {} from {} to {}: direct messages paused",
                    row.id,
                    user.id,
                    row.channel
                );
                return Err(DM_PAUSED_REASON.to_string());
            }

            return Err(format!(
                "the message could not be sent ({:?})",
                error.error_type
            ));
        }
    }

    // Same TRUST-0 rule as a live send: brand-new users don't get mentions
    // in discoverable servers.
    let allow_mentions = if let Some(server) = query.server_ref() {
        if server.discoverable {
            Ulid::from_string(&user.id)
                .ok()
                .and_then(|ulid| ulid.datetime().elapsed().ok())
                .is_some_and(|age| age >= Duration::from_secs(12 * 60 * 60))
        } else {
            true
        }
    } else {
        true
    };

    // Resolve the attachments claimed at schedule time and repoint them at
    // the real message id. `create_from_api`'s own claim path only matches
    // UNCLAIMED files, so these are handed over pre-resolved instead.
    let message_id = Ulid::new().to_string();
    let mut resolved: Vec<File> = Vec::new();
    for attachment_id in row.data.attachments.as_deref().unwrap_or_default() {
        let mut file = db
            .fetch_attachment("attachments", attachment_id)
            .await
            .map_err(|_| "an attachment no longer exists".to_string())?;

        let owned_by_row = file.used_for.as_ref().is_some_and(|used_for| {
            used_for.id == row.id && used_for.object_type == FileUsedForType::Message
        });
        if !owned_by_row || file.deleted.is_some_and(|deleted| deleted) {
            return Err("an attachment is no longer available".to_string());
        }

        db.retarget_attachment(attachment_id, &message_id)
            .await
            .map_err(|_| "an attachment could not be attached".to_string())?;

        if let Some(used_for) = &mut file.used_for {
            used_for.id = message_id.clone();
        }
        resolved.push(file);
    }

    // Build author objects for the event fan-out, exactly like a live send.
    let author: v0::User = user.clone().into(db, Some(&user)).await;

    query.are_we_a_member().await;

    let model_user = user
        .clone()
        .into_known_static(revolt_presence::is_online(&user.id).await)
        .await;

    let model_member: Option<v0::Member> = query
        .member_ref()
        .as_ref()
        .map(|member| member.clone().into_owned().into());

    let generate_embeds = permissions.has_channel_permission(ChannelPermission::SendEmbeds);

    // Capture the thread's identity before `channel` is consumed by the
    // send, for the auto-join below.
    let thread_info = if let Channel::Thread { server, .. } = &channel {
        Some((channel.id().to_string(), server.clone()))
    } else {
        None
    };

    // Only move the author's read pointer if they were already caught up;
    // see `author_caught_up`.
    let ack_author = author_caught_up(db, &user.id, &row.channel).await;

    // The stored payload's nonce was already consumed at schedule time and
    // stripped; the row id doubles as the delivery nonce so clients can
    // correlate the arriving message with their pending entry.
    let message = Message::create_from_api_with_id(
        db,
        amqp,
        channel,
        row.data.clone(),
        v0::MessageAuthor::User(&author),
        Some(model_user),
        model_member,
        user.limits().await,
        IdempotencyKey::unchecked_from_string(row.id.clone()),
        generate_embeds,
        allow_mentions,
        Some(message_id),
        Some(resolved),
        ack_author,
    )
    .await
    .map_err(|error| format!("the message could not be sent ({:?})", error.error_type))?;

    // Sending in a thread joins you to it, exactly like a live send
    // (Discord parity). Best-effort: the message IS delivered by now.
    if let Some((thread_id, server_id)) = thread_info {
        match db.join_thread_if_absent(&thread_id, &user.id).await {
            Ok(true) => {
                EventV1::ThreadMemberJoin {
                    id: thread_id,
                    user: user.id.clone(),
                }
                .p(server_id)
                .await;
            }
            Ok(false) => {}
            Err(err) => {
                revolt_config::capture_error(&err);
            }
        }
    }

    // Feed the copy-paste DM detector with the stored message, like a live
    // send. Awaited here (crond is off any request path); it never fails and
    // logs its own errors. Scheduled payloads are always server-readable
    // plaintext, never an E2EE envelope.
    if let Some(peer) = dm_peer {
        antispam::observe_dm_message(db, cfg, &user, &row.channel, &peer, &message).await;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        DatabaseInfo, DmGuard, Member, MemberCompositeKey, MessageFilter, MessageQuery,
        MessageTimePeriod, Metadata, PartialChannel, PartialUser, Relationship, RelationshipStatus,
        Server,
    };

    fn make_user(username: &str, relations: Option<Vec<Relationship>>) -> User {
        User {
            id: Ulid::new().to_string(),
            username: username.to_string(),
            discriminator: "0001".to_string(),
            relations,
            // `deliver` re-fetches the author and rejects any non-zero flags.
            flags: None,
            ..Default::default()
        }
    }

    // `insert_user` / `insert_channel` are disallowed in favor of
    // `Object::create()`, but this test needs bare rows and nothing else (the
    // same exemption as `discord_import/worker.rs`).
    #[allow(clippy::disallowed_methods)]
    async fn insert_fixtures(db: &Database, users: &[&User], dm: &Channel) {
        for user in users {
            db.insert_user(user).await.unwrap();
        }
        db.insert_channel(dm).await.unwrap();
    }

    /// A claimed row. Content carries no URL, so the embed worker never calls
    /// January.
    fn claimed_row(author: &User, channel: &str) -> ScheduledMessage {
        ScheduledMessage {
            id: Ulid::new().to_string(),
            author: author.id.clone(),
            channel: channel.to_string(),
            server: None,
            scheduled_at: now_ms(),
            data: v0::DataMessageSend {
                nonce: None,
                content: Some("scheduled side-effect witness".to_string()),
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
            status: ScheduledMessageStatus::Sending,
            failure_reason: None,
        }
    }

    /// `deliver` mints the message id internally; the row id is stamped on
    /// the delivered message as its nonce.
    async fn find_delivered(db: &Database, row: &ScheduledMessage) -> Option<Message> {
        db.fetch_messages(MessageQuery {
            limit: Some(50),
            filter: MessageFilter {
                channel: Some(row.channel.clone()),
                ..Default::default()
            },
            time_period: MessageTimePeriod::Absolute {
                before: None,
                after: None,
                sort: None,
            },
        })
        .await
        .expect("fetch_messages")
        .into_iter()
        .find(|message| message.nonce.as_deref() == Some(row.id.as_str()))
    }

    async fn delivered_id(db: &Database, row: &ScheduledMessage) -> String {
        find_delivered(db, row)
            .await
            .expect("no delivered message carries the row id as its nonce")
            .id
    }

    /// One runtime shared by the anti-spam delivery tests: the Redis pool
    /// behind event publishing is a process static, so its connections must
    /// not outlive the runtime that opened them.
    fn rt() -> &'static tokio::runtime::Runtime {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        })
    }

    fn detector_on() -> AntispamFeatures {
        AntispamFeatures {
            dm_dupe_enabled: true,
            ..Default::default()
        }
    }

    /// An author, a peer and their DM. The two also share a group, so the
    /// DM permission check passes without friendship (as a mutual server
    /// would) and only the anti-spam gate can refuse the delivery.
    async fn dm_fixture(db: &Database, friends: bool) -> (User, Channel) {
        let peer = make_user("antispam-peer", None);
        let author = make_user(
            "antispam-author",
            friends.then(|| {
                vec![Relationship {
                    id: peer.id.clone(),
                    status: RelationshipStatus::Friend,
                    note: None,
                }]
            }),
        );
        let dm = Channel::DirectMessage {
            id: Ulid::new().to_string(),
            active: true,
            recipients: vec![author.id.clone(), peer.id.clone()],
            last_message_id: None,
        };
        insert_fixtures(db, &[&author, &peer], &dm).await;

        Channel::create_group(
            db,
            v0::DataCreateGroup {
                name: "mutual".to_string(),
                users: [peer.id.clone()].into_iter().collect(),
                ..Default::default()
            },
            author.id.clone(),
        )
        .await
        .expect("create_group");

        (author, dm)
    }

    /// Pause the author's DMs to strangers, as the detector would.
    async fn pause(db: &Database, author: &User) {
        let now = Timestamp::now_utc();
        let claimed = db
            .claim_dm_guard(
                &author.id,
                &DmGuard {
                    report_id: Ulid::new().to_string(),
                    flagged_at: now,
                    paused: true,
                    cleared_at: None,
                    recipients: 3,
                    fingerprint: "test".to_string(),
                },
                now,
            )
            .await
            .expect("claim_dm_guard");
        assert!(claimed, "the fixture author already had a guard");
    }

    /// Store a due row, claim it and settle it exactly as the task loop
    /// does, and return the row as stored afterwards.
    async fn schedule_and_settle(
        db: &Database,
        author: &User,
        channel: &str,
        cfg: &AntispamFeatures,
    ) -> ScheduledMessage {
        let mut row = claimed_row(author, channel);
        row.status = ScheduledMessageStatus::Pending;
        db.insert_scheduled_message(&row)
            .await
            .expect("insert_scheduled_message");
        assert!(db
            .claim_scheduled_message(&row.id)
            .await
            .expect("claim_scheduled_message"));

        settle(db, None, &row, now_ms(), cfg, &E2EEFeatures::default()).await;

        db.fetch_scheduled_message(&row.id)
            .await
            .expect("fetch_scheduled_message")
    }

    #[test]
    fn paused_author_scheduled_dm_to_silent_stranger_is_dropped() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, false).await;
            pause(&db, &author).await;

            let row = schedule_and_settle(&db, &author, dm.id(), &detector_on()).await;

            assert!(
                matches!(row.status, ScheduledMessageStatus::Failed),
                "a refused row must be marked Failed, never left to retry"
            );
            assert_eq!(row.failure_reason.as_deref(), Some(DM_PAUSED_REASON));
            assert!(
                find_delivered(&db, &row).await.is_none(),
                "the paused author's scheduled DM reached a stranger"
            );
        });
    }

    #[test]
    fn paused_author_scheduled_dm_to_friend_is_delivered() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, true).await;
            pause(&db, &author).await;

            let row = schedule_and_settle(&db, &author, dm.id(), &detector_on()).await;

            assert!(
                matches!(row.status, ScheduledMessageStatus::Sent),
                "row ended {:?}: {:?}",
                row.status,
                row.failure_reason
            );
            assert!(find_delivered(&db, &row).await.is_some());
        });
    }

    /// Also the in-test control for the drop above: the same stranger
    /// fixture delivers once the detector is switched off.
    #[test]
    fn paused_author_scheduled_dm_is_delivered_when_detector_disabled() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, false).await;
            pause(&db, &author).await;

            let row =
                schedule_and_settle(&db, &author, dm.id(), &AntispamFeatures::default()).await;

            assert!(
                matches!(row.status, ScheduledMessageStatus::Sent),
                "row ended {:?}: {:?}",
                row.status,
                row.failure_reason
            );
            assert!(find_delivered(&db, &row).await.is_some());
        });
    }

    /// A server owned by its author (so every permission holds and only the
    /// protected check can refuse), the author's member row, and an ordinary
    /// text channel in it. `thread` adds a thread under that channel and
    /// returns it as the target instead.
    #[allow(clippy::disallowed_methods)]
    async fn server_fixture(db: &Database, thread: bool) -> (User, Channel, Channel) {
        let author = make_user("protected-author", None);
        db.insert_user(&author).await.unwrap();

        let (server, _) = Server::create(
            db,
            v0::DataCreateServer {
                name: "protected".to_string(),
                ..Default::default()
            },
            &author,
            false,
        )
        .await
        .expect("Server::create");
        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: server.id.clone(),
                user: author.id.clone(),
            },
            ..Default::default()
        })
        .await
        .expect("insert_or_merge_member");

        let parent = Channel::TextChannel {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            name: "text".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: Default::default(),
            nsfw: false,
            spoiler: false,
            voice: None,
            slowmode: None,
            announcement: None,
            protected: false,
            protected_history: None,
            no_text: false,
        };
        db.insert_channel(&parent).await.unwrap();

        let target = if thread {
            let thread = Channel::Thread {
                id: Ulid::new().to_string(),
                server: server.id.clone(),
                parent_channel: parent.id().to_string(),
                name: "thread".to_string(),
                creator: author.id.clone(),
                origin_message_id: None,
                last_message_id: None,
                archived: false,
                archived_timestamp: None,
                auto_archive_minutes: Channel::default_auto_archive_minutes(),
                locked: false,
                applied_tags: vec![],
            };
            db.insert_channel(&thread).await.unwrap();
            thread
        } else {
            parent.clone()
        };

        (author, parent, target)
    }

    /// Store a pending row for `target` carrying one attachment claimed
    /// against the row id, as delta's schedule route leaves it. Returns the
    /// row and the attachment id.
    async fn schedule_with_attachment(
        db: &Database,
        author: &User,
        target: &Channel,
    ) -> (ScheduledMessage, String) {
        schedule_with_attachment_and(db, author, target, |_| {}).await
    }

    /// `schedule_with_attachment`, with `edit` applied to the row before it
    /// is stored
    async fn schedule_with_attachment_and(
        db: &Database,
        author: &User,
        target: &Channel,
        edit: impl FnOnce(&mut ScheduledMessage),
    ) -> (ScheduledMessage, String) {
        let mut row = claimed_row(author, target.id());
        row.status = ScheduledMessageStatus::Pending;
        row.server = target.server().map(str::to_string);

        let attachment = Ulid::new().to_string();
        db.insert_attachment(&File {
            id: attachment.clone(),
            tag: "attachments".to_string(),
            filename: "witness.txt".to_string(),
            hash: None,
            uploaded_at: None,
            uploader_id: None,
            used_for: None,
            deleted: None,
            reported: None,
            metadata: Metadata::File,
            content_type: "text/plain".to_string(),
            size: 1,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        })
        .await
        .expect("insert_attachment");
        File::use_attachment(db, &attachment, &row.id, &author.id)
            .await
            .expect("use_attachment");
        row.data.attachments = Some(vec![attachment.clone()]);
        edit(&mut row);

        db.insert_scheduled_message(&row)
            .await
            .expect("insert_scheduled_message");
        (row, attachment)
    }

    /// Protect `channel` after the fact, as the protect route's final write
    /// does (the route's own preconditions are not under test here).
    async fn protect(db: &Database, channel: &Channel) {
        db.update_channel(
            channel.id(),
            &PartialChannel {
                protected: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("update_channel");
        assert!(db.fetch_channel(channel.id()).await.unwrap().is_protected());
    }

    /// Claim and settle a stored row exactly as the task loop does, and
    /// return the row as stored afterwards.
    async fn claim_and_settle(db: &Database, row: &ScheduledMessage) -> ScheduledMessage {
        claim_and_settle_with(db, row, &E2EEFeatures::default()).await
    }

    /// `claim_and_settle` with the given encrypted-only switches
    async fn claim_and_settle_with(
        db: &Database,
        row: &ScheduledMessage,
        e2ee: &E2EEFeatures,
    ) -> ScheduledMessage {
        assert!(db
            .claim_scheduled_message(&row.id)
            .await
            .expect("claim_scheduled_message"));

        settle(db, None, row, now_ms(), &AntispamFeatures::default(), e2ee).await;

        db.fetch_scheduled_message(&row.id)
            .await
            .expect("fetch_scheduled_message")
    }

    /// A refused row: Failed with the protected reason, nothing stored in
    /// the channel, and the attachment still claimed by the ROW (never
    /// handed over to a message id) and released into the deletion sweep.
    ///
    /// The reason and the claim are what tell this refusal apart from the
    /// database floor's: without the early check the attachment is
    /// repointed first and the row fails with the send's error instead.
    async fn assert_refused_as_protected(
        db: &Database,
        settled: &ScheduledMessage,
        attachment: &str,
    ) {
        assert_refused_early(db, settled, attachment, CHANNEL_PROTECTED_REASON).await;
    }

    /// `assert_refused_as_protected` for any refusal that answers with
    /// `reason` before the attachment hand-over
    async fn assert_refused_early(
        db: &Database,
        settled: &ScheduledMessage,
        attachment: &str,
        reason: &str,
    ) {
        assert!(
            matches!(settled.status, ScheduledMessageStatus::Failed),
            "row ended {:?}: {:?}",
            settled.status,
            settled.failure_reason
        );
        assert_eq!(settled.failure_reason.as_deref(), Some(reason));
        assert!(
            find_delivered(db, settled).await.is_none(),
            "a refused scheduled message was delivered"
        );
        let stored = db
            .fetch_messages(MessageQuery {
                limit: Some(50),
                filter: MessageFilter {
                    channel: Some(settled.channel.clone()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("fetch_messages");
        assert!(stored.is_empty(), "messages were written: {stored:?}");

        let file = db
            .fetch_attachment("attachments", attachment)
            .await
            .expect("fetch_attachment");
        assert_eq!(
            file.used_for.as_ref().map(|used_for| used_for.id.as_str()),
            Some(settled.id.as_str()),
            "the attachment was handed over before the refusal"
        );
        assert_eq!(file.deleted, Some(true), "the attachment was not released");
    }

    /// Named control for B30: with the protected check removed, the row
    /// fails on the send instead (another reason) after its attachment was
    /// repointed at the minted message id.
    #[test]
    fn scheduled_row_for_a_channel_protected_after_scheduling_fails_closed() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, parent, target) = server_fixture(&db, false).await;
            let (row, attachment) = schedule_with_attachment(&db, &author, &target).await;
            protect(&db, &parent).await;

            let settled = claim_and_settle(&db, &row).await;

            assert_refused_as_protected(&db, &settled, &attachment).await;
        });
    }

    /// A row to a voice channel without a text chat, or to a thread under
    /// one, is dropped before its attachment is handed over. Control: with the
    /// check removed the row fails on the send instead, with another reason.
    #[test]
    fn scheduled_row_for_a_channel_without_a_text_chat_fails_closed() {
        rt().block_on(async {
            for thread in [false, true] {
                let db = Database::Reference(Default::default());
                let (author, parent, target) = server_fixture(&db, thread).await;
                let (row, attachment) = schedule_with_attachment(&db, &author, &target).await;
                let Database::Reference(reference) = &db else {
                    unreachable!("made above")
                };
                match reference.channels.lock().await.get_mut(parent.id()) {
                    Some(Channel::TextChannel { no_text, .. }) => *no_text = true,
                    other => panic!("a text channel expected: {other:?}"),
                }

                let settled = claim_and_settle(&db, &row).await;

                assert_refused_early(&db, &settled, &attachment, NO_TEXT_REASON).await;
            }
        });
    }

    /// A thread is never itself protected, so its parent decides. Without
    /// the check nothing else refuses this one: the database floor reads
    /// only the thread.
    #[test]
    fn scheduled_row_for_a_thread_under_a_protected_parent_fails_closed() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, parent, target) = server_fixture(&db, true).await;
            assert!(matches!(target, Channel::Thread { .. }));
            let (row, attachment) = schedule_with_attachment(&db, &author, &target).await;
            protect(&db, &parent).await;

            let settled = claim_and_settle(&db, &row).await;

            assert_refused_as_protected(&db, &settled, &attachment).await;
        });
    }

    /// An author removed from the server gets today's membership reason for
    /// a protected channel too, never the protected one: the check sits
    /// below the membership re-check (decision 18 (W2)). Placement control:
    /// the protected check moved above the membership re-check.
    #[test]
    fn removed_author_row_for_a_protected_channel_fails_as_a_non_member() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, parent, target) = server_fixture(&db, false).await;
            let (row, attachment) = schedule_with_attachment(&db, &author, &target).await;
            protect(&db, &parent).await;
            db.force_delete_member(&MemberCompositeKey {
                server: parent.server().expect("server channel").to_string(),
                user: author.id.clone(),
            })
            .await
            .expect("force_delete_member");

            let settled = claim_and_settle(&db, &row).await;

            assert!(
                matches!(settled.status, ScheduledMessageStatus::Failed),
                "row ended {:?}: {:?}",
                settled.status,
                settled.failure_reason
            );
            assert_eq!(
                settled.failure_reason.as_deref(),
                Some("you are no longer a member of the server")
            );
            assert!(find_delivered(&db, &settled).await.is_none());
            let file = db
                .fetch_attachment("attachments", &attachment)
                .await
                .expect("fetch_attachment");
            assert_eq!(
                file.used_for.as_ref().map(|used_for| used_for.id.as_str()),
                Some(settled.id.as_str())
            );
            assert_eq!(file.deleted, Some(true));
        });
    }

    /// The fixture above, never protected: the row is delivered and its
    /// attachment handed over to the delivered message, so the refusals
    /// above are the protect's doing and not the fixture's.
    #[test]
    fn scheduled_row_for_an_ordinary_server_channel_delivers() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            for thread in [false, true] {
                let (author, _, target) = server_fixture(&db, thread).await;
                let (row, attachment) = schedule_with_attachment(&db, &author, &target).await;

                let settled = claim_and_settle(&db, &row).await;

                assert!(
                    matches!(settled.status, ScheduledMessageStatus::Sent),
                    "thread {thread}: row ended {:?}: {:?}",
                    settled.status,
                    settled.failure_reason
                );
                let message = delivered_id(&db, &settled).await;
                let file = db
                    .fetch_attachment("attachments", &attachment)
                    .await
                    .expect("fetch_attachment");
                assert_eq!(
                    file.used_for.map(|used_for| used_for.id),
                    Some(message),
                    "thread {thread}"
                );
                assert_ne!(file.deleted, Some(true), "thread {thread}");
            }
        });
    }

    /// A stored row carrying `blob_ids` is never delivered, to an ordinary
    /// channel or to a thread: Failed with its own reason, before the
    /// attachment hand-over. Control: with the check removed the row fails
    /// on the send instead (another reason) after its attachment was
    /// repointed at the minted message id.
    #[test]
    fn scheduled_row_carrying_blob_ids_is_not_delivered() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            for thread in [false, true] {
                let (author, _, target) = server_fixture(&db, thread).await;
                let (row, attachment) =
                    schedule_with_attachment_and(&db, &author, &target, |row| {
                        row.data.blob_ids = Some(vec![Ulid::new().to_string()]);
                    })
                    .await;

                let settled = claim_and_settle(&db, &row).await;

                assert_refused_early(&db, &settled, &attachment, BLOB_IDS_REASON).await;
            }
        });
    }

    /// On a protected channel the protected reason still answers first
    #[test]
    fn scheduled_row_carrying_blob_ids_for_a_protected_channel_fails_as_protected() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, parent, target) = server_fixture(&db, false).await;
            let (row, attachment) = schedule_with_attachment_and(&db, &author, &target, |row| {
                row.data.blob_ids = Some(vec![Ulid::new().to_string()]);
            })
            .await;
            protect(&db, &parent).await;

            let settled = claim_and_settle(&db, &row).await;

            assert_refused_as_protected(&db, &settled, &attachment).await;
        });
    }

    /// Turn the Encrypted-only setting on for `user_id` after the row was
    /// scheduled, writing the stored field directly
    async fn set_e2ee_only(db: &Database, user_id: &str) {
        db.update_user(
            user_id,
            &PartialUser {
                e2ee_only: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("update_user");
        assert!(db.fetch_user(user_id).await.expect("fetch_user").e2ee_only);
    }

    /// The other account in `dm_fixture`'s DM
    fn dm_peer_id(dm: &Channel, author: &User) -> String {
        match dm {
            Channel::DirectMessage { recipients, .. } => recipients
                .iter()
                .find(|id| *id != &author.id)
                .cloned()
                .expect("a DM peer"),
            _ => panic!("fixture channel is not a DM"),
        }
    }

    /// An author and a group they own with one other member, marked
    /// encrypted-only. Stored directly: how a group comes to be marked is
    /// not under test here.
    #[allow(clippy::disallowed_methods)]
    async fn marked_group_fixture(db: &Database) -> (User, Channel) {
        let author = make_user("e2ee-author", None);
        let member = make_user("e2ee-member", None);
        let group = Channel::Group {
            id: Ulid::new().to_string(),
            name: "encrypted".to_string(),
            owner: author.id.clone(),
            description: None,
            recipients: vec![author.id.clone(), member.id.clone()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: true,
        };
        insert_fixtures(db, &[&author, &member], &group).await;
        (author, group)
    }

    /// A row refused because the conversation requires encryption: Failed
    /// with that reason and never claimable again (no retry), no message
    /// delivered, and the attachment still claimed by the ROW (never handed
    /// over) and released into the deletion sweep
    async fn assert_refused_as_encryption_required(
        db: &Database,
        settled: &ScheduledMessage,
        attachment: &str,
        case: &str,
    ) {
        assert!(
            matches!(settled.status, ScheduledMessageStatus::Failed),
            "{case}: row ended {:?}: {:?}",
            settled.status,
            settled.failure_reason
        );
        assert_eq!(
            settled.failure_reason.as_deref(),
            Some(ENCRYPTION_REQUIRED_REASON),
            "{case}"
        );
        assert!(
            !db.claim_scheduled_message(&settled.id)
                .await
                .expect("claim_scheduled_message"),
            "{case}: a failed row could be claimed again"
        );
        assert!(
            find_delivered(db, settled).await.is_none(),
            "{case}: a plain scheduled message was delivered"
        );

        let file = db
            .fetch_attachment("attachments", attachment)
            .await
            .expect("fetch_attachment");
        assert_eq!(
            file.used_for.as_ref().map(|used_for| used_for.id.as_str()),
            Some(settled.id.as_str()),
            "{case}: the attachment was handed over before the refusal"
        );
        assert_eq!(
            file.deleted,
            Some(true),
            "{case}: the attachment was not released"
        );
    }

    /// Rows scheduled before encryption became required fail at delivery,
    /// whichever side requires it: the author, the DM peer, or a marked
    /// group. The peer case is the one only this check refuses: the send
    /// funnel's own backstop looks at the author and the group mark only.
    #[test]
    fn scheduled_row_fails_closed_once_encryption_is_required() {
        rt().block_on(async {
            // The author turned the setting on after scheduling
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, true).await;
            let (row, attachment) = schedule_with_attachment(&db, &author, &dm).await;
            set_e2ee_only(&db, &author.id).await;
            let settled = claim_and_settle(&db, &row).await;
            assert_refused_as_encryption_required(&db, &settled, &attachment, "the author").await;

            // The DM peer turned it on
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, true).await;
            let (row, attachment) = schedule_with_attachment(&db, &author, &dm).await;
            set_e2ee_only(&db, &dm_peer_id(&dm, &author)).await;
            let settled = claim_and_settle(&db, &row).await;
            assert_refused_as_encryption_required(&db, &settled, &attachment, "the peer").await;

            // A marked group
            let db = Database::Reference(Default::default());
            let (author, group) = marked_group_fixture(&db).await;
            let (row, attachment) = schedule_with_attachment(&db, &author, &group).await;
            let settled = claim_and_settle(&db, &row).await;
            assert_refused_as_encryption_required(&db, &settled, &attachment, "a marked group")
                .await;
        });
    }

    /// Defence in depth for the peer case above: with crond's own check
    /// lifted (`only_enforced = false` passed to delivery only), the send
    /// funnel still reads the global switch and refuses the row for the
    /// encrypted-only peer. Nothing is delivered. (crond's tests cannot
    /// override the global config, so the fully lifted path is covered by
    /// the funnel's own model tests.)
    #[test]
    fn scheduled_row_to_an_encrypted_only_peer_is_still_refused_by_the_send_funnel() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, true).await;
            let (row, _attachment) = schedule_with_attachment(&db, &author, &dm).await;
            set_e2ee_only(&db, &dm_peer_id(&dm, &author)).await;

            let lifted = E2EEFeatures {
                only_enforced: false,
                ..Default::default()
            };
            let settled = claim_and_settle_with(&db, &row, &lifted).await;

            assert!(
                matches!(settled.status, ScheduledMessageStatus::Failed),
                "row ended {:?}: {:?}",
                settled.status,
                settled.failure_reason
            );
            let reason = settled.failure_reason.clone().unwrap_or_default();
            assert!(
                reason.contains("EncryptionRequired") && reason.contains("recipient"),
                "{reason}"
            );
        });
    }

    /// Control for the cases above: the same fixtures with no flag deliver
    #[test]
    fn scheduled_row_without_encryption_required_delivers() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, true).await;
            let (row, _) = schedule_with_attachment(&db, &author, &dm).await;
            let settled = claim_and_settle(&db, &row).await;
            assert!(
                matches!(settled.status, ScheduledMessageStatus::Sent),
                "row ended {:?}: {:?}",
                settled.status,
                settled.failure_reason
            );
            assert!(find_delivered(&db, &settled).await.is_some());
        });
    }

    async fn dm_active(db: &Database, id: &str) -> bool {
        match db.fetch_channel(id).await.expect("fetch dm") {
            Channel::DirectMessage { active, .. } => active,
            _ => panic!("fixture channel is not a DM"),
        }
    }

    async fn mentions(db: &Database, user: &str, channel: &str) -> Option<Vec<String>> {
        db.fetch_unread(user, channel)
            .await
            .expect("fetch_unread")
            .and_then(|unread| unread.mentions)
    }

    /// Scheduled delivery only QUEUES its last_message_id / mention+push
    /// side effects; they land only once `start_side_effect_workers` runs.
    ///
    /// Phase 1 is the in-test known-bad control (no workers: nothing lands),
    /// phase 2 starts the workers and requires every witness to land.
    /// Witnesses: the last_message_id worker flips a DM `active` false → true
    /// (the DM-reopen side effect, which fires only when the delivered id
    /// advances the pointer) and records the delivered id as the DM's
    /// `last_message_id`, and the ack worker records the recipient's mention
    /// of the delivered id.
    ///
    /// The queues are process statics, and other crond tests (the
    /// discord_import worker tests → `Member::create`) may enqueue into them.
    /// Run this test alone (name filter, `--ignored`). It asserts only on its
    /// own channel ids.
    ///
    /// The base config keeps `pushd.production = true`, so the ack worker
    /// publishes pushes to the `-prd` routing key. That is harmless only
    /// because this test must run against an isolated RabbitMQ with no pushd
    /// consumer: nothing declares the `revolt.notifications` exchange there
    /// (only pushd does), so the broker rejects the publish and closes the
    /// channel, and nothing is delivered. Never point it at a RabbitMQ that
    /// has a pushd consumer.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs isolated local Redis + RabbitMQ; TEST_DB=REFERENCE"]
    async fn scheduled_delivery_side_effects_drain_only_with_workers() {
        assert_eq!(
            std::env::var("TEST_DB").as_deref(),
            Ok("REFERENCE"),
            "refusing to run without TEST_DB=REFERENCE"
        );

        let db = DatabaseInfo::Reference.connect().await.expect("database");
        let amqp = AMQP::new_auto().await;

        let other = make_user("sched-other", None);
        let author = make_user(
            "sched-author",
            Some(vec![Relationship {
                id: other.id.clone(),
                status: RelationshipStatus::Friend,
                note: None,
            }]),
        );
        let dm = Channel::DirectMessage {
            id: Ulid::new().to_string(),
            active: false,
            recipients: vec![author.id.clone(), other.id.clone()],
            last_message_id: None,
        };
        insert_fixtures(&db, &[&author, &other], &dm).await;

        let group = Channel::create_group(
            &db,
            v0::DataCreateGroup {
                name: "scheduled".to_string(),
                users: [other.id.clone()].into_iter().collect(),
                ..Default::default()
            },
            author.id.clone(),
        )
        .await
        .expect("create_group");

        let dm_row = claimed_row(&author, dm.id());
        let group_row = claimed_row(&author, group.id());
        for row in [&dm_row, &group_row] {
            deliver(
                &db,
                Some(&amqp),
                row,
                &AntispamFeatures::default(),
                &E2EEFeatures::default(),
            )
            .await
            .unwrap_or_else(|reason| panic!("deliver failed: {reason}"));
        }
        let dm_message = delivered_id(&db, &dm_row).await;
        let group_message = delivered_id(&db, &group_row).await;

        // Phase 1: no workers, so nothing drains.
        sleep(Duration::from_secs(8)).await;
        assert!(!dm_active(&db, dm.id()).await, "DM went active without workers");
        assert_eq!(db.fetch_unread(&other.id, dm.id()).await.unwrap(), None);
        assert_eq!(db.fetch_unread(&other.id, group.id()).await.unwrap(), None);

        // Phase 2: start the workers. A worker commits once more than 5 s
        // have passed since it picked the task up (checked on a 1 s loop, so
        // ~6 s); the poll below is bounded by this test's own 30 s deadline.
        crate::start_side_effect_workers(&db, &amqp);

        let dm_expected = Some(vec![dm_message]);
        let group_expected = Some(vec![group_message]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if dm_active(&db, dm.id()).await
                && mentions(&db, &other.id, dm.id()).await == dm_expected
                && mentions(&db, &other.id, group.id()).await == group_expected
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(250)).await;
        }

        assert!(dm_active(&db, dm.id()).await, "DM never went active");
        // The worker sets `active` and `last_message_id` in one write, so the
        // pointer has landed too; `dm_expected` holds exactly the delivered id.
        match db.fetch_channel(dm.id()).await.expect("fetch dm") {
            Channel::DirectMessage {
                last_message_id, ..
            } => assert_eq!(
                last_message_id.map(|id| vec![id]),
                dm_expected,
                "DM last_message_id is not the delivered id"
            ),
            _ => panic!("fixture channel is not a DM"),
        }
        assert_eq!(mentions(&db, &other.id, dm.id()).await, dm_expected);
        assert_eq!(mentions(&db, &other.id, group.id()).await, group_expected);
        // The author is never a recipient of their own message.
        assert_eq!(db.fetch_unread(&author.id, dm.id()).await.unwrap(), None);
        assert_eq!(db.fetch_unread(&author.id, group.id()).await.unwrap(), None);
    }
}

/// The encrypted mark on a direct message (passkey-first Part 2). Delivery
/// has no session, so while `[features.e2ee] dm_mark` is on a row for a
/// marked DM is refused like an encrypted-only one and dropped for good.
/// The switches are passed to `settle` directly.
#[cfg(test)]
mod passkey_first_dm_mark_tests {
    use super::*;
    use iso8601_timestamp::Timestamp;
    use revolt_database::{E2EEDmMark, PartialUser, Relationship, RelationshipStatus};

    /// A runtime that lives as long as the process, like `tests::rt`: the
    /// Redis pool behind event publishing is a process static
    fn rt() -> &'static tokio::runtime::Runtime {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        })
    }

    fn mark_on() -> E2EEFeatures {
        E2EEFeatures {
            dm_mark: true,
            ..Default::default()
        }
    }

    /// Two friends, the DM between them and a group they share (so only the
    /// encryption check can refuse the delivery), with a published device on
    /// the author's account (the stored flag). `marked` stores the DM's mark.
    #[allow(clippy::disallowed_methods)]
    async fn dm_fixture(db: &Database, marked: bool) -> (User, Channel) {
        let peer = User {
            id: Ulid::new().to_string(),
            username: "mark-peer".to_string(),
            discriminator: "0001".to_string(),
            ..Default::default()
        };
        let author = User {
            id: Ulid::new().to_string(),
            username: "mark-author".to_string(),
            discriminator: "0001".to_string(),
            relations: Some(vec![Relationship {
                id: peer.id.clone(),
                status: RelationshipStatus::Friend,
                note: None,
            }]),
            ..Default::default()
        };
        let recipients = vec![author.id.clone(), peer.id.clone()];
        let dm = Channel::DirectMessage {
            id: Ulid::new().to_string(),
            active: true,
            recipients: recipients.clone(),
            last_message_id: None,
        };
        db.insert_user(&author).await.unwrap();
        db.insert_user(&peer).await.unwrap();
        db.insert_channel(&dm).await.unwrap();
        Channel::create_group(
            db,
            v0::DataCreateGroup {
                name: "mutual".to_string(),
                users: [peer.id.clone()].into_iter().collect(),
                ..Default::default()
            },
            author.id.clone(),
        )
        .await
        .expect("create_group");

        db.update_user(
            &author.id,
            &PartialUser {
                has_devices: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("update_user");

        if marked {
            let inserted = db
                .set_e2ee_dm_mark(&E2EEDmMark {
                    id: dm.id().to_string(),
                    recipients,
                    marked_at: Timestamp::from_unix_timestamp_ms(
                        Timestamp::now_utc().to_unix_timestamp_ms(),
                    ),
                })
                .await
                .expect("set_e2ee_dm_mark");
            assert!(inserted);
        }

        let author = db.fetch_user(&author.id).await.expect("fetch_user");
        assert!(author.has_devices, "the stored device flag");
        (author, dm)
    }

    /// Store a due row for `dm`, claim and settle it as the task loop does,
    /// and return it as stored afterwards
    async fn settle_row(
        db: &Database,
        author: &User,
        dm: &Channel,
        e2ee: &E2EEFeatures,
    ) -> ScheduledMessage {
        let row = ScheduledMessage {
            id: Ulid::new().to_string(),
            author: author.id.clone(),
            channel: dm.id().to_string(),
            server: None,
            scheduled_at: now_ms(),
            data: serde_json::from_value(serde_json::json!({ "content": "scheduled plain" }))
                .expect("DataMessageSend"),
            status: ScheduledMessageStatus::Pending,
            failure_reason: None,
        };
        db.insert_scheduled_message(&row)
            .await
            .expect("insert_scheduled_message");
        assert!(db
            .claim_scheduled_message(&row.id)
            .await
            .expect("claim_scheduled_message"));

        settle(db, None, &row, now_ms(), &AntispamFeatures::default(), e2ee).await;

        db.fetch_scheduled_message(&row.id)
            .await
            .expect("fetch_scheduled_message")
    }

    /// Whether a message carrying the row id as its nonce reached the DM
    async fn delivered(db: &Database, row: &ScheduledMessage) -> bool {
        db.fetch_messages(MessageQuery {
            limit: Some(50),
            filter: MessageFilter {
                channel: Some(row.channel.clone()),
                ..Default::default()
            },
            time_period: MessageTimePeriod::Absolute {
                before: None,
                after: None,
                sort: None,
            },
        })
        .await
        .expect("fetch_messages")
        .iter()
        .any(|message| message.nonce.as_deref() == Some(row.id.as_str()))
    }

    /// With the switch on, a row for a marked DM fails with the
    /// encryption reason, is never claimable again, delivers nothing and
    /// leaves the mark in place.
    ///
    /// Control: the guard's mark rule removed → the row is Sent. The next
    /// test holds the same fixture delivering with the switch off and with
    /// no mark.
    #[test]
    fn scheduled_row_for_a_marked_dm_is_dropped() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let (author, dm) = dm_fixture(&db, true).await;

            let settled = settle_row(&db, &author, &dm, &mark_on()).await;

            assert!(
                matches!(settled.status, ScheduledMessageStatus::Failed),
                "row ended {:?}: {:?}",
                settled.status,
                settled.failure_reason
            );
            assert_eq!(
                settled.failure_reason.as_deref(),
                Some(ENCRYPTION_REQUIRED_REASON)
            );
            assert!(!db
                .claim_scheduled_message(&settled.id)
                .await
                .expect("claim_scheduled_message"));
            assert!(!delivered(&db, &settled).await, "a plain row was delivered");
            assert!(db
                .fetch_e2ee_dm_mark(dm.id())
                .await
                .expect("fetch_e2ee_dm_mark")
                .is_some());
        });
    }

    /// The fixture above delivers with the switch off (as shipped), and with
    /// the switch on when the DM carries no mark, so the drop above is the
    /// mark's doing
    #[test]
    fn scheduled_row_for_a_dm_delivers_without_switch_or_mark() {
        assert!(!E2EEFeatures::default().dm_mark, "shipped off");
        rt().block_on(async {
            for (marked, e2ee, case) in [
                (true, E2EEFeatures::default(), "switch off, marked"),
                (false, mark_on(), "switch on, unmarked"),
            ] {
                let db = Database::Reference(Default::default());
                let (author, dm) = dm_fixture(&db, marked).await;

                let settled = settle_row(&db, &author, &dm, &e2ee).await;

                assert!(
                    matches!(settled.status, ScheduledMessageStatus::Sent),
                    "{case}: row ended {:?}: {:?}",
                    settled.status,
                    settled.failure_reason
                );
                assert!(delivered(&db, &settled).await, "{case}");
            }
        });
    }
}
