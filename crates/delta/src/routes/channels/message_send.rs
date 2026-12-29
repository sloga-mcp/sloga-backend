use std::convert::Infallible;
use std::time::Duration;

use revolt_config::config;
use revolt_database::events::client::EventV1;
use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::{
    util::antispam, util::e2ee_only, util::idempotency::IdempotencyKey, util::reference::Reference,
    Database, GuestOrUser, User,
};
use revolt_database::{validate_protected_send, MlsGroupKind, Session};
use revolt_database::{Channel, Interactions, Message, Referral, ReferralActivity, AMQP};
use revolt_models::v0;
use revolt_permissions::PermissionQuery;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Error, ErrorType, Result};
use revolt_rocket_okapi::r#gen::OpenApiGenerator;
use revolt_rocket_okapi::request::{OpenApiFromRequest, RequestHeaderInput};
use rocket::request::{FromRequest, Outcome};
use rocket::serde::json::Json;
use rocket::{Request, State};
use validator::Validate;

use crate::routes::mls::{require_protected_available, require_seated};

/// Whether the request carried an `Idempotency-Key` header at all.
/// [`IdempotencyKey`] mints a key when the header is absent, so its key
/// cannot tell "absent" from "present"; a protected send must (design 7.3,
/// W0-fix2). Never fails.
pub struct IdempotencyHeader {
    present: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for IdempotencyHeader {
    type Error = Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(IdempotencyHeader {
            present: request.headers().contains("Idempotency-Key"),
        })
    }
}

impl OpenApiFromRequest<'_> for IdempotencyHeader {
    /// Documents nothing: the route's [`IdempotencyKey`] guard already
    /// documents the `Idempotency-Key` header, and a second parameter with
    /// the same name and location is invalid OpenAPI.
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        Ok(RequestHeaderInput::None)
    }
}

/// # Send Message
///
/// Sends a message to the given channel.
#[openapi(tag = "Messaging")]
#[post("/<target>/messages", data = "<data>")]
#[allow(clippy::too_many_arguments)]
pub async fn message_send(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: GuestOrUser,
    session: Option<Session>,
    target: Reference<'_>,
    data: Json<v0::DataMessageSend>,
    idempotency: IdempotencyKey,
    idempotency_header: IdempotencyHeader,
) -> Result<Json<v0::Message>> {
    let GuestOrUser(user) = user;
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // A guest sends plain text and little else. Asked before anything is
    // read or spent, so a refused draft costs the guest nothing and the
    // answer says nothing about the channel. `create_from_api` asks again.
    if user.is_guest() {
        revolt_database::util::guest_chat::validate_guest_send(&data)?;
        revolt_database::util::guest_chat::validate_guest_length(
            data.content.as_deref(),
            user.limits().await.message_length,
        )?;
    }

    // Ensure we have permissions to send a message
    let channel = target.as_channel(db).await?;

    // A guest is kept out of threads. Asked on the channel the request
    // named, before its parent stands in for it below.
    channel.refuse_guest_in_thread(&user)?;

    // Forum channels have no message stream of their own — content lives in
    // posts (threads). Fail closed on direct sends.
    if matches!(channel, Channel::Forum { .. }) {
        return Err(create_error!(InvalidOperation));
    }

    // Threads delegate their permission calculus to the parent text channel;
    // resolve it BEFORE constructing the query so a thread under a private
    // parent inherits the parent's overrides instead of falling through to
    // server-wide defaults.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;

    // A voice channel without a text chat takes no message of any kind, and
    // neither does a thread under one. Before the slowmode slot, the nonce and
    // every file are claimed.
    permission_channel.refuse_no_text()?;

    // Protected channels (design 7.3). Both refusals run after the
    // SendMessage check, so a caller who cannot view the channel gets the
    // same answer for a protected channel as for any other (decision 18
    // (W2)), and before the thread, masquerade, embed and file checks and
    // slowmode, which claims its slot at check time.
    if matches!(channel, Channel::Thread { .. }) && permission_channel.is_protected() {
        // No such thread can exist (2.5 "Race closure"): defense in depth
        return Err(create_error!(ChannelProtected));
    }

    if channel.is_protected() {
        check_protected_send(
            db,
            &user,
            session.as_ref(),
            &channel,
            &data,
            &idempotency_header,
        )
        .await?;
    }

    // A timed message (1:1 DMs only, and only while the
    // `features.ephemeral_dm` kill switch is on; a protected channel's
    // allowlist above already refused the field). After the SendMessage check, so the answer
    // tells a caller nothing about a channel they cannot send in, and before
    // slowmode, the nonce and every file claim. `create_from_api` checks
    // again for every other caller. The sender is the session's user; the
    // deadline is computed there from the server clock alone.
    revolt_database::validate_ephemeral_send(
        config().await.features.ephemeral_dm,
        &channel,
        Some(revolt_database::EphemeralSender {
            user_id: &user.id,
            is_bot: user.bot.is_some(),
        }),
        &data,
        false,
    )?;

    // An encrypted-only account or group takes no plain message, and every
    // message this route stores in a direct message or group is plain.
    // Refused here, after the SendMessage check and before slowmode, the
    // nonce and every file claim. The files the request named will never be
    // claimed, so they are released at once.
    let e2ee_config = config().await.features.e2ee.clone();
    if let Err(error) =
        e2ee_only::plain_write_allowed(db, &e2ee_config, &user, &channel, None, session.as_ref())
            .await
    {
        if matches!(error.error_type, ErrorType::EncryptionRequired { .. }) {
            let mut named: Vec<String> = data.attachments.clone().unwrap_or_default();
            named.extend(
                data.embeds
                    .iter()
                    .flatten()
                    .filter_map(|embed| embed.media.clone()),
            );
            e2ee_only::release_refused_attachments(db, &user.id, &named).await;
        }

        return Err(error);
    }

    // Archived or locked threads reject new messages unless the sender can
    // manage the parent channel (which is also how a thread gets unarchived).
    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;

    // Verify permissions for masquerade
    if let Some(masq) = &data.masquerade {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::Masquerade)?;

        if masq.colour.is_some() {
            permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageRole)?;
        }
    }

    // Check permissions for embeds
    if data.embeds.as_ref().is_some_and(|v| !v.is_empty()) {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::SendEmbeds)?;
    }

    // Check permissions for files: plain attachments, or the files of a
    // protected channel (`blob_ids`, S3)
    if data.attachments.as_ref().is_some_and(|v| !v.is_empty()) || data.blob_ids.is_some() {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::UploadFiles)?;
    }

    // A guest also waits between any two of its messages, whatever the
    // channel. Asked first, so a guest told to wait takes no channel slot.
    if user.is_guest() {
        crate::util::guest_chat::guest_slowmode_check(&user.id).await?;
    }

    crate::util::slowmode::enforce_slowmode(&user, &channel, &permissions).await?;

    // Ensure interactions information is correct
    if let Some(interactions) = &data.interactions {
        let interactions: Interactions = interactions.clone().into();
        interactions.validate(db, &permissions).await?;
    }

    // Disallow mentions for new users (TRUST-0: <12 hours age) in public servers
    let allow_mentions = if let Some(server) = query.server_ref() {
        if server.discoverable {
            // Age counts from the upgrade for a former guest. An account
            // with no readable age is treated as new.
            user.counted_from_ms().is_some_and(|from| {
                revolt_database::now_ms().saturating_sub(from)
                    >= Duration::from_hours(12).as_millis() as i64
            })
        } else {
            true
        }
    } else {
        true
    };

    // Create the message
    let author: v0::User = user.clone().into(db, Some(&user)).await;

    // Make sure we have server member (edge case if server owner)
    query.are_we_a_member().await;

    // Create model user / members
    let model_user = user
        .clone()
        .into_known_static(revolt_presence::is_online(&user.id).await)
        .await;

    let model_member: Option<v0::Member> = query
        .member_ref()
        .as_ref()
        .map(|member| member.clone().into_owned().into());

    // Capture the thread's identity before `channel` is consumed by the send,
    // so we can auto-join the author once the message lands.
    let thread_info = if let Channel::Thread { server, .. } = &channel {
        Some((channel.id().to_string(), server.clone()))
    } else {
        None
    };

    // Notes to self don't count towards a pending referral.
    let counts_for_referral = !matches!(channel, Channel::SavedMessages { .. });

    // Anti-spam looks at direct messages only (never groups, saved messages
    // or server channels), so capture the DM's id and peer before `channel`
    // is consumed by the send.
    let dm_peer = if let Channel::DirectMessage { id, recipients, .. } = &channel {
        recipients
            .iter()
            .find(|recipient| *recipient != &user.id)
            .map(|peer| (id.clone(), peer.clone()))
    } else {
        None
    };

    // A paused account may keep talking to anyone who has written to it, but
    // may not open conversations with strangers. Checked before anything is
    // stored (message, attachments, embeds).
    let antispam_config = if let Some((channel_id, peer)) = &dm_peer {
        let antispam_config = config().await.features.antispam.clone();
        antispam::dm_send_allowed(db, &antispam_config, &user, channel_id, peer).await?;
        Some(antispam_config)
    } else {
        None
    };

    // The repeat detector for a guest's text, asked before the message is
    // stored. A hit refuses the send, mutes the guest and tells staff.
    if user.is_guest() {
        let Some(server_id) = permission_channel.server() else {
            return Err(create_error!(GuestNotAllowed));
        };

        crate::util::guest_chat::observe_guest_message(
            db,
            &user,
            server_id,
            channel.id(),
            data.content.as_deref().unwrap_or_default(),
        )
        .await?;
    }

    // A direct message, kept for the encrypted mark once the message is stored
    let sent_dm = matches!(channel, Channel::DirectMessage { .. }).then(|| channel.clone());

    let message = Message::create_from_api(
        db,
        Some(amqp),
        channel,
        data,
        v0::MessageAuthor::User(&author),
        Some(model_user.clone()),
        model_member.clone(),
        user.limits().await,
        idempotency,
        permissions.has_channel_permission(ChannelPermission::SendEmbeds),
        allow_mentions,
    )
    .await?;

    // Recorded as soon as the message is stored, before the thread join
    // below can fail the request.
    if counts_for_referral {
        Referral::record_activity(db, &user, ReferralActivity::Message).await;
    }

    // A plain message stored from a session bound to one of the author's
    // devices ends the direct message's encrypted mark (best effort)
    if let Some(dm) = &sent_dm {
        e2ee_only::dm_mark_clear_after_plain_send(db, &e2ee_config, &user, dm, session.as_ref())
            .await;
    }

    // Copy-paste DM detection runs on the stored message (it carries the
    // text embeds) off the request path: it never fails or delays the send.
    if let (Some((channel_id, peer)), Some(antispam_config)) = (dm_peer, antispam_config) {
        let (db, user, message) = (db.inner().clone(), user.clone(), message.clone());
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

    // Sending in a thread joins you to it (Discord parity), so you start
    // receiving its notifications.
    if let Some((thread_id, server_id)) = thread_info {
        if db.join_thread_if_absent(&thread_id, &user.id).await? {
            EventV1::ThreadMemberJoin {
                id: thread_id,
                user: user.id.clone(),
            }
            .p(server_id)
            .await;
        }
    }

    // The channel was handed to the send; it is read again only when the
    // message holds a large file
    let expiry = revolt_database::AttachmentExpiry::for_message(db, &message, None).await;
    Ok(Json(message.into_model(
        Some(model_user),
        model_member,
        expiry,
    )))
}

fn resecuring(reason: &str) -> Error {
    create_error!(ProtectedChannelResecuring {
        reason: reason.to_string()
    })
}

/// The protected-channel send checks of design 7.3, steps 0 to 7, in that
/// order. The `UploadFiles` check for `blob_ids`, slowmode (step 8) and
/// `create_from_api` follow in the route.
async fn check_protected_send(
    db: &Database,
    user: &User,
    session: Option<&Session>,
    channel: &Channel,
    data: &v0::DataMessageSend,
    idempotency_header: &IdempotencyHeader,
) -> Result<()> {
    // 0. The text plane's kill switch
    require_protected_available().await?;
    crate::util::prot_gate::refuse_if_tank_frozen(db, channel, channel).await?;

    // 1. No `Idempotency-Key` (3.10: the message `nonce` is the replay key),
    // then the one allowlist and the payload's structure (2.6). `blob_ids`
    // (S3) pass it whatever `attachments` says: that flag gates uploads and
    // fetches, never a send (7.1 "S3")
    if idempotency_header.present {
        return Err(create_error!(ProtectedFieldRefused {
            field: "idempotency-key".to_string()
        }));
    }

    let author: v0::User = user.clone().into(db, Some(user)).await;
    validate_protected_send(true, &v0::MessageAuthor::User(&author), data, false)?;
    let Some(encrypted) = &data.encrypted else {
        // Unreachable: the allowlist refuses a send without a payload
        return Err(create_error!(ChannelProtected));
    };

    // 2. Seated
    require_seated(db, channel.id(), &user.id).await?;

    // 3. The session is bound to the sending device, which is the caller's.
    // A bot has no session; an unknown device is not bound to this one.
    let Some(session) = session else {
        return Err(create_error!(NotAuthenticated));
    };
    match db
        .fetch_e2ee_identity(&user.id, &encrypted.sender_device_id)
        .await
    {
        Ok(identity) => identity.assert_bound_session(&session.id)?,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(create_error!(NotAuthenticated))
        }
        Err(error) => return Err(error),
    }

    // 4. The channel's open Text group, and the payload names it
    let group = db
        .fetch_open_mls_group_for_channel(channel.id(), MlsGroupKind::Text)
        .await?
        .filter(|group| group.id == encrypted.group_id)
        .ok_or_else(|| resecuring("stale_group"))?;

    // 5. The list signer's device is not lost, then no removal is pending,
    // user or device (S2, 6.1). `owner_device_lost` answers first, as in the
    // commit driver: a pending Remove that lands does not clear it (only the
    // owner's next seat list, or the signer device signing back in, does),
    // so waiting for the Remove would not let the send through.
    if group.signer_lost.is_some() {
        return Err(resecuring("owner_device_lost"));
    }
    if !group.pending_removals.is_empty() || !group.pending_device_removals.is_empty() {
        return Err(resecuring("pending_removal"));
    }

    // 6. The current epoch
    if encrypted.epoch != group.current_epoch {
        return Err(resecuring("stale_epoch"));
    }

    // 7. The sending device is a member
    if !group.has_member(&user.id, &encrypted.sender_device_id) {
        return Err(resecuring("not_member"));
    }

    Ok(())
}

#[cfg(test)]
pub mod test {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use crate::{rocket, util::test::TestHarness};
    use revolt_config::config;
    use revolt_database::{events::client::EventV1, Bot};
    use revolt_database::{
        iso8601_timestamp::Timestamp, DmGuard, MessageExpiryState, MessageFilter, MessageQuery,
        MessageTimePeriod, RelationshipStatus, Report, Session, User, SYSTEM_USER_ID,
    };
    use revolt_database::{
        util::{idempotency::IdempotencyKey, reference::Reference},
        Channel, Member, Message, MessageFlagsValue, PartialChannel, PartialMember, Role, Server,
    };
    use revolt_database::{PartialUser, Referral, ReferralSource};
    use revolt_models::v0::{self, DataCreateServerChannel, MessageFlags};
    use revolt_permissions::{ChannelPermission, OverrideField};
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;

    #[test]
    fn message_mention_constraints() {
        crate::util::test::rt().block_on(message_mention_constraints_case())
    }

    async fn message_mention_constraints_case() {
        let harness = TestHarness::new().await;
        let (_, _, user) = harness.new_user().await;
        let (_, _, second_user) = harness.new_user().await;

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

        let server_mut: &mut Server = &mut server.clone();
        let mut locked_channel = Channel::create_server_channel(
            &harness.db,
            server_mut,
            DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: "Hidden Channel".to_string(),
                description: None,
                nsfw: Some(false),
                spoiler: None,
                voice: None,
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("Failed to make new channel");

        let role = Role::create(&harness.db, &server, "Show Hidden Channel".to_string())
            .await
            .expect("Failed to create the role");

        let mut overrides = HashMap::new();
        overrides.insert(
            role.id.clone(),
            OverrideField {
                a: (ChannelPermission::ViewChannel) as i64,
                d: 0,
            },
        );

        let partial = PartialChannel {
            name: None,
            owner: None,
            description: None,
            icon: None,
            nsfw: None,
            spoiler: None,
            active: None,
            permissions: None,
            role_permissions: Some(overrides),
            default_permissions: Some(OverrideField {
                a: 0,
                d: ChannelPermission::ViewChannel as i64,
            }),
            last_message_id: None,
            voice: None,
            slowmode: None,
            archived: None,
            archived_timestamp: None,
            tags: None,
            require_tag: None,
            default_sort: None,
            force_sort: None,
            default_layout: None,
            auto_archive_minutes: None,
            default_auto_archive_minutes: None,
            applied_tags: None,
            announcement: None,
            protected: None,
            protected_history: None,
        };
        locked_channel
            .update(&harness.db, partial, vec![])
            .await
            .expect("Failed to update the channel permissions for special role");

        Member::create(&harness.db, &server, &user, Some(channels.clone()))
            .await
            .expect("Failed to create member");
        let member = Reference::from_unchecked(&user.id)
            .as_member(&harness.db, &server.id)
            .await
            .expect("Failed to get member");

        // Second user is not part of the server
        let message = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            locked_channel.clone(),
            v0::DataMessageSend {
                content: Some(format!("<@{}>", second_user.id)),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("0".to_string()),
            false,
            true,
        )
        .await
        .expect("Failed to create message");

        // The mention should not go through here
        assert!(
            message.mentions.is_none() || message.mentions.unwrap().is_empty(),
            "Mention failed to be scrubbed when the user is not part of the server"
        );

        Member::create(&harness.db, &server, &second_user, Some(channels.clone()))
            .await
            .expect("Failed to create second member");
        let mut second_member = Reference::from_unchecked(&second_user.id)
            .as_member(&harness.db, &server.id)
            .await
            .expect("Failed to get second member");

        // Second user cannot see the channel
        let message = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            locked_channel.clone(),
            v0::DataMessageSend {
                content: Some(format!("<@{}>", second_user.id)),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("1".to_string()),
            false,
            true,
        )
        .await
        .expect("Failed to create message");

        // The mention should not go through here
        assert!(
            message.mentions.is_none() || message.mentions.unwrap().is_empty(),
            "Mention failed to be scrubbed when the user cannot see the channel"
        );

        let second_member_roles = vec![role.id.clone()];
        let partial = PartialMember {
            id: None,
            joined_at: None,
            nickname: None,
            pronouns: None,
            avatar: None,
            timeout: None,
            roles: Some(second_member_roles),
            can_publish: None,
            can_receive: None,
        };
        second_member
            .update(&harness.db, partial, vec![])
            .await
            .expect("Failed to update the second user's roles");

        // This time the mention SHOULD go through
        let message = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            locked_channel.clone(),
            v0::DataMessageSend {
                content: Some(format!("<@{}>", second_user.id)),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("2".to_string()),
            false,
            true,
        )
        .await
        .expect("Failed to create message");

        // The mention SHOULD go through here
        assert!(
            message.mentions.is_some() && !message.mentions.unwrap().is_empty(),
            "Mention was scrubbed when the user can see the channel"
        );
    }

    #[test]
    fn message_reply() {
        crate::util::test::rt().block_on(message_reply_case())
    }

    async fn message_reply_case() {
        let harness = TestHarness::new().await;
        let (_, _, user) = harness.new_user().await;
        let (server, channels) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (_, member, message) = harness.new_message(&user, &server, channels).await;

        // Send a message with a reply
        // Should succeed
        let message_with_reply = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some("Message with reply".to_string()),
                nonce: None,
                attachments: None,
                replies: Some(vec![v0::ReplyIntent {
                    id: message.id.clone(),
                    mention: false,
                    fail_if_not_exists: Some(true),
                }]),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("1".to_string()),
            false,
            false,
        )
        .await
        .expect("Failed to create message with reply");

        assert!(
            message_with_reply.replies.is_some(),
            "Message replies is None",
        );

        let replies = message_with_reply.replies.unwrap();

        assert!(!replies.is_empty(), "Message replies is empty",);

        assert_eq!(replies[0], message.id, "Message reply ID does not match",);

        // Delete the message
        message
            .clone()
            .delete(&harness.db)
            .await
            .expect("Failed to delete message");

        // Attempt to create messages with a reply to a deleted message

        // fail_if_not_exists is set to false
        // Should send the message without a reply
        let message_with_missing_reply = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some("Message with missing reply".to_string()),
                nonce: None,
                attachments: None,
                replies: Some(vec![v0::ReplyIntent {
                    id: message.id.clone(),
                    mention: false,
                    fail_if_not_exists: Some(false),
                }]),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("3".to_string()),
            false,
            false,
        )
        .await
        .expect("Failed to create message with missing reply");

        assert!(
            message_with_missing_reply.replies.is_none()
                || message_with_missing_reply.replies.unwrap().is_empty(),
            "Message replies exist when they shouldn't",
        );

        // fail_if_not_exists is set to true
        // Should fail to send the message
        Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some("Message with missing reply".to_string()),
                nonce: None,
                attachments: None,
                replies: Some(vec![v0::ReplyIntent {
                    id: message.id.clone(),
                    mention: false,
                    fail_if_not_exists: Some(true),
                }]),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("4".to_string()),
            false,
            false,
        )
        .await
        .expect_err("Created message with missing reply and true fail");

        // fail_if_not_exists is not set
        // Should fail to send the message
        Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some("Message with missing reply".to_string()),
                nonce: None,
                attachments: None,
                replies: Some(vec![v0::ReplyIntent {
                    id: message.id.clone(),
                    mention: false,
                    fail_if_not_exists: None,
                }]),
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
            Some(member.clone().into()),
            user.limits().await,
            IdempotencyKey::unchecked_from_string("4".to_string()),
            false,
            false,
        )
        .await
        .expect_err("Created message with missing reply and none fail");
    }

    #[test]
    fn mass_mentions_test() {
        crate::util::test::rt().block_on(mass_mentions_test_case())
    }

    async fn mass_mentions_test_case() {
        let harness = TestHarness::new().await;
        let (_, _, user) = harness.new_user().await;
        let (_, _, other_user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let role = harness
            .new_role(
                &server,
                1,
                Some(OverrideField {
                    a: (ChannelPermission::MentionEveryone as i64)
                        | (ChannelPermission::MentionRoles as i64),
                    d: 0,
                }),
            )
            .await;
        let (mut other_member, _) = Member::create(&harness.db, &server, &other_user, None)
            .await
            .expect("Failed to add test member");

        // Send a message with an everyone and role mention.
        // Should fail
        let bad_message_with_mentions = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some(format!("Mentioning @everyone and role <%{}>", &role.id)),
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
            v0::MessageAuthor::User(
                &other_user
                    .clone()
                    .into(&harness.db, Some(&other_user))
                    .await,
            ),
            Some(
                other_user
                    .clone()
                    .into(&harness.db, Some(&other_user))
                    .await,
            ),
            Some(other_member.clone().into()),
            other_user.limits().await,
            IdempotencyKey::unchecked_from_string("1".to_string()),
            false,
            true,
        )
        .await
        .expect_err("Should not have created message with everyone and role pings");

        assert!(
            matches!(
                bad_message_with_mentions.error_type,
                ErrorType::MissingPermission { .. }
            ),
            "Intentional permissions error did not return MissingPermission"
        );

        // Send a mass mention inside a codeblock.
        // Should be undetected and therefor pass
        let message_with_codeblock = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some(format!("Mentioning `@everyone` and role `<%{}>`", &role.id)),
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
            v0::MessageAuthor::User(
                &other_user
                    .clone()
                    .into(&harness.db, Some(&other_user))
                    .await,
            ),
            Some(
                other_user
                    .clone()
                    .into(&harness.db, Some(&other_user))
                    .await,
            ),
            Some(other_member.clone().into()),
            other_user.limits().await,
            IdempotencyKey::unchecked_from_string("1".to_string()),
            false,
            true,
        )
        .await
        .expect("Failed to create message with everyone and role pings in codeblocks");

        assert!(
            message_with_codeblock.flags.is_none()
                || !MessageFlagsValue(message_with_codeblock.flags.unwrap())
                    .has(MessageFlags::MentionsEveryone),
            "Message flags mentions everyone when inside codeblock",
        );

        assert!(
            message_with_codeblock.role_mentions.is_none(),
            "Role mentions detected when inside codeblock"
        );

        other_member.roles.push(role.id.clone());
        harness
            .db
            .update_member(
                &other_member.id,
                &PartialMember {
                    avatar: None,
                    id: None,
                    joined_at: None,
                    nickname: None,
                    pronouns: None,
                    roles: Some(vec![role.id.clone()]),
                    timeout: None,
                    can_publish: None,
                    can_receive: None,
                },
                vec![],
            )
            .await
            .expect("Failed to add role to user");

        // Send a message with an everyone and role mention.
        // Should succeed
        let message_with_mentions = Message::create_from_api(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            v0::DataMessageSend {
                content: Some(format!("Mentioning @everyone and role <%{}>", &role.id)),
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
            v0::MessageAuthor::User(
                &other_user
                    .clone()
                    .into(&harness.db, Some(&other_user))
                    .await,
            ),
            Some(
                other_user
                    .clone()
                    .into(&harness.db, Some(&other_user))
                    .await,
            ),
            Some(other_member.clone().into()),
            other_user.limits().await,
            IdempotencyKey::unchecked_from_string("1".to_string()),
            false,
            true,
        )
        .await
        .expect("Failed to create message with everyone and role pings");

        assert!(
            message_with_mentions.flags.is_some(),
            "Message flags is None",
        );

        assert!(
            MessageFlagsValue(message_with_mentions.flags.unwrap())
                .has(MessageFlags::MentionsEveryone),
            "Message flags does not mention everyone. Flag value is {}",
            message_with_mentions.flags.unwrap()
        );

        assert!(
            message_with_mentions.role_mentions.is_some(),
            "Message has no role mentions"
        );
    }

    // Self-ack: sending marks the channel read for a human author.
    //
    // The negative tests below all pass `Some(&harness.amqp)`: the self-ack is
    // gated on `amqp` being present, so `None` would pass them vacuously.

    /// Publish a marker `ChannelAck` on `marker_user`'s private topic and wait
    /// for it. The harness reads every topic through one `psubscribe("*")`
    /// connection and redis pub/sub is FIFO on it, so once the marker is seen,
    /// everything the send published before it (the `Message` fan-out and any
    /// self-ack, both awaited inside `send`) is in the event buffer, where
    /// `assert_no_buffered_event` can see it. Returns the marker's id.
    async fn flush_with_marker(
        harness: &mut TestHarness,
        marker_user: &str,
        channel_id: &str,
    ) -> String {
        let marker = ulid::Ulid::new().to_string();

        EventV1::ChannelAck {
            id: channel_id.to_string(),
            user: marker_user.to_string(),
            message_id: marker.clone(),
        }
        .private(marker_user.to_string())
        .await;

        harness
            .wait_for_event(&format!("{marker_user}!"), |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &marker,
                _ => false,
            })
            .await;

        marker
    }

    /// The send's own `Message` event reached the harness, so its publishes
    /// were observable in this run. Served from the buffer after the marker.
    async fn assert_fanned_out(harness: &mut TestHarness, channel_id: &str, message_id: &str) {
        harness
            .wait_for_event(channel_id, |event| match event {
                EventV1::Message(message) => message.id == message_id,
                _ => false,
            })
            .await;
    }

    /// Any `ChannelAck` other than the marker.
    fn is_stray_ack(event: &EventV1, marker: &str) -> bool {
        match event {
            EventV1::ChannelAck { message_id, .. } => message_id.as_str() != marker,
            _ => false,
        }
    }

    fn plain_send(content: &str) -> v0::DataMessageSend {
        v0::DataMessageSend {
            content: Some(content.to_string()),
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
        }
    }

    /// A human author is acked on both send paths: the route
    /// (`create_from_api` -> `send_with_ack_author(.., true)`) and the
    /// `Message::send` wrapper that poll, forward, soft-response and `/roll`
    /// use. The second half fails if `send` stops passing `true`.
    #[test]
    fn self_ack_route_acks_author() {
        crate::util::test::rt().block_on(self_ack_route_acks_author_case())
    }

    async fn self_ack_route_acks_author_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": "self ack" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");

        // Times out (and fails) after 30s if the send never acked the author.
        let event = harness
            .wait_for_event(&format!("{}!", user.id), |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &message.id,
                _ => false,
            })
            .await;

        match event {
            EventV1::ChannelAck {
                id,
                user: acked_user,
                message_id,
            } => {
                assert_eq!(id, channel.id());
                assert_eq!(acked_user, user.id);
                assert_eq!(message_id, message.id);
            }
            _ => unreachable!(),
        }

        // The `Message::send` wrapper, as poll/forward/soft-response/roll call it.
        let author: v0::User = user.clone().into(&harness.db, Some(&user)).await;
        assert!(author.bot.is_none(), "precondition: the author is a human");

        let mut sent = Message {
            id: ulid::Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: user.id.clone(),
            content: Some("self ack via send".to_string()),
            ..Default::default()
        };

        sent.send(
            &harness.db,
            Some(&harness.amqp),
            v0::MessageAuthor::User(&author),
            Some(author.clone()),
            None,
            &channel,
            false,
        )
        .await
        .expect("Failed to send message");

        // Its own ack: the route's ack above carries a different message id.
        let event = harness
            .wait_for_event(&format!("{}!", user.id), |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &sent.id,
                _ => false,
            })
            .await;

        match event {
            EventV1::ChannelAck {
                id,
                user: acked_user,
                message_id,
            } => {
                assert_eq!(id, channel.id());
                assert_eq!(acked_user, user.id);
                assert_eq!(message_id, sent.id);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn self_ack_skipped_when_opted_out() {
        crate::util::test::rt().block_on(self_ack_skipped_when_opted_out_case())
    }

    async fn self_ack_skipped_when_opted_out_case() {
        let mut harness = TestHarness::new().await;
        let (_, _, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let author: v0::User = user.clone().into(&harness.db, Some(&user)).await;
        assert!(author.bot.is_none(), "precondition: the author is a human");

        let message = Message::create_from_api_with_id(
            &harness.db,
            Some(&harness.amqp),
            channel.clone(),
            plain_send("opted out"),
            v0::MessageAuthor::User(&author),
            Some(author.clone()),
            None,
            user.limits().await,
            IdempotencyKey::unchecked_from_string("0".to_string()),
            false,
            true,
            None,
            None,
            false,
        )
        .await
        .expect("Failed to create message");

        let marker = flush_with_marker(&mut harness, &user.id, channel.id()).await;
        assert_fanned_out(&mut harness, channel.id(), &message.id).await;

        harness.assert_no_buffered_event(&format!("{}!", user.id), |event| {
            is_stray_ack(event, &marker)
        });
    }

    #[test]
    fn self_ack_skipped_for_webhook() {
        crate::util::test::rt().block_on(self_ack_skipped_for_webhook_case())
    }

    async fn self_ack_skipped_for_webhook_case() {
        let mut harness = TestHarness::new().await;
        let (_, _, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let webhook = v0::Webhook {
            id: ulid::Ulid::new().to_string(),
            name: "Self-ack webhook".to_string(),
            avatar: None,
            creator_id: user.id.clone(),
            channel_id: channel.id().to_string(),
            permissions: 0,
            token: None,
        };

        // Same shape as a crosspost copy (message_crosspost.rs).
        let mut message = Message {
            id: ulid::Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: webhook.id.clone(),
            webhook: Some(webhook.clone().into()),
            content: Some("from a webhook".to_string()),
            ..Default::default()
        };

        message
            .send(
                &harness.db,
                Some(&harness.amqp),
                v0::MessageAuthor::Webhook(&webhook),
                None,
                None,
                &channel,
                false,
            )
            .await
            .expect("Failed to send webhook message");

        let marker = flush_with_marker(&mut harness, &user.id, channel.id()).await;
        assert_fanned_out(&mut harness, channel.id(), &message.id).await;

        // Neither the webhook's id nor its creator is acked.
        for topic in [format!("{}!", webhook.id), format!("{}!", user.id)] {
            harness.assert_no_buffered_event(&topic, |event| is_stray_ack(event, &marker));
        }
    }

    #[test]
    fn self_ack_skipped_for_bot() {
        crate::util::test::rt().block_on(self_ack_skipped_for_bot_case())
    }

    async fn self_ack_skipped_for_bot_case() {
        let mut harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = harness.new_channel(&server).await;

        let (_, bot_user) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
            .await
            .expect("`Bot`");
        let (bot_member, _) = Member::create(&harness.db, &server, &bot_user, None)
            .await
            .expect("bot member");

        let author: v0::User = bot_user.clone().into(&harness.db, Some(&owner)).await;
        assert!(
            author.bot.is_some(),
            "precondition: the author carries bot information"
        );

        let mut message = Message {
            id: ulid::Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: bot_user.id.clone(),
            content: Some("from a bot".to_string()),
            ..Default::default()
        };

        // The pinned wrapper (always `ack_author = true`), as bot-driven
        // sends like `/roll` and soft responses reach it.
        message
            .send(
                &harness.db,
                Some(&harness.amqp),
                v0::MessageAuthor::User(&author),
                Some(author.clone()),
                Some(bot_member.into()),
                &channel,
                false,
            )
            .await
            .expect("Failed to send bot message");

        let marker = flush_with_marker(&mut harness, &owner.id, channel.id()).await;
        assert_fanned_out(&mut harness, channel.id(), &message.id).await;

        // Neither the bot nor its owner is acked.
        for topic in [format!("{}!", bot_user.id), format!("{}!", owner.id)] {
            harness.assert_no_buffered_event(&topic, |event| is_stray_ack(event, &marker));
        }
    }

    async fn referral_message_count(harness: &TestHarness, invitee_id: &str) -> i32 {
        harness
            .db
            .fetch_referral(invitee_id)
            .await
            .expect("Failed to fetch referral")
            .expect("Referral is missing")
            .message_count
    }

    /// A pending invitee's accepted sends count towards the referral; notes
    /// to self and rejected sends do not.
    #[test]
    fn referral_activity_recorded_on_send() {
        crate::util::test::rt().block_on(referral_activity_recorded_on_send_case())
    }

    async fn referral_activity_recorded_on_send_case() {
        let harness = TestHarness::new().await;
        let (_, _, referrer) = harness.new_user().await;
        let (_, session, mut user) = harness.new_user().await;

        assert!(Referral::create_for_invitee(
            &harness.db,
            &user.id,
            &referrer.id,
            ReferralSource::Code
        )
        .await
        .expect("Failed to create referral"));
        user.update(
            &harness.db,
            PartialUser {
                referral_pending: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("Failed to mark the referral pending");

        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let notes = Channel::SavedMessages {
            id: ulid::Ulid::new().to_string(),
            user: user.id.clone(),
        };
        harness.db.insert_channel(&notes).await.expect("notes");

        let send = |channel_id: String, body: serde_json::Value| {
            harness
                .client
                .post(format!("/channels/{channel_id}/messages"))
                .header(Header::new("x-session-token", session.token.to_string()))
                .header(ContentType::JSON)
                .body(body.to_string())
                .dispatch()
        };

        let response = send(notes.id().to_string(), json!({ "content": "note" })).await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(referral_message_count(&harness, &user.id).await, 0);

        let response = send(channel.id().to_string(), json!({})).await;
        assert_ne!(response.status(), Status::Ok);
        assert_eq!(referral_message_count(&harness, &user.id).await, 0);

        let response = send(channel.id().to_string(), json!({ "content": "hello" })).await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(referral_message_count(&harness, &user.id).await, 1);
    }

    // Anti-spam: the same text sent to several strangers in DMs.
    //
    // Delta reads the cached global config, which keeps the detector off in
    // tests, so the `antispam_route_*` tests are ignored by default and run
    // with `REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true` and `--ignored`.
    // The observer is spawned off the request, so they poll for its result.

    /// The scam that prompted the detector: long enough to be fingerprinted
    const SCAM: &str = "Hi! I love your profile picture, can I use it for an art project \
                        for my client? I'll pay you and credit you.";

    /// A message that is only an invite link, as "Invite to server" sends
    const INVITE: &str = "https://app.sloga.gg/invite/abc";

    /// How long the spawned observer gets before a test gives up on it
    const OBSERVE_TIMEOUT: Duration = Duration::from_secs(5);

    /// How long a test watches for a flag that must NOT appear
    const OBSERVE_SETTLE: Duration = Duration::from_millis(1500);

    const OBSERVE_POLL: Duration = Duration::from_millis(100);

    /// Put `members` in one server (owned by someone else), so each pair may
    /// DM through the mutual server without being friends
    async fn share_server(harness: &TestHarness, members: &[&User]) {
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        for member in members {
            Member::create(&harness.db, &server, member, None)
                .await
                .expect("Failed to add test member");
        }
    }

    /// A DM between `a` and `b`, inserted directly so each test controls
    /// exactly which DMs exist
    async fn new_dm(harness: &TestHarness, a: &User, b: &User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: id.clone(),
                active: true,
                recipients: vec![a.id.clone(), b.id.clone()],
                last_message_id: None,
            })
            .await
            .expect("Failed to create test DM");
        id
    }

    /// Send `content` through the route; the status and the JSON body
    async fn send_as(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        content: &str,
    ) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/messages"))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": content }).to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response
            .into_json::<serde_json::Value>()
            .await
            .unwrap_or_default();
        (status, body)
    }

    /// Send `content` and expect it to be accepted; the new message's id
    async fn send_ok(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        content: &str,
    ) -> String {
        let (status, body) = send_as(harness, session, channel_id, content).await;
        assert_eq!(status, Status::Ok, "send to {channel_id} refused: {body}");
        body["_id"].as_str().expect("message id").to_string()
    }

    /// The guard the observer set on `user_id`, waiting for it
    async fn wait_for_dm_guard(harness: &TestHarness, user_id: &str) -> DmGuard {
        let deadline = Instant::now() + OBSERVE_TIMEOUT;
        loop {
            let user = harness.db.fetch_user(user_id).await.expect("user");
            if let Some(guard) = user.dm_guard {
                return guard;
            }

            assert!(
                Instant::now() < deadline,
                "no DM guard after {:?}",
                OBSERVE_TIMEOUT
            );
            tokio::time::sleep(OBSERVE_POLL).await;
        }
    }

    /// Watch `user_id` for a while and fail if a guard appears
    async fn assert_no_dm_guard(harness: &TestHarness, user_id: &str, context: &str) {
        let deadline = Instant::now() + OBSERVE_SETTLE;
        loop {
            let user = harness.db.fetch_user(user_id).await.expect("user");
            assert!(
                user.dm_guard.is_none(),
                "{}: the sender was flagged",
                context
            );

            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(OBSERVE_POLL).await;
        }
    }

    /// The report filed under `report_id`, waiting for it (the guard is
    /// claimed before the report is written)
    async fn wait_for_report(harness: &TestHarness, report_id: &str) -> Report {
        let deadline = Instant::now() + OBSERVE_TIMEOUT;
        loop {
            if let Ok(report) = harness.db.fetch_report(report_id).await {
                return report;
            }

            assert!(
                Instant::now() < deadline,
                "no report {} after {:?}",
                report_id,
                OBSERVE_TIMEOUT
            );
            tokio::time::sleep(OBSERVE_POLL).await;
        }
    }

    /// Pause `user` the way the detector does, without running it
    async fn pause_dms(harness: &TestHarness, user: &User) {
        let guard = DmGuard {
            report_id: ulid::Ulid::new().to_string(),
            flagged_at: Timestamp::now_utc(),
            paused: true,
            cleared_at: None,
            recipients: 3,
            fingerprint: "test".into(),
        };
        assert!(
            harness
                .db
                .claim_dm_guard(&user.id, &guard, Timestamp::now_utc())
                .await
                .expect("Failed to claim the DM guard"),
            "precondition: the guard was claimed"
        );
    }

    async fn dm_message_count(harness: &TestHarness, channel_id: &str) -> usize {
        harness
            .db
            .fetch_messages(MessageQuery {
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
            .expect("Failed to fetch DM messages")
            .len()
    }

    /// The third stranger who got the same text and never answered files an
    /// automated report and pauses the sender, whose next new stranger is
    /// then refused.
    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_third_silent_stranger_files_report_and_pauses() {
        crate::util::test::rt()
            .block_on(antispam_route_third_silent_stranger_files_report_and_pauses_case())
    }

    async fn antispam_route_third_silent_stranger_files_report_and_pauses_case() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let (_, session, sender) = harness.new_user().await;
        let mut strangers = Vec::new();
        for _ in 0..4 {
            strangers.push(harness.new_user().await.2);
        }
        let mut members: Vec<&User> = strangers.iter().collect();
        members.push(&sender);
        share_server(&harness, &members).await;

        let mut sent = Vec::new();
        for stranger in &strangers[..3] {
            let dm = new_dm(&harness, &sender, stranger).await;
            sent.push(send_ok(&harness, &session, &dm, SCAM).await);
        }

        let guard = wait_for_dm_guard(&harness, &sender.id).await;
        assert!(guard.paused, "the default config pauses");
        assert_eq!(guard.recipients, 3);
        assert!(
            harness
                .db
                .fetch_user(&sender.id)
                .await
                .expect("user")
                .is_dm_paused(),
            "the sender is paused"
        );

        let report = wait_for_report(&harness, &guard.report_id).await;
        assert_eq!(report.author_id, SYSTEM_USER_ID);
        match &report.content {
            v0::ReportedContent::User {
                id,
                report_reason,
                message_id,
            } => {
                assert_eq!(id, &sender.id, "the report is about the sender");
                assert_eq!(*report_reason, v0::UserReportReason::SpamAbuse);
                assert!(
                    message_id
                        .as_ref()
                        .is_some_and(|message| sent.contains(message)),
                    "the report points at one of the copies, got {:?}",
                    message_id
                );
            }
            other => panic!("expected a user report, got {:?}", other),
        }

        // A fourth stranger who never wrote is now out of reach
        let dm = new_dm(&harness, &sender, &strangers[3]).await;
        let (status, body) = send_as(&harness, &session, &dm, SCAM).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "DirectMessagesPaused");
        assert_eq!(dm_message_count(&harness, &dm).await, 0, "nothing stored");
    }

    /// The same text to friends and an invite link to strangers are normal
    /// use, and never flag. Ends with the scam to the same strangers, which
    /// does flag: proof the detector ran in this test at all.
    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_friends_and_invites_not_flagged() {
        crate::util::test::rt().block_on(antispam_route_friends_and_invites_not_flagged_case())
    }

    async fn antispam_route_friends_and_invites_not_flagged_case() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let (_, session, mut sender) = harness.new_user().await;
        let mut friends = Vec::new();
        let mut strangers = Vec::new();
        for _ in 0..3 {
            friends.push(harness.new_user().await.2);
            strangers.push(harness.new_user().await.2);
        }
        let mut members: Vec<&User> = friends.iter().chain(strangers.iter()).collect();
        members.push(&sender);
        share_server(&harness, &members).await;

        for friend in &mut friends {
            sender
                .apply_relationship(
                    &harness.db,
                    friend,
                    RelationshipStatus::Friend,
                    RelationshipStatus::Friend,
                    None,
                )
                .await
                .expect("friendship");
        }

        for friend in &friends {
            let dm = new_dm(&harness, &sender, friend).await;
            send_ok(&harness, &session, &dm, SCAM).await;
        }

        let mut stranger_dms = Vec::new();
        for stranger in &strangers {
            let dm = new_dm(&harness, &sender, stranger).await;
            send_ok(&harness, &session, &dm, INVITE).await;
            stranger_dms.push(dm);
        }

        assert_no_dm_guard(&harness, &sender.id, "friends and invite links").await;

        // Control: the same strangers, the scam this time
        for dm in &stranger_dms {
            send_ok(&harness, &session, dm, SCAM).await;
        }

        let guard = wait_for_dm_guard(&harness, &sender.id).await;
        assert_eq!(guard.recipients, 3, "only the strangers count");
    }

    /// A stranger who writes back is a conversation, not a target: it drops
    /// out of the count, and the flag needs three others who stayed silent.
    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_reply_removes_that_peer() {
        crate::util::test::rt().block_on(antispam_route_reply_removes_that_peer_case())
    }

    async fn antispam_route_reply_removes_that_peer_case() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let (_, session, sender) = harness.new_user().await;
        let (_, replier_session, replier) = harness.new_user().await;
        let mut silent = Vec::new();
        for _ in 0..3 {
            silent.push(harness.new_user().await.2);
        }
        let mut members: Vec<&User> = silent.iter().collect();
        members.push(&sender);
        members.push(&replier);
        share_server(&harness, &members).await;

        let replier_dm = new_dm(&harness, &sender, &replier).await;
        send_ok(&harness, &session, &replier_dm, SCAM).await;
        send_ok(
            &harness,
            &replier_session,
            &replier_dm,
            "sure, what is it for?",
        )
        .await;

        let first_dm = new_dm(&harness, &sender, &silent[0]).await;
        send_ok(&harness, &session, &first_dm, SCAM).await;
        let second_dm = new_dm(&harness, &sender, &silent[1]).await;
        send_ok(&harness, &session, &second_dm, SCAM).await;

        assert_no_dm_guard(&harness, &sender.id, "one of three replied").await;

        let third_dm = new_dm(&harness, &sender, &silent[2]).await;
        send_ok(&harness, &session, &third_dm, SCAM).await;

        let guard = wait_for_dm_guard(&harness, &sender.id).await;
        assert_eq!(guard.recipients, 3, "the replier is not counted");
    }

    /// A paused sender cannot reach a stranger who never wrote (and nothing is
    /// stored), but can keep talking to one who did.
    #[test]
    #[ignore = "needs REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"]
    fn antispam_route_paused_sender_refused_but_replied_peer_allowed() {
        crate::util::test::rt()
            .block_on(antispam_route_paused_sender_refused_but_replied_peer_allowed_case())
    }

    async fn antispam_route_paused_sender_refused_but_replied_peer_allowed_case() {
        assert!(
            config().await.features.antispam.dm_dupe_enabled,
            "run with REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED=true"
        );

        let harness = TestHarness::new().await;
        let (_, session, sender) = harness.new_user().await;
        let (_, _, silent) = harness.new_user().await;
        let (_, chatty_session, chatty) = harness.new_user().await;
        share_server(&harness, &[&sender, &silent, &chatty]).await;

        let silent_dm = new_dm(&harness, &sender, &silent).await;
        let chatty_dm = new_dm(&harness, &sender, &chatty).await;
        send_ok(
            &harness,
            &chatty_session,
            &chatty_dm,
            "hey, saw you in the server",
        )
        .await;

        pause_dms(&harness, &sender).await;

        let (status, body) = send_as(&harness, &session, &silent_dm, "hi").await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "DirectMessagesPaused");
        assert_eq!(
            dm_message_count(&harness, &silent_dm).await,
            0,
            "nothing stored"
        );

        send_ok(&harness, &session, &chatty_dm, "hi").await;
    }

    /// `dm_dupe_enabled = false` is the kill switch: it lifts every standing
    /// pause, so a paused sender reaches a silent stranger again.
    #[test]
    fn antispam_kill_switch_lifts_pause_on_send() {
        crate::util::test::rt().block_on(antispam_kill_switch_lifts_pause_on_send_case())
    }

    async fn antispam_kill_switch_lifts_pause_on_send_case() {
        assert!(
            !config().await.features.antispam.dm_dupe_enabled,
            "precondition: the test config keeps the detector off"
        );

        let harness = TestHarness::new().await;
        let (_, session, sender) = harness.new_user().await;
        let (_, _, silent) = harness.new_user().await;
        share_server(&harness, &[&sender, &silent]).await;

        let dm = new_dm(&harness, &sender, &silent).await;
        pause_dms(&harness, &sender).await;
        assert!(
            harness
                .db
                .fetch_user(&sender.id)
                .await
                .expect("user")
                .is_dm_paused(),
            "precondition: the sender is paused"
        );

        send_ok(&harness, &session, &dm, SCAM).await;
        assert_eq!(dm_message_count(&harness, &dm).await, 1);
    }

    // Encrypted-only chats: a plain write into a direct message or group
    // that involves an encrypted-only account, or into a group marked
    // encrypted-only, is refused before anything is stored. The helpers
    // below are shared with the tests of the other plain write routes.

    /// Turn the Encrypted-only setting on or off for `user` by writing the
    /// stored field directly (the setting's own route is tested elsewhere)
    pub async fn set_e2ee_only(harness: &TestHarness, user: &mut User, value: bool) {
        user.update(
            &harness.db,
            PartialUser {
                e2ee_only: Some(value),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("Failed to set e2ee_only");
        assert_eq!(
            harness
                .db
                .fetch_user(&user.id)
                .await
                .expect("user")
                .e2ee_only,
            value,
            "the stored flag"
        );
    }

    /// Two accounts who share a server, so either may write to the other
    /// without being friends, and the direct message between them: the
    /// author's session and account, the peer's, and the DM
    pub async fn e2ee_dm(harness: &TestHarness) -> (Session, User, Session, User, Channel) {
        let (_, author_session, author) = harness.new_user().await;
        let (_, peer_session, peer) = harness.new_user().await;
        share_server(harness, &[&author, &peer]).await;
        let dm = Channel::create_dm(&harness.db, &author, &peer)
            .await
            .expect("Failed to create test DM");
        assert!(
            matches!(dm, Channel::DirectMessage { .. }),
            "not a DM: {dm:?}"
        );
        (author_session, author, peer_session, peer, dm)
    }

    /// A group owned by `owner` with `member` in it, marked encrypted-only.
    /// Stored directly: how a group comes to be marked is tested elsewhere.
    pub async fn e2ee_marked_group(harness: &TestHarness, owner: &User, member: &User) -> Channel {
        let group = Channel::Group {
            id: ulid::Ulid::new().to_string(),
            name: "Encrypted".to_string(),
            owner: owner.id.clone(),
            description: None,
            recipients: vec![owner.id.clone(), member.id.clone()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: true,
        };
        harness
            .db
            .insert_channel(&group)
            .await
            .expect("Failed to store the test group");
        group
    }

    /// An unclaimed file in the `attachments` bucket uploaded by `uploader`,
    /// as Autumn leaves an upload
    pub async fn e2ee_upload(harness: &TestHarness, uploader: &User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_attachment(&revolt_database::File {
                id: id.clone(),
                tag: "attachments".to_string(),
                filename: "plain.png".to_string(),
                hash: None,
                uploaded_at: Some(Timestamp::now_utc()),
                uploader_id: Some(uploader.id.clone()),
                used_for: None,
                deleted: None,
                reported: None,
                metadata: revolt_database::Metadata::File,
                content_type: "application/octet-stream".to_string(),
                size: 10,
                message_id: None,
                user_id: None,
                server_id: None,
                object_id: None,
            })
            .await
            .expect("Failed to store the test attachment");
        id
    }

    /// Whether a refusal released `attachment`: never claimed, and marked
    /// deleted for the deletion sweep
    pub async fn e2ee_released(harness: &TestHarness, attachment: &str) -> bool {
        let file = harness
            .db
            .fetch_attachment("attachments", attachment)
            .await
            .expect("the attachment");
        file.used_for.is_none() && file.deleted == Some(true)
    }

    /// How many messages `channel_id` holds (up to ten)
    pub async fn e2ee_messages_in(harness: &TestHarness, channel_id: &str) -> usize {
        dm_message_count(harness, channel_id).await
    }

    /// `method` on `path` as `session`, with `body` as JSON when there is
    /// one. The status and the JSON body (`Null` when there is none).
    pub async fn e2ee_request(
        harness: &TestHarness,
        method: rocket::http::Method,
        path: &str,
        session: &Session,
        body: Option<&serde_json::Value>,
    ) -> (Status, serde_json::Value) {
        let mut request = harness
            .client
            .req(method, path.to_string())
            .header(Header::new("x-session-token", session.token.to_string()));
        if let Some(body) = body {
            request = request.header(ContentType::JSON).body(body.to_string());
        }
        let response = request.dispatch().await;
        let status = response.status();
        let body = response
            .into_json::<serde_json::Value>()
            .await
            .unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    /// The refusal of a plain write, naming `side`
    #[track_caller]
    pub fn assert_encryption_required(
        answer: &(Status, serde_json::Value),
        side: &str,
        case: &str,
    ) {
        assert_eq!(answer.0, Status::Forbidden, "{case}: {}", answer.1);
        assert_eq!(
            answer.1["type"], "EncryptionRequired",
            "{case}: {}",
            answer.1
        );
        assert_eq!(answer.1["side"], side, "{case}: {}", answer.1);
    }

    #[track_caller]
    pub fn assert_accepted(answer: &(Status, serde_json::Value), case: &str) {
        assert_eq!(answer.0, Status::Ok, "{case}: {}", answer.1);
    }

    /// A plain send into a direct message or group is refused for each
    /// side, and leaves nothing behind: no message, the files it named
    /// released, the nonce unspent. Server channels and Saved Notes still
    /// take the encrypted-only author's messages. Control: with the flags
    /// lifted the same request, nonce included, is sent.
    #[test]
    fn e2ee_only_send_refused_without_side_effects() {
        crate::util::test::rt()
            .block_on(Box::pin(e2ee_only_send_refused_without_side_effects_case()))
    }

    async fn e2ee_only_send_refused_without_side_effects_case() {
        use rocket::http::Method;

        let harness = TestHarness::new().await;
        let (author_session, mut author, peer_session, mut peer, dm) = e2ee_dm(&harness).await;
        let group = e2ee_marked_group(&harness, &author, &peer).await;
        let dm_path = format!("/channels/{}/messages", dm.id());
        let group_path = format!("/channels/{}/messages", group.id());
        let plain = json!({ "content": "plain", "nonce": ulid::Ulid::new().to_string() });

        // The author is encrypted-only
        set_e2ee_only(&harness, &mut author, true).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&plain),
        )
        .await;
        assert_encryption_required(&answer, "sender", "an encrypted-only author");

        // The files a refused send named are released
        let attachment = e2ee_upload(&harness, &author).await;
        let media = e2ee_upload(&harness, &author).await;
        let with_files = json!({
            "content": "plain",
            "attachments": [attachment],
            "embeds": [{ "title": "embed", "media": media }]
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

        // Server channels and Saved Notes are not affected
        let (server, _) = harness.new_server(&author).await;
        let channel = harness.new_channel(&server).await;
        let saved = Channel::SavedMessages {
            id: ulid::Ulid::new().to_string(),
            user: author.id.clone(),
        };
        harness
            .db
            .insert_channel(&saved)
            .await
            .expect("Failed to store Saved Notes");
        for (channel_id, case) in [
            (channel.id(), "a server channel"),
            (saved.id(), "Saved Notes"),
        ] {
            let answer = e2ee_request(
                &harness,
                Method::Post,
                &format!("/channels/{channel_id}/messages"),
                &author_session,
                Some(&json!({ "content": "plain" })),
            )
            .await;
            assert_accepted(&answer, case);
        }

        // The peer is encrypted-only: the author is refused for the
        // recipient, and the peer writing back is refused as the sender
        set_e2ee_only(&harness, &mut author, false).await;
        set_e2ee_only(&harness, &mut peer, true).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&plain),
        )
        .await;
        assert_encryption_required(&answer, "recipient", "an encrypted-only peer");
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &peer_session,
            Some(&json!({ "content": "plain" })),
        )
        .await;
        assert_encryption_required(&answer, "sender", "the encrypted-only peer writing back");

        // A marked group refuses everyone
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &group_path,
            &author_session,
            Some(&plain),
        )
        .await;
        assert_encryption_required(&answer, "group", "a marked group");

        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 0, "the DM");
        assert_eq!(e2ee_messages_in(&harness, group.id()).await, 0, "the group");

        // Control: no flags, the same request and nonce
        set_e2ee_only(&harness, &mut peer, false).await;
        let answer = e2ee_request(
            &harness,
            Method::Post,
            &dm_path,
            &author_session,
            Some(&plain),
        )
        .await;
        assert_accepted(&answer, "no flags, the refused requests' nonce");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 1);
    }

    /// With `only_enforced = false` the same sends go through: the flags
    /// stay stored, the refusals are lifted
    #[test]
    fn e2ee_only_send_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee.only_enforced = false;
            })
            .await;
            Box::pin(e2ee_only_send_allowed_when_not_enforced_case()).await
        })
    }

    async fn e2ee_only_send_allowed_when_not_enforced_case() {
        use rocket::http::Method;

        assert!(
            !config().await.features.e2ee.only_enforced,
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
                &format!("/channels/{channel_id}/messages"),
                session,
                Some(&json!({ "content": "plain" })),
            )
            .await;
            assert_accepted(&answer, case);
        }

        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 2);
        assert_eq!(e2ee_messages_in(&harness, group.id()).await, 1);
    }

    // Timed (disappearing) messages: 1:1 DMs only, deadline from the
    // server clock, an expiry row per message, never set by a client.

    /// POST `body` to `/channels/{channel_id}/messages` as `session`
    async fn post_send(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        body: serde_json::Value,
    ) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/messages"))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response
            .into_json::<serde_json::Value>()
            .await
            .unwrap_or_default();
        (status, body)
    }

    fn timed_body(ttl_s: u32) -> serde_json::Value {
        json!({ "content": "timed", "ephemeral": { "ttl_s": ttl_s } })
    }

    fn assert_ephemeral_refused(answer: &(Status, serde_json::Value), reason: &str, case: &str) {
        assert_eq!(answer.0, Status::BadRequest, "{case}: {}", answer.1);
        assert_eq!(answer.1["type"], "FailedValidation", "{case}: {}", answer.1);
        assert_eq!(answer.1["error"], reason, "{case}: {}", answer.1);
    }

    /// Two users who may DM (a shared server) and their DM
    async fn dm_pair(harness: &TestHarness) -> (Session, User, User, String) {
        let (_, session, sender) = harness.new_user().await;
        let (_, _, peer) = harness.new_user().await;
        share_server(harness, &[&sender, &peer]).await;
        let dm = new_dm(harness, &sender, &peer).await;
        (session, sender, peer, dm)
    }

    /// Accepted in a 1:1 DM: the answer, the stored row and the live
    /// `Message` event carry the same server-clock deadline, and the expiry
    /// row matches the message
    #[test]
    fn ephemeral_send_in_a_dm_is_stored_with_its_expiry() {
        crate::util::test::rt().block_on(ephemeral_send_in_a_dm_is_stored_with_its_expiry_case())
    }

    async fn ephemeral_send_in_a_dm_is_stored_with_its_expiry_case() {
        let mut harness = TestHarness::new().await;
        let (session, _, _, dm) = dm_pair(&harness).await;

        let before = Timestamp::now_utc();
        let answer = post_send(&harness, &session, &dm, timed_body(30)).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        let message: v0::Message = serde_json::from_value(answer.1.clone()).expect("a message");
        let expires_at = message
            .ephemeral
            .as_ref()
            .expect("the answer carries the deadline")
            .expires_at;
        let low = before + revolt_database::iso8601_timestamp::Duration::seconds(30);
        let high = low + revolt_database::iso8601_timestamp::Duration::seconds(2);
        assert!(
            low <= expires_at && expires_at <= high,
            "{expires_at:?} outside [{low:?}, {high:?}]"
        );
        // The RESPONSE itself carries the deadline (a client deletes a
        // timed send whose answer lacks it), as exactly
        // `"ephemeral": { "expires_at": "<ISO>" }`
        eprintln!("S2W1_RESPONSE_JSON {}", answer.1);
        assert_eq!(
            answer.1["ephemeral"],
            json!({ "expires_at": expires_at.format().to_string() }),
            "the response body: {}",
            answer.1
        );

        let stored = harness.db.fetch_message(&message.id).await.expect("stored");
        assert_eq!(
            stored.ephemeral.map(|ephemeral| ephemeral.expires_at),
            Some(expires_at)
        );

        let expiry = harness
            .db
            .fetch_message_expiry(&message.id)
            .await
            .expect("the expiry row");
        assert_eq!(expiry.id, message.id);
        assert_eq!(expiry.channel, dm);
        assert_eq!(expiry.expires_at, expires_at);
        assert_eq!(expiry.state, MessageExpiryState::Pending);

        let event = harness
            .wait_for_event(&dm, |event| match event {
                EventV1::Message(live) => live.id == message.id,
                _ => false,
            })
            .await;
        // The live MessageCreate payload as clients receive it (JSON)
        let live = serde_json::to_value(&event).expect("the event as JSON");
        eprintln!("S2W1_EVENT_JSON {live}");
        assert_eq!(live["type"], "Message", "{live}");
        assert_eq!(live["_id"], json!(message.id), "{live}");
        assert_eq!(
            live["ephemeral"],
            json!({ "expires_at": expires_at.format().to_string() }),
            "the live event carries the deadline: {live}"
        );
        match event {
            EventV1::Message(live) => assert_eq!(
                live.ephemeral,
                Some(v0::MessageEphemeral { expires_at }),
                "the live event carries the deadline"
            ),
            _ => unreachable!(),
        }
    }

    /// Refused at the route with the stated reason, and nothing stored:
    /// out-of-range timers, a group DM, a server channel, saved messages,
    /// a masquerade, and any client attempt to name the deadline itself
    #[test]
    fn ephemeral_send_refusals() {
        crate::util::test::rt().block_on(ephemeral_send_refusals_case())
    }

    async fn ephemeral_send_refusals_case() {
        let harness = TestHarness::new().await;
        let (session, sender, peer, dm) = dm_pair(&harness).await;
        let only_dms = "ephemeral messages are only available in direct messages";

        for ttl_s in [4, 3601] {
            assert_ephemeral_refused(
                &post_send(&harness, &session, &dm, timed_body(ttl_s)).await,
                "ephemeral.ttl_s must be between 5 and 3600",
                &format!("ttl_s {ttl_s}"),
            );
        }
        for ttl_s in [5, 3600] {
            let answer = post_send(&harness, &session, &dm, timed_body(ttl_s)).await;
            assert_eq!(answer.0, Status::Ok, "ttl_s {ttl_s}: {}", answer.1);
        }
        assert_eq!(dm_message_count(&harness, &dm).await, 2, "only the two in range");

        assert_ephemeral_refused(
            &post_send(
                &harness,
                &session,
                &dm,
                json!({ "content": "x", "masquerade": { "name": "someone" }, "ephemeral": { "ttl_s": 60 } }),
            )
            .await,
            "ephemeral messages cannot use a masquerade",
            "masquerade",
        );

        for body in [
            json!({ "content": "x", "ephemeral": { "ttl_s": 60, "expires_at": "2099-01-01T00:00:00.000Z" } }),
            json!({ "content": "x", "ephemeral": { "expires_at": "2099-01-01T00:00:00.000Z" } }),
        ] {
            let answer = post_send(&harness, &session, &dm, body.clone()).await;
            assert_ne!(answer.0, Status::Ok, "a client deadline was accepted: {body}");
        }
        assert_eq!(dm_message_count(&harness, &dm).await, 2, "nothing more stored");

        let group = Channel::Group {
            id: ulid::Ulid::new().to_string(),
            name: "group".to_string(),
            owner: sender.id.clone(),
            description: None,
            recipients: vec![sender.id.clone(), peer.id.clone()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: false,
        };
        harness.db.insert_channel(&group).await.expect("group");
        assert_ephemeral_refused(
            &post_send(&harness, &session, group.id(), timed_body(60)).await,
            only_dms,
            "group DM",
        );

        let (server, _) = harness.new_server(&sender).await;
        let channel = harness.new_channel(&server).await;
        assert_ephemeral_refused(
            &post_send(&harness, &session, channel.id(), timed_body(60)).await,
            only_dms,
            "server channel",
        );

        let notes = Channel::SavedMessages {
            id: ulid::Ulid::new().to_string(),
            user: sender.id.clone(),
        };
        harness.db.insert_channel(&notes).await.expect("notes");
        assert_ephemeral_refused(
            &post_send(&harness, &session, notes.id(), timed_body(60)).await,
            only_dms,
            "saved messages",
        );

        for channel_id in [group.id(), channel.id(), notes.id()] {
            assert_eq!(dm_message_count(&harness, channel_id).await, 0, "{channel_id}");
        }

        // A scheduled send refuses the timer before anything is stored
        let response = harness
            .client
            .post(format!("/channels/{dm}/scheduled_messages"))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "later",
                    "ephemeral": { "ttl_s": 60 },
                    "scheduled_at": Timestamp::now_utc()
                        .duration_since(Timestamp::UNIX_EPOCH)
                        .whole_milliseconds() as i64
                        + 120_000
                })
                .to_string(),
            )
            .dispatch()
            .await;
        let status = response.status();
        let body = response
            .into_json::<serde_json::Value>()
            .await
            .unwrap_or_default();
        assert_ephemeral_refused(
            &(status, body),
            "ephemeral messages cannot be scheduled",
            "scheduled",
        );
        assert!(harness
            .db
            .fetch_scheduled_messages_by_author(&dm, &sender.id)
            .await
            .expect("scheduled rows")
            .is_empty());
    }

    /// An edit can neither set nor clear the deadline: `DataEditMessage` has
    /// no such field, so whatever a client sends under that name is ignored
    #[test]
    fn edit_cannot_set_or_clear_ephemeral() {
        crate::util::test::rt().block_on(edit_cannot_set_or_clear_ephemeral_case())
    }

    async fn edit_cannot_set_or_clear_ephemeral_case() {
        let harness = TestHarness::new().await;
        let (session, _, _, dm) = dm_pair(&harness).await;

        let timed = post_send(&harness, &session, &dm, timed_body(60)).await;
        assert_eq!(timed.0, Status::Ok, "{}", timed.1);
        let timed_id = timed.1["_id"].as_str().expect("an id").to_string();
        let plain = post_send(&harness, &session, &dm, json!({ "content": "plain" })).await;
        assert_eq!(plain.0, Status::Ok, "{}", plain.1);
        let plain_id = plain.1["_id"].as_str().expect("an id").to_string();

        let before_timed = harness.db.fetch_message(&timed_id).await.unwrap().ephemeral;
        assert!(before_timed.is_some());

        for (id, body) in [
            (&timed_id, json!({ "content": "edited", "ephemeral": null })),
            (&timed_id, json!({ "content": "edited", "ephemeral": { "expires_at": "2099-01-01T00:00:00.000Z" } })),
            (&plain_id, json!({ "content": "edited", "ephemeral": { "expires_at": "2099-01-01T00:00:00.000Z" } })),
            (&plain_id, json!({ "content": "edited", "ephemeral": { "ttl_s": 60 } })),
        ] {
            let response = harness
                .client
                .patch(format!("/channels/{dm}/messages/{id}"))
                .header(Header::new("x-session-token", session.token.to_string()))
                .header(ContentType::JSON)
                .body(body.to_string())
                .dispatch()
                .await;
            let status = response.status();
            assert_eq!(status, Status::Ok, "edit {body}");
        }

        assert_eq!(
            harness.db.fetch_message(&timed_id).await.unwrap().ephemeral,
            before_timed,
            "an edit never clears or moves the deadline"
        );
        assert_eq!(
            harness.db.fetch_message(&plain_id).await.unwrap().ephemeral,
            None,
            "an edit never sets one"
        );
        assert!(harness.db.fetch_message_expiry(&plain_id).await.is_err());
    }
}

/// The protected-channel send (design 7.3). Every flag case is its own
/// `#[test]`: `overwrite_config` runs once per process (nextest).
#[cfg(test)]
mod protected_tests {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        Bot, Channel, MessageFilter, MessageQuery, MessageTimePeriod, MlsCommit, MlsCommitOutcome,
        MlsGroup, MlsMemberDevice, PartialChannel, ProtectedBlobState, ProtectedChannelBlob,
        Session, User,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::{check_protected_send, IdempotencyHeader};
    use crate::routes::mls::text::text_group_id;
    use crate::util::test::{ProtectedChannel, TestE2EEDevice, TestHarness, MEMBER_DEVICE_SEED};

    fn session_auth(session: &Session) -> Header<'static> {
        Header::new("x-session-token", session.token.to_string())
    }

    fn bot_auth(bot: &Bot) -> Header<'static> {
        Header::new("x-bot-token", bot.token.to_string())
    }

    /// POST a send, with a fresh `Idempotency-Key` header when `with_key`
    /// (a fresh one, so the existing guard's cache never answers first).
    /// Returns the status and the JSON body (`Null` when there is none).
    async fn send(
        harness: &TestHarness,
        auth: Header<'static>,
        channel_id: &str,
        body: &Value,
        with_key: bool,
    ) -> (Status, Value) {
        let mut request = harness
            .client
            .post(format!("/channels/{channel_id}/messages"))
            .header(auth)
            .header(ContentType::JSON)
            .body(body.to_string());
        if with_key {
            request = request.header(Header::new("Idempotency-Key", Ulid::new().to_string()));
        }
        let response = request.dispatch().await;
        let status = response.status();
        let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
        (status, body)
    }

    fn encrypted_send(payload: v0::EncryptedPayload) -> Value {
        json!({ "nonce": Ulid::new().to_string(), "encrypted": payload })
    }

    fn assert_sent(answer: &(Status, Value), case: &str) {
        assert_eq!(answer.0, Status::Ok, "{case}: {}", answer.1);
    }

    fn assert_refused(answer: &(Status, Value), status: Status, error: &str, case: &str) {
        assert_eq!(answer.0, status, "{case}: {}", answer.1);
        assert_eq!(answer.1["type"], error, "{case}: {}", answer.1);
    }

    fn assert_field(answer: &(Status, Value), field: &str, case: &str) {
        assert_refused(answer, Status::BadRequest, "ProtectedFieldRefused", case);
        assert_eq!(answer.1["field"], field, "{case}: {}", answer.1);
    }

    fn assert_resecuring(answer: &(Status, Value), reason: &str, case: &str) {
        assert_refused(answer, Status::Conflict, "ProtectedChannelResecuring", case);
        assert_eq!(answer.1["reason"], reason, "{case}: {}", answer.1);
    }

    fn random_group_id() -> String {
        format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0)
    }

    /// `group` after an Add of `device` at the next epoch, committed by
    /// `committer`, through the database primitive
    async fn add_device(
        harness: &TestHarness,
        group: &MlsGroup,
        committer: &TestE2EEDevice,
        device: &TestE2EEDevice,
    ) -> MlsGroup {
        let db = &harness.db;
        let hash = db
            .fetch_seat_list(&group.channel_id)
            .await
            .expect("the seat list")
            .expect("a stored seat list")
            .commit_ad_sha256()
            .expect("its AD hash");
        let epoch = group.current_epoch + 1;
        let commit = MlsCommit {
            id: MlsCommit::composite_id(&group.id, epoch),
            group_id: group.id.clone(),
            epoch,
            committer: MlsMemberDevice {
                user_id: committer.user_id.clone(),
                device_id: committer.device_id.clone(),
            },
            commit: STANDARD_NO_PAD.encode(b"add"),
            size: 3,
            added: vec![MlsMemberDevice {
                user_id: device.user_id.clone(),
                device_id: device.device_id.clone(),
            }],
            removed: vec![],
            created_at: Timestamp::now_utc(),
            rejoin_intents: vec![],
            removed_reasons: vec![],
            welcome: None,
            history_visible: None,
            added_protocols: vec![],
        };
        let outcome = db
            .insert_mls_text_commit(&commit, &hash, 0)
            .await
            .expect("the add");
        assert!(matches!(outcome, MlsCommitOutcome::Won), "{:?}", outcome);
        db.fetch_mls_group(&group.id)
            .await
            .expect("the grown group")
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

    struct Fixture {
        harness: TestHarness,
        protected: ProtectedChannel,
        /// Epoch 1: the owner's device and `member_device`
        group: MlsGroup,
        /// An unprotected channel of the same server
        ordinary: Channel,
        owner: User,
        owner_session: Session,
        member: User,
        member_session: Session,
        member_device: TestE2EEDevice,
        /// A server member with a bound device, not seated
        outsider_session: Session,
        outsider_device: TestE2EEDevice,
        /// Seated, a bound device that is not in the group
        loner_session: Session,
        loner_device: TestE2EEDevice,
        /// Seated, its device bound to some other session
        unbound_session: Session,
        unbound_device: TestE2EEDevice,
    }

    async fn fixture() -> Fixture {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, outsider_session, outsider) = harness.new_user().await;
        let (_, loner_session, loner) = harness.new_user().await;
        let (_, unbound_session, unbound) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member, &loner, &unbound])
            .await;
        harness.join_server(&protected.server, &outsider).await;
        let ordinary = harness.new_channel(&protected.server).await;

        let member_device = harness
            .new_e2ee_device(&member, &member_session.id, MEMBER_DEVICE_SEED)
            .await;
        let outsider_device = harness
            .new_e2ee_device(&outsider, &outsider_session.id, 0x40)
            .await;
        let loner_device = harness
            .new_e2ee_device(&loner, &loner_session.id, 0x50)
            .await;
        let unbound_device = harness
            .new_e2ee_device(&unbound, "some-other-session", 0x60)
            .await;

        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let group = add_device(&harness, &group, &protected.owner_device, &member_device).await;
        assert_eq!(group.current_epoch, 1);

        Fixture {
            harness,
            protected,
            group,
            ordinary,
            owner,
            owner_session,
            member,
            member_session,
            member_device,
            outsider_session,
            outsider_device,
            loner_session,
            loner_device,
            unbound_session,
            unbound_device,
        }
    }

    /// Every refusal in its 7.3 position, each case paired with a later
    /// failure so the earlier check is the one that answers
    #[test]
    fn protected_send_checks_run_in_the_design_order() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_checks_run_in_the_design_order_case(),
        ))
    }

    async fn protected_send_checks_run_in_the_design_order_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let valid = || encrypted_send(f.member_device.encrypted_payload(&f.group));

        // 1. the raw header, before the allowlist and the seat
        let answer = send(
            h,
            member.clone(),
            channel_id,
            &json!({ "content": "x" }),
            true,
        )
        .await;
        assert_field(&answer, "idempotency-key", "header + plaintext");
        assert_field(
            &send(h, member.clone(), channel_id, &valid(), true).await,
            "idempotency-key",
            "header + valid payload",
        );
        let outsider = session_auth(&f.outsider_session);
        let outsider_send = encrypted_send(f.outsider_device.encrypted_payload(&f.group));
        assert_field(
            &send(h, outsider.clone(), channel_id, &outsider_send, true).await,
            "idempotency-key",
            "header + unseated",
        );

        // 1. the allowlist, before the seat
        assert_field(
            &send(
                h,
                outsider.clone(),
                channel_id,
                &json!({ "content": "x" }),
                false,
            )
            .await,
            "content",
            "unseated + plaintext",
        );
        let mut with_replies = valid();
        with_replies["replies"] = json!([]);
        assert_field(
            &send(h, member.clone(), channel_id, &with_replies, false).await,
            "replies",
            "an empty replies array",
        );

        // 2. seated, before the session
        assert_refused(
            &send(h, outsider.clone(), channel_id, &outsider_send, false).await,
            Status::Forbidden,
            "NotSeated",
            "unseated, no header",
        );
        let outsider_as_owner =
            encrypted_send(f.protected.owner_device.encrypted_payload(&f.group));
        assert_refused(
            &send(h, outsider.clone(), channel_id, &outsider_as_owner, false).await,
            Status::Forbidden,
            "NotSeated",
            "unseated, someone else's device",
        );

        // 3. the bound session, before the group
        let unbound = session_auth(&f.unbound_session);
        let mut unbound_stale = f.unbound_device.encrypted_payload(&f.group);
        assert_refused(
            &send(
                h,
                unbound.clone(),
                channel_id,
                &encrypted_send(unbound_stale.clone()),
                false,
            )
            .await,
            Status::Unauthorized,
            "NotAuthenticated",
            "an unbound session",
        );
        unbound_stale.group_id = random_group_id();
        assert_refused(
            &send(
                h,
                unbound,
                channel_id,
                &encrypted_send(unbound_stale),
                false,
            )
            .await,
            Status::Unauthorized,
            "NotAuthenticated",
            "an unbound session + a stale group",
        );
        let member_as_owner = encrypted_send(f.protected.owner_device.encrypted_payload(&f.group));
        assert_refused(
            &send(h, member.clone(), channel_id, &member_as_owner, false).await,
            Status::Unauthorized,
            "NotAuthenticated",
            "another user's device",
        );

        // 4. the group, before the epoch
        let mut stale_group = f.member_device.encrypted_payload(&f.group);
        stale_group.group_id = random_group_id();
        assert_resecuring(
            &send(
                h,
                member.clone(),
                channel_id,
                &encrypted_send(stale_group.clone()),
                false,
            )
            .await,
            "stale_group",
            "a stale group",
        );
        stale_group.epoch = 0;
        assert_resecuring(
            &send(
                h,
                member.clone(),
                channel_id,
                &encrypted_send(stale_group),
                false,
            )
            .await,
            "stale_group",
            "a stale group + a stale epoch",
        );

        // 6. the epoch, before membership
        let mut stale_epoch = f.member_device.encrypted_payload(&f.group);
        stale_epoch.epoch = 0;
        assert_resecuring(
            &send(
                h,
                member.clone(),
                channel_id,
                &encrypted_send(stale_epoch),
                false,
            )
            .await,
            "stale_epoch",
            "a stale epoch",
        );
        let loner = session_auth(&f.loner_session);
        let mut loner_stale = f.loner_device.encrypted_payload(&f.group);
        loner_stale.epoch = 0;
        assert_resecuring(
            &send(
                h,
                loner.clone(),
                channel_id,
                &encrypted_send(loner_stale),
                false,
            )
            .await,
            "stale_epoch",
            "a stale epoch + not a member",
        );

        // 7. membership
        let loner_send = encrypted_send(f.loner_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(h, loner, channel_id, &loner_send, false).await,
            "not_member",
            "a device outside the group",
        );

        // No header, every check passed: sent and stored as ciphertext
        let answer = send(h, member, channel_id, &valid(), false).await;
        assert_sent(&answer, "a valid send");
        let message =
            h.db.fetch_message(answer.1["_id"].as_str().expect("an id"))
                .await
                .expect("the stored message");
        assert_eq!(message.author, f.member.id);
        assert!(message.content.is_none());
        let encrypted = message.encrypted.expect("the payload");
        assert_eq!(encrypted.group_id, f.group.id);
        assert_eq!(encrypted.sender_device_id, f.member_device.device_id);
    }

    /// A protected channel with no open Text group: `stale_group`
    #[test]
    fn protected_send_without_a_text_group_is_a_stale_group() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_without_a_text_group_is_a_stale_group_case(),
        ))
    }

    async fn protected_send_without_a_text_group_is_a_stale_group_case() {
        let f = fixture().await;
        let h = &f.harness;
        let (_, bare_owner_session, bare_owner) = h.new_user().await;
        let bare = h
            .new_protected_channel(&bare_owner, &bare_owner_session, &[&f.member])
            .await;

        let mut payload = f.member_device.encrypted_payload(&f.group);
        payload.group_id = text_group_id(bare.channel.id(), 0);
        payload.epoch = 0;
        assert_resecuring(
            &send(
                h,
                session_auth(&f.member_session),
                bare.channel.id(),
                &encrypted_send(payload),
                false,
            )
            .await,
            "stale_group",
            "no open text group",
        );
    }

    /// 5. A pending removal refuses every send, before the epoch and
    /// membership checks
    #[test]
    fn protected_send_waits_for_pending_removals() {
        crate::util::test::rt().block_on(Box::pin(protected_send_waits_for_pending_removals_case()))
    }

    async fn protected_send_waits_for_pending_removals_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let owner = session_auth(&f.owner_session);
        let owner_send = || encrypted_send(f.protected.owner_device.encrypted_payload(&f.group));

        assert_sent(
            &send(h, owner.clone(), channel_id, &owner_send(), false).await,
            "before the removal",
        );

        h.db.release_channel_seats_for_user(
            &f.member.id,
            Some(&f.protected.server.id),
            Timestamp::now_utc(),
        )
        .await
        .expect("release the member's seat");
        let group = h.db.fetch_mls_group(&f.group.id).await.expect("the group");
        assert!(group.has_pending_removal(&f.member.id));

        assert_resecuring(
            &send(h, owner.clone(), channel_id, &owner_send(), false).await,
            "pending_removal",
            "a pending removal",
        );
        let mut stale_epoch = f.protected.owner_device.encrypted_payload(&f.group);
        stale_epoch.epoch = 0;
        assert_resecuring(
            &send(h, owner, channel_id, &encrypted_send(stale_epoch), false).await,
            "pending_removal",
            "a pending removal + a stale epoch",
        );
        let loner_send = encrypted_send(f.loner_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(
                h,
                session_auth(&f.loner_session),
                channel_id,
                &loner_send,
                false,
            )
            .await,
            "pending_removal",
            "a pending removal + not a member",
        );
        let member_send = encrypted_send(f.member_device.encrypted_payload(&f.group));
        assert_refused(
            &send(
                h,
                session_auth(&f.member_session),
                channel_id,
                &member_send,
                false,
            )
            .await,
            Status::Forbidden,
            "NotSeated",
            "the removed member",
        );
    }

    /// The revocation pending pass, through the database primitive (6.3):
    /// a pending device entry, or `signer_lost` for the list signer's device
    async fn revoke_device(
        harness: &TestHarness,
        group: &MlsGroup,
        device: &TestE2EEDevice,
    ) -> MlsGroup {
        let touched = harness
            .db
            .add_pending_device_removal(&device.user_id, &device.device_id, Timestamp::now_utc())
            .await
            .expect("the pending pass");
        assert_eq!(touched, vec![group.channel_id.clone()]);
        let group = harness
            .db
            .fetch_mls_group(&group.id)
            .await
            .expect("the group");
        assert!(group.has_member(&device.user_id, &device.device_id));
        group
    }

    /// S2 step 5: a pending device entry refuses every send with
    /// `pending_removal`, before the epoch and membership checks
    #[test]
    fn protected_send_waits_for_pending_device_removals() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_waits_for_pending_device_removals_case(),
        ))
    }

    async fn protected_send_waits_for_pending_device_removals_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let owner = session_auth(&f.owner_session);
        let owner_send = || encrypted_send(f.protected.owner_device.encrypted_payload(&f.group));

        assert_sent(
            &send(h, owner.clone(), channel_id, &owner_send(), false).await,
            "before the revocation",
        );

        let group = revoke_device(h, &f.group, &f.member_device).await;
        assert_eq!(group.pending_device_removals.len(), 1);
        assert!(group.pending_removals.is_empty());
        assert_eq!(group.signer_lost, None);

        assert_resecuring(
            &send(h, owner.clone(), channel_id, &owner_send(), false).await,
            "pending_removal",
            "a pending device",
        );
        let mut stale_epoch = f.protected.owner_device.encrypted_payload(&f.group);
        stale_epoch.epoch = 0;
        assert_resecuring(
            &send(h, owner, channel_id, &encrypted_send(stale_epoch), false).await,
            "pending_removal",
            "a pending device + a stale epoch",
        );
        let loner_send = encrypted_send(f.loner_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(
                h,
                session_auth(&f.loner_session),
                channel_id,
                &loner_send,
                false,
            )
            .await,
            "pending_removal",
            "a pending device + not a member",
        );
        let member_send = encrypted_send(f.member_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(
                h,
                session_auth(&f.member_session),
                channel_id,
                &member_send,
                false,
            )
            .await,
            "pending_removal",
            "the pending device itself",
        );
    }

    /// S2 step 5: while the list signer's device is lost every send is
    /// refused with `owner_device_lost`, before the epoch and membership
    /// checks
    #[test]
    fn protected_send_pauses_while_the_signer_is_lost() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_pauses_while_the_signer_is_lost_case(),
        ))
    }

    async fn protected_send_pauses_while_the_signer_is_lost_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let member_send = || encrypted_send(f.member_device.encrypted_payload(&f.group));

        assert_sent(
            &send(h, member.clone(), channel_id, &member_send(), false).await,
            "before the revocation",
        );

        let group = revoke_device(h, &f.group, &f.protected.owner_device).await;
        let lost = group.signer_lost.as_ref().expect("signer_lost");
        assert_eq!(lost.device_id, f.protected.owner_device.device_id);
        assert!(group.pending_removals.is_empty());
        assert!(group.pending_device_removals.is_empty());

        assert_resecuring(
            &send(h, member.clone(), channel_id, &member_send(), false).await,
            "owner_device_lost",
            "the signer's device lost",
        );
        let mut stale_epoch = f.member_device.encrypted_payload(&f.group);
        stale_epoch.epoch = 0;
        assert_resecuring(
            &send(h, member, channel_id, &encrypted_send(stale_epoch), false).await,
            "owner_device_lost",
            "the signer's device lost + a stale epoch",
        );
        let loner_send = encrypted_send(f.loner_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(
                h,
                session_auth(&f.loner_session),
                channel_id,
                &loner_send,
                false,
            )
            .await,
            "owner_device_lost",
            "the signer's device lost + not a member",
        );
        let owner_send = encrypted_send(f.protected.owner_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(
                h,
                session_auth(&f.owner_session),
                channel_id,
                &owner_send,
                false,
            )
            .await,
            "owner_device_lost",
            "the lost device itself",
        );
    }

    /// S2 step 5 order: `owner_device_lost` answers before
    /// `pending_removal`, for a pending device and a pending user alike
    #[test]
    fn protected_send_signer_lost_answers_before_pending_removal() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_signer_lost_answers_before_pending_removal_case(),
        ))
    }

    async fn protected_send_signer_lost_answers_before_pending_removal_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let owner = session_auth(&f.owner_session);
        let owner_send = || encrypted_send(f.protected.owner_device.encrypted_payload(&f.group));

        revoke_device(h, &f.group, &f.member_device).await;
        let group = revoke_device(h, &f.group, &f.protected.owner_device).await;
        assert_eq!(group.pending_device_removals.len(), 1);
        assert!(group.signer_lost.is_some());

        let member_send = encrypted_send(f.member_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(
                h,
                session_auth(&f.member_session),
                channel_id,
                &member_send,
                false,
            )
            .await,
            "owner_device_lost",
            "a pending device + the signer's device lost (member)",
        );
        assert_resecuring(
            &send(h, owner.clone(), channel_id, &owner_send(), false).await,
            "owner_device_lost",
            "a pending device + the signer's device lost (owner)",
        );

        h.db.release_channel_seats_for_user(
            &f.member.id,
            Some(&f.protected.server.id),
            Timestamp::now_utc(),
        )
        .await
        .expect("release the member's seat");
        let group = h.db.fetch_mls_group(&f.group.id).await.expect("the group");
        assert!(group.has_pending_removal(&f.member.id));
        assert!(group.signer_lost.is_some());
        assert_resecuring(
            &send(h, owner, channel_id, &owner_send(), false).await,
            "owner_device_lost",
            "both pending lists + the signer's device lost",
        );
    }

    /// Decision 18 (W2) under S2's step 5: a caller who cannot view the
    /// channel still gets the ordinary channel's answer, seated or not,
    /// while the group carries `signer_lost` and a pending device
    #[test]
    fn protected_send_non_viewer_while_resecuring() {
        crate::util::test::rt()
            .block_on(Box::pin(protected_send_non_viewer_while_resecuring_case()))
    }

    async fn protected_send_non_viewer_while_resecuring_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        revoke_device(h, &f.group, &f.member_device).await;
        revoke_device(h, &f.group, &f.protected.owner_device).await;

        // Viewing, the seated member sees the S2 refusal
        let member = session_auth(&f.member_session);
        let member_send = encrypted_send(f.member_device.encrypted_payload(&f.group));
        assert_resecuring(
            &send(h, member.clone(), channel_id, &member_send, false).await,
            "owner_device_lost",
            "a viewer",
        );

        deny_view(h, &f.protected.channel).await;
        deny_view(h, &f.ordinary).await;
        let outsider = session_auth(&f.outsider_session);
        let outsider_send = encrypted_send(f.outsider_device.encrypted_payload(&f.group));
        for (auth, body, with_key, case) in [
            (&member, &member_send, false, "seated, a payload"),
            (&member, &member_send, true, "seated, a payload + a header"),
            (&outsider, &outsider_send, false, "unseated, a payload"),
            (
                &outsider,
                &json!({ "content": "x" }),
                false,
                "unseated, plaintext",
            ),
        ] {
            let protected = send(h, auth.clone(), channel_id, body, with_key).await;
            let ordinary = send(h, auth.clone(), f.ordinary.id(), body, with_key).await;
            assert_refused(&ordinary, Status::Forbidden, "MissingPermission", case);
            assert_eq!(protected, ordinary, "{case}");
        }
    }

    /// 0. With E2EE off a protected send answers `FeatureDisabled { e2ee }`
    /// before any other check; an ordinary channel still sends
    #[test]
    fn protected_send_with_e2ee_off_is_disabled() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            Box::pin(protected_send_with_e2ee_off_is_disabled_case()).await
        })
    }

    async fn protected_send_with_e2ee_off_is_disabled_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let valid = encrypted_send(f.member_device.encrypted_payload(&f.group));

        for (body, with_key, case) in [
            (&valid, false, "a valid send"),
            (&valid, true, "a header"),
            (&json!({ "content": "x" }), false, "plaintext"),
        ] {
            let answer = send(h, member.clone(), channel_id, body, with_key).await;
            assert_refused(&answer, Status::BadRequest, "FeatureDisabled", case);
            assert_eq!(answer.1["feature"], "e2ee", "{case}: {}", answer.1);
        }

        assert_sent(
            &send(
                h,
                member,
                f.ordinary.id(),
                &json!({ "content": "x" }),
                false,
            )
            .await,
            "an ordinary channel",
        );
    }

    /// Decision 5 (W2): the growth flag never stops a seated send
    #[test]
    fn protected_send_with_growth_off_still_sends() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            Box::pin(protected_send_with_growth_off_still_sends_case()).await
        })
    }

    async fn protected_send_with_growth_off_still_sends_case() {
        let f = fixture().await;
        let valid = encrypted_send(f.member_device.encrypted_payload(&f.group));
        assert_sent(
            &send(
                &f.harness,
                session_auth(&f.member_session),
                f.protected.channel.id(),
                &valid,
                false,
            )
            .await,
            "growth off",
        );
    }

    /// A bot has no session: it still sends to an ordinary channel, and a
    /// seated bot's protected send is refused at the session step
    #[test]
    fn protected_send_bots() {
        crate::util::test::rt().block_on(Box::pin(protected_send_bots_case()))
    }

    async fn protected_send_bots_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (bot, bot_user) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
            .await
            .expect("`Bot`");
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&bot_user])
            .await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let ordinary = harness.new_channel(&protected.server).await;

        assert_sent(
            &send(
                &harness,
                bot_auth(&bot),
                ordinary.id(),
                &json!({ "content": "from a bot" }),
                false,
            )
            .await,
            "a bot to an ordinary channel",
        );

        assert_field(
            &send(
                &harness,
                bot_auth(&bot),
                protected.channel.id(),
                &json!({ "content": "from a bot" }),
                false,
            )
            .await,
            "content",
            "a bot's plaintext",
        );

        let payload = encrypted_send(protected.owner_device.encrypted_payload(&group));
        assert_refused(
            &send(
                &harness,
                bot_auth(&bot),
                protected.channel.id(),
                &payload,
                false,
            )
            .await,
            Status::Unauthorized,
            "NotAuthenticated",
            "a seated bot, no session",
        );
    }

    /// T5: a silent protected send stores `1` and is silent; any other
    /// flag is refused
    #[test]
    fn protected_send_flags() {
        crate::util::test::rt().block_on(Box::pin(protected_send_flags_case()))
    }

    async fn protected_send_flags_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let with_flags = |flags: u32| {
            let mut body = encrypted_send(f.member_device.encrypted_payload(&f.group));
            body["flags"] = json!(flags);
            body
        };

        let answer = send(h, member.clone(), channel_id, &with_flags(1), false).await;
        assert_sent(&answer, "flags 1");
        let message =
            h.db.fetch_message(answer.1["_id"].as_str().expect("an id"))
                .await
                .expect("the stored message");
        assert_eq!(message.flags, Some(1));
        assert!(message.has_suppressed_notifications());

        for flags in [2, 4] {
            assert_field(
                &send(h, member.clone(), channel_id, &with_flags(flags), false).await,
                "flags",
                &format!("flags {flags}"),
            );
        }
    }

    /// A resend of the same client message id: `DuplicateNonce`, one row
    #[test]
    fn protected_send_duplicate_nonce() {
        crate::util::test::rt().block_on(Box::pin(protected_send_duplicate_nonce_case()))
    }

    async fn protected_send_duplicate_nonce_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let nonce = Ulid::new().to_string();
        let body = |payload: v0::EncryptedPayload| json!({ "nonce": nonce, "encrypted": payload });

        let first = body(f.member_device.encrypted_payload(&f.group));
        assert_sent(
            &send(h, member.clone(), channel_id, &first, false).await,
            "the first send",
        );
        let again = body(f.member_device.encrypted_payload(&f.group));
        assert_refused(
            &send(h, member, channel_id, &again, false).await,
            Status::Conflict,
            "DuplicateNonce",
            "the resend",
        );

        let stored =
            h.db.fetch_messages(MessageQuery {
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
            .expect("the channel's messages");
        assert_eq!(stored.len(), 1, "{:?}", stored);
        assert_eq!(stored[0].nonce.as_deref(), Some(nonce.as_str()));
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

    /// A thread whose parent is protected refuses every send
    #[test]
    fn protected_send_thread_under_a_protected_parent() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_thread_under_a_protected_parent_case(),
        ))
    }

    async fn protected_send_thread_under_a_protected_parent_case() {
        let f = fixture().await;
        let h = &f.harness;
        let server_id = &f.protected.server.id;
        let member = session_auth(&f.member_session);

        let protected_thread = thread_under(&f.protected.channel, server_id, &f.owner);
        h.db.insert_channel(&protected_thread)
            .await
            .expect("thread");
        let ordinary_thread = thread_under(&f.ordinary, server_id, &f.owner);
        h.db.insert_channel(&ordinary_thread).await.expect("thread");

        let valid = encrypted_send(f.member_device.encrypted_payload(&f.group));
        for (body, case) in [
            (&json!({ "content": "x" }), "plaintext"),
            (&valid, "a payload"),
        ] {
            assert_refused(
                &send(h, member.clone(), protected_thread.id(), body, false).await,
                Status::BadRequest,
                "ChannelProtected",
                case,
            );
        }

        assert_sent(
            &send(
                h,
                member,
                ordinary_thread.id(),
                &json!({ "content": "x" }),
                false,
            )
            .await,
            "a thread under an ordinary channel",
        );
    }

    /// Decision 18 (W2): a caller who cannot view the channel gets the
    /// pre-W2 answer, byte-identical for a protected and an ordinary channel
    async fn protected_send_non_viewer_case() {
        let f = fixture().await;
        let h = &f.harness;
        deny_view(h, &f.protected.channel).await;
        deny_view(h, &f.ordinary).await;
        let outsider = session_auth(&f.outsider_session);
        let payload = encrypted_send(f.outsider_device.encrypted_payload(&f.group));

        for (body, with_key, case) in [
            (&json!({ "content": "x" }), false, "plaintext"),
            (&payload, false, "a payload"),
            (&payload, true, "a payload + a header"),
        ] {
            let protected = send(
                h,
                outsider.clone(),
                f.protected.channel.id(),
                body,
                with_key,
            )
            .await;
            let ordinary = send(h, outsider.clone(), f.ordinary.id(), body, with_key).await;
            assert_refused(&ordinary, Status::Forbidden, "MissingPermission", case);
            assert_eq!(protected, ordinary, "{case}");
        }
    }

    #[test]
    fn protected_send_non_viewer() {
        crate::util::test::rt().block_on(Box::pin(protected_send_non_viewer_case()))
    }

    #[test]
    fn protected_send_non_viewer_with_e2ee_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            Box::pin(protected_send_non_viewer_case()).await
        })
    }

    /// Slowmode is step 8: a refused protected send never claims a slot
    #[test]
    fn protected_send_refusals_claim_no_slowmode_slot() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_refusals_claim_no_slowmode_slot_case(),
        ))
    }

    async fn protected_send_refusals_claim_no_slowmode_slot_case() {
        let f = fixture().await;
        let h = &f.harness;
        f.protected
            .channel
            .clone()
            .update(
                &h.db,
                PartialChannel {
                    slowmode: Some(600),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("slowmode");
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let valid = || encrypted_send(f.member_device.encrypted_payload(&f.group));

        assert_field(
            &send(h, member.clone(), channel_id, &valid(), true).await,
            "idempotency-key",
            "a refused send",
        );
        let mut stale_epoch = f.member_device.encrypted_payload(&f.group);
        stale_epoch.epoch = 0;
        assert_resecuring(
            &send(
                h,
                member.clone(),
                channel_id,
                &encrypted_send(stale_epoch),
                false,
            )
            .await,
            "stale_epoch",
            "a refused send",
        );
        assert_sent(
            &send(h, member.clone(), channel_id, &valid(), false).await,
            "the first accepted send",
        );
        // Slowmode is live: the next send waits
        assert_refused(
            &send(h, member, channel_id, &valid(), false).await,
            Status::TooManyRequests,
            "InSlowmode",
            "the second accepted send",
        );
    }

    /// A timer on a protected send is refused by the allowlist, by name
    #[test]
    fn protected_send_refuses_a_timer() {
        crate::util::test::rt().block_on(Box::pin(protected_send_refuses_a_timer_case()))
    }

    async fn protected_send_refuses_a_timer_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);

        let mut body = encrypted_send(f.member_device.encrypted_payload(&f.group));
        body["ephemeral"] = json!({ "ttl_s": 60 });
        assert_field(
            &send(h, member.clone(), channel_id, &body, false).await,
            "ephemeral",
            "a timed protected send",
        );

        // The same payload without the timer is accepted, so the timer is
        // what was refused
        let body = encrypted_send(f.member_device.encrypted_payload(&f.group));
        assert_sent(
            &send(h, member, channel_id, &body, false).await,
            "the same send without a timer",
        );
    }

    // S3 channel files (`blob_ids`). The send does not read
    // `[features.protected_channels] attachments`, which is off in the test
    // config; one test pins each side. Run them under both
    // `TEST_DB=REFERENCE` and `TEST_DB=MONGODB`.

    async fn attachments_on() {
        revolt_config::overwrite_config(|settings| {
            settings.features.protected_channels.attachments = true;
        })
        .await;
    }

    async fn assert_attachments_off() {
        assert!(
            !revolt_config::config()
                .await
                .features
                .protected_channels
                .attachments,
            "this test needs the attachments flag off"
        );
    }

    fn with_blobs(mut body: Value, ids: &[String]) -> Value {
        body["blob_ids"] = json!(ids);
        body
    }

    fn new_ids(count: usize) -> Vec<String> {
        (0..count).map(|_| Ulid::new().to_string()).collect()
    }

    /// An `Uploaded` file of the protected channel from `device`, written
    /// through the database primitives. Returns its id.
    async fn uploaded_blob(
        harness: &TestHarness,
        protected: &ProtectedChannel,
        device: &TestE2EEDevice,
    ) -> String {
        let id = Ulid::new().to_string();
        let channel_id = protected.channel.id();
        let now = Timestamp::now_utc();
        let blob = ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(channel_id, &id),
            id: id.clone(),
            channel_id: channel_id.to_string(),
            server_id: protected.server.id.clone(),
            uploader_user_id: device.user_id.clone(),
            uploader_device_id: device.device_id.clone(),
            size: 64,
            bucket_id: "attachments".to_string(),
            chunked: false,
            state: ProtectedBlobState::Reserved,
            message_id: None,
            deleted_reason: None,
            held: false,
            reserved_until: None,
            created_at: now,
            updated_at: now,
            pool: None,
        };
        harness
            .db
            .insert_protected_blob_reserved(&blob, 1_000_000, 100)
            .await
            .expect("the reservation");
        harness
            .db
            .mark_protected_blob_uploaded(&id)
            .await
            .expect("the upload");
        id
    }

    /// State and message of the blob row
    async fn blob_binding(
        harness: &TestHarness,
        channel_id: &str,
        id: &str,
    ) -> (ProtectedBlobState, Option<String>) {
        let row = harness
            .db
            .fetch_protected_blob(channel_id, id)
            .await
            .expect("the blob row");
        (row.state, row.message_id)
    }

    fn assert_blob_invalid(answer: &(Status, Value), case: &str) {
        assert_refused(answer, Status::BadRequest, "ProtectedBlobInvalid", case);
    }

    async fn deny_upload(harness: &TestHarness, channel: &Channel) {
        channel
            .clone()
            .update(
                &harness.db,
                PartialChannel {
                    default_permissions: Some(OverrideField {
                        a: 0,
                        d: ChannelPermission::UploadFiles as i64,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny upload");
    }

    async fn stored_in(harness: &TestHarness, channel_id: &str) -> usize {
        harness
            .db
            .fetch_messages(MessageQuery {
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
            .len()
    }

    /// `check_protected_send` alone for `body`, with no `Idempotency-Key`:
    /// the 7.3 checks without the route around them or the insert after
    async fn gate(
        harness: &TestHarness,
        user: &User,
        session: &Session,
        channel: &Channel,
        body: &Value,
    ) -> revolt_result::Result<()> {
        let data: v0::DataMessageSend =
            serde_json::from_value(body.clone()).expect("a send body");
        check_protected_send(
            &harness.db,
            user,
            Some(session),
            channel,
            &data,
            &IdempotencyHeader { present: false },
        )
        .await
    }

    fn assert_gate_refuses(result: revolt_result::Result<()>, refused: &str, case: &str) {
        match result {
            Ok(()) => panic!("{case}: the gate let the send through"),
            Err(error) => assert!(
                matches!(
                    &error.error_type,
                    ErrorType::ProtectedFieldRefused { field } if field == refused
                ),
                "{case}: {:?}",
                error.error_type
            ),
        }
    }

    fn assert_missing_upload(answer: &(Status, Value), case: &str) {
        assert_refused(answer, Status::Forbidden, "MissingPermission", case);
        assert_eq!(answer.1["permission"], "UploadFiles", "{case}: {}", answer.1);
    }

    /// A seated member's `blob_ids` pass every 7.3 check. The gate alone, so
    /// this holds whatever the insert then does with the ids.
    #[test]
    fn protected_send_blob_ids_pass_the_gate() {
        crate::util::test::rt().block_on(Box::pin(protected_send_blob_ids_pass_the_gate_case()))
    }

    async fn protected_send_blob_ids_pass_the_gate_case() {
        assert_attachments_off().await;
        let f = fixture().await;
        let h = &f.harness;
        let channel = &f.protected.channel;
        let valid = || encrypted_send(f.member_device.encrypted_payload(&f.group));

        for count in [1, 5] {
            let body = with_blobs(valid(), &new_ids(count));
            let result = gate(h, &f.member, &f.member_session, channel, &body).await;
            assert!(
                result.is_ok(),
                "{count} ids: {:?}",
                result.err().map(|error| error.error_type)
            );
        }

        // The shape check and the rest of the allowlist still answer
        let empty = with_blobs(valid(), &[]);
        let error = gate(h, &f.member, &f.member_session, channel, &empty)
            .await
            .expect_err("an empty list");
        assert!(
            matches!(error.error_type, ErrorType::ProtectedBlobInvalid),
            "an empty list: {:?}",
            error.error_type
        );
        let mut with_content = with_blobs(valid(), &new_ids(1));
        with_content["content"] = json!("x");
        assert_gate_refuses(
            gate(h, &f.member, &f.member_session, channel, &with_content).await,
            "content",
            "content beside the ids",
        );
    }

    /// Flag on, through the route: a file the sending device uploaded rides
    /// the send, is stored on the message and is attached to it
    #[test]
    fn protected_send_with_an_uploaded_blob_is_stored() {
        crate::util::test::rt().block_on(async {
            attachments_on().await;
            Box::pin(protected_send_with_an_uploaded_blob_is_stored_case()).await
        })
    }

    /// Flag off: the same, so a file uploaded before the flip still goes out
    #[test]
    fn protected_send_with_an_uploaded_blob_and_attachments_off_is_stored() {
        crate::util::test::rt().block_on(async {
            assert_attachments_off().await;
            Box::pin(protected_send_with_an_uploaded_blob_is_stored_case()).await
        })
    }

    async fn protected_send_with_an_uploaded_blob_is_stored_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let blob = uploaded_blob(h, &f.protected, &f.member_device).await;
        let spare = uploaded_blob(h, &f.protected, &f.member_device).await;
        let body = with_blobs(
            encrypted_send(f.member_device.encrypted_payload(&f.group)),
            std::slice::from_ref(&blob),
        );

        let answer = send(
            h,
            session_auth(&f.member_session),
            channel_id,
            &body,
            false,
        )
        .await;
        assert_sent(&answer, "a send with one file");
        let message =
            h.db.fetch_message(answer.1["_id"].as_str().expect("an id"))
                .await
                .expect("the stored message");
        assert!(message.encrypted.is_some());
        assert_eq!(message.blob_ids, Some(vec![blob.clone()]));
        assert_eq!(
            blob_binding(h, channel_id, &blob).await,
            (ProtectedBlobState::Attached, Some(message.id))
        );
        // A file the message does not name stays free
        assert_eq!(
            blob_binding(h, channel_id, &spare).await,
            (ProtectedBlobState::Uploaded, None)
        );
    }

    /// Flag off, through the route: a claim miss and a malformed list are
    /// both `ProtectedBlobInvalid`. Nothing is stored and a good file named
    /// beside an unknown one stays free.
    #[test]
    fn protected_send_claim_miss_is_refused_and_stores_nothing() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_claim_miss_is_refused_and_stores_nothing_case(),
        ))
    }

    async fn protected_send_claim_miss_is_refused_and_stores_nothing_case() {
        assert_attachments_off().await;
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let good = uploaded_blob(h, &f.protected, &f.member_device).await;
        let others = uploaded_blob(h, &f.protected, &f.protected.owner_device).await;

        for (case, ids) in [
            ("an unknown id", new_ids(1)),
            (
                "an unknown id beside a good one",
                vec![good.clone(), Ulid::new().to_string()],
            ),
            ("another user's file", vec![others.clone()]),
            ("an empty list", vec![]),
            ("six ids", new_ids(6)),
            ("a duplicate", vec![good.clone(), good.clone()]),
            ("not a ulid", vec!["not-a-ulid".to_string()]),
        ] {
            let body = with_blobs(
                encrypted_send(f.member_device.encrypted_payload(&f.group)),
                &ids,
            );
            assert_blob_invalid(
                &send(h, member.clone(), channel_id, &body, false).await,
                case,
            );
        }

        assert_eq!(stored_in(h, channel_id).await, 0);
        for blob in [&good, &others] {
            assert_eq!(
                blob_binding(h, channel_id, blob).await,
                (ProtectedBlobState::Uploaded, None)
            );
        }
    }

    /// A claim miss comes after the cid was used up (7.3 step 8), so a retry
    /// under the same cid answers `DuplicateNonce` even with a good list, and
    /// a send after `ProtectedBlobInvalid` needs a new cid. A malformed list
    /// is refused before that and leaves its cid free, but the answer is the
    /// same, so the client rule is always a new cid.
    #[test]
    fn protected_send_claim_miss_uses_up_the_cid() {
        crate::util::test::rt()
            .block_on(Box::pin(protected_send_claim_miss_uses_up_the_cid_case()))
    }

    async fn protected_send_claim_miss_uses_up_the_cid_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let good = uploaded_blob(h, &f.protected, &f.member_device).await;
        let attempt = |cid: &str, ids: &[String]| {
            let payload = f.member_device.encrypted_payload(&f.group);
            with_blobs(json!({ "nonce": cid, "encrypted": payload }), ids)
        };

        let cid = Ulid::new().to_string();
        assert_blob_invalid(
            &send(
                h,
                member.clone(),
                channel_id,
                &attempt(&cid, &new_ids(1)),
                false,
            )
            .await,
            "a claim miss",
        );
        let ids = std::slice::from_ref(&good);
        assert_refused(
            &send(h, member.clone(), channel_id, &attempt(&cid, ids), false).await,
            Status::Conflict,
            "DuplicateNonce",
            "the same cid with a good file",
        );
        assert_eq!(stored_in(h, channel_id).await, 0);
        assert_eq!(
            blob_binding(h, channel_id, &good).await,
            (ProtectedBlobState::Uploaded, None)
        );

        let fresh = Ulid::new().to_string();
        assert_blob_invalid(
            &send(h, member.clone(), channel_id, &attempt(&fresh, &[]), false).await,
            "a malformed list",
        );
        let answer = send(h, member, channel_id, &attempt(&fresh, ids), false).await;
        assert_sent(&answer, "a new cid with a good file");
        let message_id = answer.1["_id"].as_str().expect("an id").to_string();
        assert_eq!(
            blob_binding(h, channel_id, &good).await,
            (ProtectedBlobState::Attached, Some(message_id))
        );
        assert_eq!(stored_in(h, channel_id).await, 1);
    }

    /// `blob_ids` needs `UploadFiles`, checked after the protected checks; a
    /// send without files does not need it
    #[test]
    fn protected_send_blob_ids_need_upload_files() {
        crate::util::test::rt().block_on(Box::pin(
            protected_send_blob_ids_need_upload_files_case(),
        ))
    }

    async fn protected_send_blob_ids_need_upload_files_case() {
        let f = fixture().await;
        let h = &f.harness;
        let channel_id = f.protected.channel.id();
        let member = session_auth(&f.member_session);
        let blob = uploaded_blob(h, &f.protected, &f.member_device).await;
        let ids = std::slice::from_ref(&blob);
        let valid = || encrypted_send(f.member_device.encrypted_payload(&f.group));
        deny_upload(h, &f.protected.channel).await;

        assert_missing_upload(
            &send(
                h,
                member.clone(),
                channel_id,
                &with_blobs(valid(), ids),
                false,
            )
            .await,
            "a seated member without UploadFiles",
        );

        // The protected checks answer first
        let unseated = with_blobs(
            encrypted_send(f.outsider_device.encrypted_payload(&f.group)),
            ids,
        );
        assert_refused(
            &send(
                h,
                session_auth(&f.outsider_session),
                channel_id,
                &unseated,
                false,
            )
            .await,
            Status::Forbidden,
            "NotSeated",
            "unseated without UploadFiles",
        );
        let mut stale_epoch = f.member_device.encrypted_payload(&f.group);
        stale_epoch.epoch = 0;
        assert_resecuring(
            &send(
                h,
                member.clone(),
                channel_id,
                &with_blobs(encrypted_send(stale_epoch), ids),
                false,
            )
            .await,
            "stale_epoch",
            "a stale epoch without UploadFiles",
        );
        assert_eq!(stored_in(h, channel_id).await, 0);
        assert_eq!(
            blob_binding(h, channel_id, &blob).await,
            (ProtectedBlobState::Uploaded, None)
        );

        // Text alone needs no files permission
        assert_sent(
            &send(h, member, channel_id, &valid(), false).await,
            "no files",
        );
    }

    /// `blob_ids` on a channel that is not protected is refused whatever the
    /// flag says, and stores nothing
    async fn blob_ids_refused_on_an_unprotected_channel_case() {
        let f = fixture().await;
        let h = &f.harness;
        let member = session_auth(&f.member_session);
        let thread = thread_under(&f.ordinary, &f.protected.server.id, &f.owner);
        h.db.insert_channel(&thread).await.expect("thread");
        let blob = uploaded_blob(h, &f.protected, &f.member_device).await;
        let body = json!({ "content": "x", "blob_ids": [blob] });

        for (channel_id, case) in [
            (f.ordinary.id(), "an ordinary channel"),
            (thread.id(), "a thread under an ordinary channel"),
        ] {
            assert_field(
                &send(h, member.clone(), channel_id, &body, false).await,
                "blob_ids",
                case,
            );
            assert_eq!(stored_in(h, channel_id).await, 0, "{case}");
        }

        // The same send without the ids goes through
        assert_sent(
            &send(
                h,
                member.clone(),
                f.ordinary.id(),
                &json!({ "content": "x" }),
                false,
            )
            .await,
            "no ids",
        );

        // The files permission is checked for `blob_ids` as for `attachments`
        deny_upload(h, &f.ordinary).await;
        assert_missing_upload(
            &send(h, member, f.ordinary.id(), &body, false).await,
            "no UploadFiles",
        );
    }

    #[test]
    fn blob_ids_refused_on_an_unprotected_channel() {
        crate::util::test::rt().block_on(Box::pin(
            blob_ids_refused_on_an_unprotected_channel_case(),
        ))
    }

    #[test]
    fn blob_ids_refused_on_an_unprotected_channel_with_attachments_on() {
        crate::util::test::rt().block_on(async {
            attachments_on().await;
            Box::pin(blob_ids_refused_on_an_unprotected_channel_case()).await
        })
    }
}

/// The encrypted mark on a direct message (passkey-first Part 2): while
/// `[features.e2ee] dm_mark` is on, a plain write into a marked DM needs a
/// session bound to one of the author's devices, and a plain send from such
/// a session ends the mark. Every flag case is its own `#[test]`:
/// `overwrite_config` runs once per process (nextest). The helpers are
/// shared with the edit, forward and schedule routes' tests.
#[cfg(test)]
pub mod passkey_first_dm_mark_tests {
    use revolt_config::config;
    use revolt_database::iso8601_timestamp::Timestamp;
    use revolt_database::{Channel, E2EEDmMark, Session, User};
    use rocket::http::Method;
    use serde_json::json;

    use super::test::{
        assert_accepted, assert_encryption_required, e2ee_dm, e2ee_messages_in, e2ee_request,
    };
    use crate::util::test::TestHarness;

    /// Turn the mark rule on for this test process
    pub async fn dm_mark_on() {
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee.dm_mark = true;
        })
        .await;
        assert!(config().await.features.e2ee.dm_mark, "the switch is on");
    }

    /// The switch as shipped: off
    pub async fn assert_dm_mark_off() {
        assert!(
            !config().await.features.e2ee.dm_mark,
            "precondition: the mark rule is switched off"
        );
    }

    /// Store the encrypted mark on `dm` directly (how a DM comes to be
    /// marked is tested with the send-messages route)
    pub async fn mark(harness: &TestHarness, dm: &Channel) {
        let Channel::DirectMessage { id, recipients, .. } = dm else {
            panic!("not a DM: {dm:?}");
        };
        let inserted = harness
            .db
            .set_e2ee_dm_mark(&E2EEDmMark {
                id: id.clone(),
                recipients: recipients.clone(),
                marked_at: Timestamp::from_unix_timestamp_ms(
                    Timestamp::now_utc().to_unix_timestamp_ms(),
                ),
            })
            .await
            .expect("set_e2ee_dm_mark");
        assert!(inserted, "the DM was already marked");
    }

    pub async fn is_marked(harness: &TestHarness, dm: &Channel) -> bool {
        harness
            .db
            .fetch_e2ee_dm_mark(dm.id())
            .await
            .expect("fetch_e2ee_dm_mark")
            .is_some()
    }

    /// The DM fixture of `e2ee_dm` with one published device of the
    /// author's, bound to `bound`, and a second session of the author's
    /// that no device is bound to. The peer has no device. Returns
    /// (bound, unbound, author, peer session, peer, DM); the DM is unmarked.
    pub async fn dm_with_author_device(
        harness: &TestHarness,
    ) -> (Session, Session, User, Session, User, Channel) {
        let (bound, author, peer_session, peer, dm) = e2ee_dm(harness).await;
        harness.new_e2ee_device(&author, &bound.id, 41).await;
        let unbound = harness
            .db
            .fetch_account(&author.id)
            .await
            .expect("the author's account")
            .create_session(&harness.db, String::new())
            .await
            .expect("a second session");
        assert_ne!(bound.id, unbound.id);
        (bound, unbound, author, peer_session, peer, dm)
    }

    /// With the switch on, a marked DM refuses plain sends from a session
    /// no device of the author's is bound to (the author's second session,
    /// and the peer, who has no device while the author has one) with side
    /// `dm`, stores nothing and keeps the mark. A send from the author's
    /// bound session is stored and ends the mark, after which the peer's
    /// plain send goes through.
    ///
    /// Controls: `None` passed instead of the route's session → the bound
    /// send is refused too; the `dm_mark_clear_after_plain_send` call
    /// removed → the mark survives the bound send and the peer's last send
    /// is refused.
    #[test]
    fn dm_mark_send_needs_a_bound_session_and_a_bound_send_ends_the_mark() {
        crate::util::test::rt().block_on(async {
            dm_mark_on().await;
            Box::pin(dm_mark_send_needs_a_bound_session_and_a_bound_send_ends_the_mark_case()).await
        })
    }

    async fn dm_mark_send_needs_a_bound_session_and_a_bound_send_ends_the_mark_case() {
        let harness = TestHarness::new().await;
        let (bound, unbound, _, peer_session, _, dm) = dm_with_author_device(&harness).await;
        let path = format!("/channels/{}/messages", dm.id());
        let plain = json!({ "content": "plain" });
        mark(&harness, &dm).await;

        for (session, case) in [
            (&unbound, "the author's unbound session"),
            (&peer_session, "the peer, who has no device"),
        ] {
            let answer = e2ee_request(&harness, Method::Post, &path, session, Some(&plain)).await;
            assert_encryption_required(&answer, "dm", case);
            assert!(
                is_marked(&harness, &dm).await,
                "{case}: the mark was cleared"
            );
        }
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 0);

        let answer = e2ee_request(&harness, Method::Post, &path, &bound, Some(&plain)).await;
        assert_accepted(&answer, "the author's bound session");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 1);
        assert!(
            !is_marked(&harness, &dm).await,
            "a stored plain send from a bound session left the mark"
        );

        let answer = e2ee_request(&harness, Method::Post, &path, &peer_session, Some(&plain)).await;
        assert_accepted(&answer, "the peer once the mark is gone");
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 2);
    }

    /// With the switch off (as shipped) a stored mark refuses nothing and
    /// no send ends it, the author's bound session included.
    ///
    /// Controls: a guard that ignores `dm_mark` → the first two sends are
    /// refused with `dm`; a clear that ignores it → the mark is gone.
    #[test]
    fn dm_mark_off_sends_as_today() {
        crate::util::test::rt().block_on(Box::pin(dm_mark_off_sends_as_today_case()))
    }

    async fn dm_mark_off_sends_as_today_case() {
        assert_dm_mark_off().await;

        let harness = TestHarness::new().await;
        let (bound, unbound, _, peer_session, _, dm) = dm_with_author_device(&harness).await;
        let path = format!("/channels/{}/messages", dm.id());
        mark(&harness, &dm).await;

        for (session, case) in [
            (&unbound, "the author's unbound session"),
            (&peer_session, "the peer, who has no device"),
            (&bound, "the author's bound session"),
        ] {
            let answer = e2ee_request(
                &harness,
                Method::Post,
                &path,
                session,
                Some(&json!({ "content": "plain" })),
            )
            .await;
            assert_accepted(&answer, case);
        }
        assert_eq!(e2ee_messages_in(&harness, dm.id()).await, 3);
        assert!(
            is_marked(&harness, &dm).await,
            "the switched-off route ended the mark"
        );
    }
}

#[cfg(test)]
mod guest_tests {
    //! A guest on the send route, and the account-age rule for mentions.
    //!
    //! These need Redis, RabbitMQ and a database, like every route test.
    //! Each one turns guest access on with `guests_on`, which works once per
    //! process: run them under nextest (one process per test).
    //!
    //! Each test says, under "Fails if", the change to the route that turns
    //! it red.

    use revolt_database::{iso8601_timestamp::Timestamp, Member, PartialServer, User};
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use crate::util::guest_chat::test_support::{
        call, channel_messages, forget_slowmode, guest_room, mature_channel, protect_raw, refusal,
        send_slot_is_held, stored_message, system_reports_about, thread_under, timed_out,
    };
    use crate::util::guest_chat::{GUEST_MUTE_SECS, GUEST_REPEAT_SAME_GUEST, GUEST_SLOWMODE_SECS};
    use crate::util::test::{guests_on, rt, TestHarness};

    /// A text long enough for the repeat detector to count
    const PASTED: &str = "come and look at this great new thing right now";

    async fn send(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        body: Value,
    ) -> (Status, Value) {
        call(
            harness,
            Method::Post,
            format!("/channels/{channel_id}/messages"),
            token,
            Some(body),
        )
        .await
    }

    /// Fails if: the route stays closed to a guest, or a guest's plain text
    /// is not stored under the guest's own id.
    #[test]
    fn a_guest_sends_plain_text() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();

            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": "hello there" }),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(body["author"], room.guest.id.as_str());
            assert_eq!(body["content"], "hello there");

            let stored = channel_messages(&harness, channel).await;
            assert_eq!(stored.len(), 1, "{stored:?}");
            assert_eq!(stored[0].author, room.guest.id);

            // One mention is within the rules
            forget_slowmode(&room.guest.id).await;
            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": format!("<@{}> hello", room.member.id) }),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
        })
    }

    /// Fails if: any of these gets past the route for a guest, is refused
    /// with another answer, takes the guest's slow mode slot or stores a
    /// message; or an ordinary member loses mentions, links or stickers.
    #[test]
    fn a_guest_send_is_held_to_the_chat_rules() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();
            let replied_to = stored_message(&harness, channel, &room.member.id, "earlier").await;
            let guest_max = revolt_config::config()
                .await
                .features
                .limits
                .guest
                .message_length;

            let two_mentions = json!({
                "content": format!("<@{}> <@{}> hello", room.member.id, room.owner.id)
            });
            let link = json!({ "content": "look at https://example.com/page" });
            let sticker = json!({ "content": "hello", "sticker_ids": [Ulid::new().to_string()] });
            let field = |name: &str| format!("guest_field_not_allowed:{name}");

            let refused: Vec<(&str, Value, Status, &str, String)> = vec![
                (
                    "two mentions",
                    two_mentions.clone(),
                    Status::BadRequest,
                    "FailedValidation",
                    "guest_too_many_mentions".to_string(),
                ),
                (
                    "a mention and a reply ping",
                    json!({
                        "content": format!("<@{}> hello", room.owner.id),
                        "replies": [{ "id": replied_to, "mention": true }]
                    }),
                    Status::BadRequest,
                    "FailedValidation",
                    "guest_too_many_mentions".to_string(),
                ),
                (
                    "a sticker",
                    sticker.clone(),
                    Status::BadRequest,
                    "FailedValidation",
                    field("sticker_ids"),
                ),
                (
                    "a link",
                    link.clone(),
                    Status::BadRequest,
                    "FailedValidation",
                    "guest_links_not_allowed".to_string(),
                ),
                (
                    "too long",
                    json!({ "content": "x".repeat(guest_max + 1) }),
                    Status::UnprocessableEntity,
                    "PayloadTooLarge",
                    String::new(),
                ),
                (
                    "an attachment",
                    json!({ "content": "hello", "attachments": ["file"] }),
                    Status::BadRequest,
                    "FailedValidation",
                    field("attachments"),
                ),
                (
                    "an embed",
                    json!({ "content": "hello", "embeds": [{ "title": "a title" }] }),
                    Status::BadRequest,
                    "FailedValidation",
                    field("embeds"),
                ),
                (
                    "a masquerade",
                    json!({ "content": "hello", "masquerade": { "name": "Someone" } }),
                    Status::BadRequest,
                    "FailedValidation",
                    field("masquerade"),
                ),
                (
                    "interactions",
                    json!({
                        "content": "hello",
                        "interactions": { "reactions": ["\u{1F44D}"], "restrict_reactions": true }
                    }),
                    Status::BadRequest,
                    "FailedValidation",
                    field("interactions"),
                ),
            ];

            for (case, body, status, kind, error) in refused {
                let (answered, answer) = send(&harness, &room.guest_token, channel, body).await;
                assert_eq!(answered, status, "{case}: {answer}");
                assert_eq!(
                    refusal(&answer),
                    (kind.to_string(), error),
                    "{case}: {answer}"
                );
                assert!(
                    !send_slot_is_held(&room.guest.id).await,
                    "{case}: a refused draft took the slow mode slot"
                );
            }

            // Only the member's earlier message is there
            assert_eq!(channel_messages(&harness, channel).await.len(), 1);

            // The same bodies from an ordinary member
            for (case, body) in [
                ("two mentions", two_mentions),
                ("a link", link),
                ("a sticker", sticker),
            ] {
                let (answered, answer) = send(&harness, &room.member_token, channel, body).await;
                assert_eq!(answered, Status::Ok, "a member's {case}: {answer}");
            }
        })
    }

    /// Fails if: a guest's second message inside the window gets through,
    /// the refusal is not `InSlowmode` with the seconds left, the wait never
    /// ends, or an ordinary member is slowed.
    #[test]
    fn a_guest_waits_between_two_messages() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();

            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": "first" }),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");

            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": "second" }),
            )
            .await;
            assert_eq!(status, Status::TooManyRequests, "{body}");
            assert_eq!(body["type"], "InSlowmode", "{body}");
            let wait = body["retry_after"].as_u64().expect("retry_after");
            assert!((1..=GUEST_SLOWMODE_SECS).contains(&wait), "{body}");

            for content in ["one", "two", "three"] {
                let (status, body) = send(
                    &harness,
                    &room.member_token,
                    channel,
                    json!({ "content": content }),
                )
                .await;
                assert_eq!(status, Status::Ok, "a member is not slowed: {body}");
            }

            forget_slowmode(&room.guest.id).await;
            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": "second" }),
            )
            .await;
            assert_eq!(status, Status::Ok, "after the wait: {body}");
        })
    }

    /// Fails if: the route does not ask the repeat detector before it
    /// stores, so the third copy is stored, or the guest is not muted, or
    /// staff are not told exactly once.
    #[test]
    fn the_third_copy_of_a_text_is_refused_and_never_stored() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let channel = room.channel.id();

            for nth in 1..GUEST_REPEAT_SAME_GUEST {
                forget_slowmode(&room.guest.id).await;
                let (status, body) = send(
                    &harness,
                    &room.guest_token,
                    channel,
                    json!({ "content": PASTED }),
                )
                .await;
                assert_eq!(status, Status::Ok, "copy {nth}: {body}");
            }

            forget_slowmode(&room.guest.id).await;
            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": PASTED }),
            )
            .await;
            assert_eq!(status, Status::TooManyRequests, "{body}");
            assert_eq!(body["type"], "InSlowmode", "{body}");
            assert_eq!(body["retry_after"].as_u64(), Some(GUEST_MUTE_SECS), "{body}");

            assert_eq!(
                channel_messages(&harness, channel).await.len(),
                GUEST_REPEAT_SAME_GUEST - 1,
                "the refused copy was stored"
            );
            assert!(timed_out(&harness, &room.server, &room.guest).await);
            let reports = system_reports_about(&harness, &room.guest.id).await;
            assert_eq!(reports.len(), 1, "{reports:?}");
            assert!(
                reports[0].additional_context.contains(PASTED),
                "{}",
                reports[0].additional_context
            );

            // Muted: the next message of any kind fails the permission check
            forget_slowmode(&room.guest.id).await;
            let (status, body) = send(
                &harness,
                &room.guest_token,
                channel,
                json!({ "content": "something else entirely" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            assert_eq!(body["type"], "MissingPermission", "{body}");
            assert_eq!(
                system_reports_about(&harness, &room.guest.id).await.len(),
                1
            );
        })
    }

    /// Fails if: a guest gets a message into a thread (the parent's
    /// permissions would answer for it), a mature channel or a protected
    /// channel.
    #[test]
    fn a_guest_sends_nowhere_but_an_open_text_channel() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;

            let thread = thread_under(&harness, &room.channel, &room.member).await;
            let mature = mature_channel(&harness, &room.server).await;
            let protected = harness.new_channel(&room.server).await;
            protect_raw(&harness.db, protected.id()).await;

            for (place, channel_id, kind) in [
                ("a thread", thread.id(), "GuestNotAllowed"),
                ("a mature channel", mature.id(), "MissingPermission"),
                ("a protected channel", protected.id(), "MissingPermission"),
            ] {
                let (status, body) = send(
                    &harness,
                    &room.guest_token,
                    channel_id,
                    json!({ "content": "hello" }),
                )
                .await;
                assert_eq!(status, Status::Forbidden, "{place}: {body}");
                assert_eq!(body["type"], kind, "{place}: {body}");
                assert!(
                    channel_messages(&harness, channel_id)
                        .await
                        .iter()
                        .all(|message| message.author != room.guest.id),
                    "{place}: a guest's message was stored"
                );
            }

            // The control: the same guest in the open channel
            let (status, body) = send(
                &harness,
                &room.guest_token,
                room.channel.id(),
                json!({ "content": "hello" }),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
        })
    }

    /// An account whose id is two days old, with a session
    #[allow(clippy::disallowed_methods)] // a test fixture, stored directly
    async fn old_account(harness: &TestHarness, upgraded_now: bool) -> (User, String) {
        let two_days_ago = Ulid::new().timestamp_ms() - 2 * 24 * 60 * 60 * 1000;
        let id = Ulid::from_parts(two_days_ago, Ulid::new().random()).to_string();
        let user = User {
            id: id.clone(),
            username: TestHarness::rand_string(),
            discriminator: "0001".to_string(),
            upgraded_at: upgraded_now.then(Timestamp::now_utc),
            ..Default::default()
        };
        harness.db.insert_user(&user).await.expect("user");
        let (_, session) = harness.account_from_user(id).await;
        (user, session.token)
    }

    /// Fails if: the 12-hour mention rule of a public server reads the
    /// account's id again instead of `counted_from_ms`, so a guest that
    /// became an account a moment ago pings the people it replies to at
    /// once; or an old account loses its mentions.
    #[test]
    fn mentions_in_a_public_server_wait_twelve_hours_from_the_upgrade() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, channels) = harness.new_server(&owner).await;
            harness
                .db
                .update_server(
                    &server.id,
                    &PartialServer {
                        discoverable: Some(true),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("discoverable");
            let server = harness.db.fetch_server(&server.id).await.expect("server");
            let channel = channels.first().expect("a channel").id().to_string();

            let (old, old_token) = old_account(&harness, false).await;
            let (upgraded, upgraded_token) = old_account(&harness, true).await;
            for user in [&old, &upgraded] {
                Member::create(&harness.db, &server, user, None)
                    .await
                    .expect("member");
            }

            // The rule gates the mention a reply carries. The one replied
            // to is a member with a row of its own.
            let (_, target_session, target) = harness.new_user().await;
            Member::create(&harness.db, &server, &target, None)
                .await
                .expect("member");
            let (status, first) = send(
                &harness,
                &target_session.token,
                &channel,
                json!({ "content": "first" }),
            )
            .await;
            assert_eq!(status, Status::Ok, "{first}");

            let body = json!({
                "content": "hello",
                "replies": [{ "id": first["_id"], "mention": true }],
            });

            let (status, answer) = send(&harness, &old_token, &channel, body.clone()).await;
            assert_eq!(status, Status::Ok, "{answer}");
            assert_eq!(
                answer["mentions"],
                json!([target.id]),
                "an old account mentions: {answer}"
            );

            let (status, answer) = send(&harness, &upgraded_token, &channel, body).await;
            assert_eq!(status, Status::Ok, "{answer}");
            assert!(
                answer["mentions"].as_array().is_none_or(|ids| ids.is_empty()),
                "an account upgraded a moment ago mentions nobody yet: {answer}"
            );
        })
    }
}
