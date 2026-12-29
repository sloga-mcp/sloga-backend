use revolt_database::{
    channel_takes_guest_calls, client_gate_is_set, merge_voice_edit,
    util::{
        audit_reason::AuditLogReason, permissions::DatabasePermissionQuery,
        protected_access::reconcile_channel, reference::Reference,
    },
    voice::{
        delete_voice_channel, end_voice_channel_call, remove_guests_from_voice_channel,
        voice_call_runs_another_mode, voice_channel_call_live, UserVoiceChannel, VoiceClient,
    },
    voice_edit_needs_mode_feature, voice_edit_weakens, AuditLogAction, AuditLogChange,
    AuditLogDraft, AuditLogEntry, AuditValue, Channel, Database, File, PartialChannel, Server,
    SystemMessage, User, VoiceE2eeMode, VoiceEditRefusal, VoiceExpectation, VoiceInformation,
    AMQP, VOICE_MODE_CLEAR_FIRST,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};
use validator::Validate;

use super::permissions_set::log_reconcile_failure;

/// # Edit Channel
///
/// Edit a channel object by its id.
#[openapi(tag = "Channel Information")]
#[patch("/<target>", data = "<data>")]
pub async fn edit(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    amqp: &State<AMQP>,
    user: User,
    target: Reference<'_>,
    data: Json<v0::DataEditChannel>,
    reason: AuditLogReason,
) -> Result<Json<v0::Channel>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // Validated before anything is read or written, so an over-long reason
    // refuses the whole edit instead of failing after the edit has landed.
    let reason = reason.validated()?;

    let mut channel = target.as_channel(db).await?;
    // The audit log's "before" values. Every arm below writes into `channel`
    // in place, and `update` applies the whole partial to it, so this is
    // taken straight after the load. A server text channel's write replaces
    // it with the channel as stored right before the write (F3, see the
    // write below).
    let mut channel_before_edit = channel.clone();

    // Threads delegate their permission calculus to the parent text channel;
    // resolve it BEFORE constructing the query. A thread's creator may edit
    // their own thread without ManageChannel.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;

    let is_own_thread = matches!(&channel, Channel::Thread { creator, .. } if creator == &user.id);
    if !is_own_thread {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;
    } else {
        // Thread creators still need to be able to view the parent channel.
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;

        // A creator who can no longer post may not pin their thread open (or
        // otherwise retune when it auto-archives). Creators who also hold
        // ManageChannel (e.g. moderators in a read-only forum) are exempt:
        // they may make this edit on anyone's thread anyway.
        if data.auto_archive_minutes.is_some()
            && !permissions.has_channel_permission(ChannelPermission::ManageChannel)
        {
            permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;
        }
    }

    // Clearing the @everyone override is a permission edit, held to the bar of
    // PUT /channels/<id>/permissions/default: ManagePermissions, and no lifting a
    // deny the caller does not hold (a cleared override is allow 0 / deny 0).
    // Only server text channels and forums carry it. Before any write.
    let clears_default_permissions = data.remove.contains(&v0::FieldsChannel::DefaultPermissions);
    if clears_default_permissions {
        let current = match &channel {
            Channel::TextChannel {
                default_permissions,
                ..
            }
            | Channel::Forum {
                default_permissions,
                ..
            } => *default_permissions,
            _ => return Err(create_error!(InvalidOperation)),
        };

        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManagePermissions)?;
        permissions
            .throw_permission_override(
                current.map(revolt_permissions::Override::from),
                &revolt_permissions::Override::default(),
            )
            .await?;
    }

    if data.name.is_none()
        && data.description.is_none()
        && data.icon.is_none()
        && data.nsfw.is_none()
        && data.spoiler.is_none()
        && data.owner.is_none()
        && data.voice.is_none()
        && data.slowmode.is_none()
        && data.archived.is_none()
        && data.tags.is_none()
        && data.require_tag.is_none()
        && data.default_sort.is_none()
        && data.force_sort.is_none()
        && data.default_layout.is_none()
        && data.default_auto_archive_minutes.is_none()
        && data.auto_archive_minutes.is_none()
        && data.applied_tags.is_none()
        && data.announcement.is_none()
        && data.remove.is_empty()
    {
        return Ok(Json(channel.into()));
    }

    // A protected channel never becomes a voice or an announcement channel.
    // `Channel::update` refuses that write too, but only after the icon below
    // has been claimed or deleted, so the route refuses first: after the
    // permission checks (a caller who may not edit the channel learns nothing
    // about it) and before any side effect. Keyed on the stored flag alone,
    // never on a feature flag. Every other edit of a protected channel goes
    // through.
    if channel.is_protected() && (data.voice.is_some() || data.announcement == Some(true)) {
        return Err(create_error!(ChannelProtected));
    }

    refuse_edit_on_no_text(&channel, &data)?;

    // The announcement flag only ever applies to plain server text channels
    // (never voice-flavoured text channels).
    if data.announcement.is_some()
        && !matches!(channel, Channel::TextChannel { voice: None, .. })
    {
        return Err(create_error!(InvalidOperation));
    }

    // Forum configuration fields only ever apply to forum channels; reject
    // them anywhere else (mirrors the group-only owner rejection below)
    // instead of silently dropping them.
    if (data.tags.is_some()
        || data.require_tag.is_some()
        || data.default_sort.is_some()
        || data.force_sort.is_some()
        || data.default_layout.is_some())
        && !matches!(channel, Channel::Forum { .. })
    {
        return Err(create_error!(InvalidOperation));
    }

    // Applied tags only make sense on forum-post threads.
    if data.applied_tags.is_some() && !matches!(channel, Channel::Thread { .. }) {
        return Err(create_error!(InvalidOperation));
    }

    // The per-forum default auto-archive duration only exists on forums.
    if data.default_auto_archive_minutes.is_some() && !matches!(channel, Channel::Forum { .. }) {
        return Err(create_error!(InvalidOperation));
    }

    // A concrete auto-archive duration only exists on threads / forum posts.
    if data.auto_archive_minutes.is_some() && !matches!(channel, Channel::Thread { .. }) {
        return Err(create_error!(InvalidOperation));
    }

    // Auto-archive durations must fall in the accepted range, 0 meaning never
    // (validated before any write).
    for minutes in [data.auto_archive_minutes, data.default_auto_archive_minutes]
        .iter()
        .flatten()
    {
        if !Channel::is_valid_auto_archive_minutes(*minutes) {
            return Err(create_error!(InvalidProperty));
        }
    }

    // The spoiler flag exists on groups, text channels and forums; reject it
    // elsewhere instead of silently dropping it.
    if data.spoiler.is_some()
        && !matches!(
            channel,
            Channel::Group { .. } | Channel::TextChannel { .. } | Channel::Forum { .. }
        )
    {
        return Err(create_error!(InvalidOperation));
    }

    // The shared DataEditChannel validator allows names up to 100 characters
    // so forum post titles stay editable; every other channel type keeps the
    // 32-character limit.
    if let Some(name) = &data.name {
        let is_forum_post = matches!(&channel, Channel::Thread { .. })
            && matches!(&permission_channel, Channel::Forum { .. });
        if !is_forum_post && name.chars().count() > 32 {
            return Err(create_error!(FailedValidation {
                error: "name: length must be at most 32".to_string(),
            }));
        }
    }

    // The server's AFK channel may not be put behind a client gate (age,
    // spoiler or password): the idle sweep moves members into it without
    // asking, including members who were never let past the gate, and
    // `Server::validate_afk_channel` refuses to designate a gated channel for
    // the same reason. The designation has to be removed first, through
    // `server_edit`, which re-syncs the call. Clearing it here instead would
    // leave everyone in the call hard-muted with no re-sync, because gating a
    // channel does not tear its room down.
    //
    // Only an edit that makes the channel a gated, enabled voice channel when
    // it was not one is refused: turning a gate ON while it stays an enabled
    // voice channel, or turning its voice back on while it is gated.
    // Removing a gate, and every edit that does neither, always goes
    // through. An edit that also removes or disables voice is left to the
    // de-voice path below, which clears the designation. This is a hard gate
    // on the edit, not a permission: the owner is refused too. It runs
    // before anything is written.
    if let Channel::TextChannel { server, id, .. } = &channel {
        if gates_turned_on(&channel, &data) && voice_after_edit(&channel, &data) {
            let designated = db.fetch_server(server).await?.afk_channel_id;
            if designated.as_deref() == Some(id.as_str()) {
                return Err(create_error!(InvalidOperation));
            }
        }
    }

    // What this edit stores in `voice`, with every refusal that goes with
    // it: a channel type that takes no such setting, the feature switch,
    // the AFK channel, a call in progress. Hard gates like the one above
    // (the owner is refused too), before anything is written.
    let mut voice_edit = check_voice_edit(db, voice_client, &channel, &data).await?;

    let mut partial: PartialChannel = Default::default();

    // Transfer group ownership
    if let Some(new_owner) = data.owner {
        if let Channel::Group {
            owner, recipients, ..
        } = &mut channel
        {
            // Make sure we are the owner of this group
            if owner != &user.id {
                return Err(create_error!(NotOwner));
            }

            // Ensure user is part of group
            if !recipients.contains(&new_owner) {
                return Err(create_error!(NotInGroup));
            }

            // Transfer ownership
            partial.owner = Some(new_owner.to_string());
            let old_owner = std::mem::replace(owner, new_owner.to_string());

            // Notify clients
            SystemMessage::ChannelOwnershipChanged {
                from: old_owner,
                to: new_owner,
            }
        } else {
            return Err(create_error!(InvalidOperation));
        }
        .into_message(channel.id().to_string())
        .send(
            db,
            Some(amqp),
            user.as_author_for_system(),
            None,
            None,
            &channel,
            false,
        )
        .await
        .ok();
    }

    match &mut channel {
        Channel::Group {
            id,
            name,
            description,
            icon,
            nsfw,
            spoiler,
            voice,
            ..
        } => {
            if data.remove.contains(&v0::FieldsChannel::Icon) {
                if let Some(icon) = &icon {
                    db.mark_attachment_as_deleted(&icon.id).await?;
                }
            }

            for field in &data.remove {
                match field {
                    v0::FieldsChannel::Description => {
                        description.take();
                    }
                    v0::FieldsChannel::Icon => {
                        icon.take();
                    }
                    v0::FieldsChannel::Voice => {
                        // Resetting returns the group to the default (calling
                        // on, no limit). Write that as an explicit empty
                        // configuration instead of clearing the field, because
                        // clients treat a cleared `voice` as "no calls here".
                        *voice = Some(Default::default());
                        partial.voice = Some(Default::default());
                    }
                    _ => {}
                }
            }

            if let Some(icon_id) = data.icon {
                partial.icon = Some(File::use_channel_icon(db, &icon_id, id, &user.id).await?);
                *icon = partial.icon.clone();
            }

            if let Some(new_name) = data.name {
                *name = new_name.clone();
                partial.name = Some(new_name);
            }

            if let Some(new_description) = data.description {
                partial.description = Some(new_description);
                *description = partial.description.clone();
            }

            if let Some(new_nsfw) = data.nsfw {
                *nsfw = new_nsfw;
                partial.nsfw = Some(new_nsfw);
            }

            if let Some(new_spoiler) = data.spoiler {
                *spoiler = new_spoiler;
                partial.spoiler = Some(new_spoiler);
            }

            // A group has no call encryption mode and takes no guests
            // (both were refused above), so its settings are replaced whole.
            if let Some(new_voice) = voice_edit.write.take() {
                *voice = Some(new_voice.clone());
                partial.voice = Some(new_voice);
            }

            // Send out mutation system messages.
            if let Some(name) = &partial.name {
                SystemMessage::ChannelRenamed {
                    name: name.to_string(),
                    by: user.id.clone(),
                }
                .into_message(channel.id().to_string())
                .send(
                    db,
                    Some(amqp),
                    user.as_author_for_system(),
                    None,
                    None,
                    &channel,
                    false,
                )
                .await
                .ok();
            }

            if partial.description.is_some() {
                SystemMessage::ChannelDescriptionChanged {
                    by: user.id.clone(),
                }
                .into_message(channel.id().to_string())
                .send(
                    db,
                    Some(amqp),
                    user.as_author_for_system(),
                    None,
                    None,
                    &channel,
                    false,
                )
                .await
                .ok();
            }

            if partial.icon.is_some() {
                SystemMessage::ChannelIconChanged {
                    by: user.id.clone(),
                }
                .into_message(channel.id().to_string())
                .send(
                    db,
                    Some(amqp),
                    user.as_author_for_system(),
                    None,
                    None,
                    &channel,
                    false,
                )
                .await
                .ok();
            }
        }
        Channel::TextChannel {
            id,
            name,
            description,
            icon,
            nsfw,
            spoiler,
            voice,
            slowmode,
            announcement,
            ..
        } => {
            if data.remove.contains(&v0::FieldsChannel::Icon) {
                if let Some(icon) = &icon {
                    db.mark_attachment_as_deleted(&icon.id).await?;
                }
            }

            for field in &data.remove {
                match field {
                    v0::FieldsChannel::Description => {
                        description.take();
                    }
                    v0::FieldsChannel::Icon => {
                        icon.take();
                    }
                    v0::FieldsChannel::Voice => {
                        voice.take();
                    }
                    _ => {}
                }
            }

            if let Some(icon_id) = data.icon {
                partial.icon = Some(File::use_channel_icon(db, &icon_id, id, &user.id).await?);
                *icon = partial.icon.clone();
            }

            if let Some(new_name) = data.name {
                *name = new_name.clone();
                partial.name = Some(new_name);
            }

            if let Some(new_description) = data.description {
                partial.description = Some(new_description);
                *description = partial.description.clone();
            }

            if let Some(new_nsfw) = data.nsfw {
                *nsfw = new_nsfw;
                partial.nsfw = Some(new_nsfw);
            }

            if let Some(new_spoiler) = data.spoiler {
                *spoiler = new_spoiler;
                partial.spoiler = Some(new_spoiler);
            }

            // `voice` is stored whole, as merged onto the copy loaded above.
            // The write below lands only while the stored `voice` is still
            // that copy (F3), so a concurrent edit is never written over.
            if let Some(new_voice) = voice_edit.write.take() {
                *voice = Some(new_voice.clone());
                partial.voice = Some(new_voice);
            }

            if let Some(new_slowmode) = data.slowmode {
                *slowmode = Some(new_slowmode);
                partial.slowmode = Some(new_slowmode);
            }

            if let Some(new_announcement) = data.announcement {
                *announcement = Some(new_announcement);
                partial.announcement = Some(new_announcement);
            }
        }
        Channel::Thread {
            name,
            archived,
            archived_timestamp,
            auto_archive_minutes,
            applied_tags,
            ..
        } => {
            if let Some(new_name) = data.name {
                *name = new_name.clone();
                partial.name = Some(new_name);
            }

            if let Some(new_archived) = data.archived {
                if *archived != new_archived {
                    *archived = new_archived;
                    partial.archived = Some(new_archived);

                    // Records when the archive state last changed (set on both
                    // archive and unarchive, since partial updates cannot
                    // clear fields).
                    let timestamp = iso8601_timestamp::Timestamp::now_utc().to_string();
                    archived_timestamp.replace(timestamp.clone());
                    partial.archived_timestamp = Some(timestamp);
                }
            }

            if let Some(new_auto_archive_minutes) = data.auto_archive_minutes {
                *auto_archive_minutes = new_auto_archive_minutes;
                partial.auto_archive_minutes = Some(new_auto_archive_minutes);
            }

            if let Some(new_applied_tags) = data.applied_tags {
                // Applied tags are validated against the parent forum's tag
                // definitions (permission_channel IS the parent).
                let Channel::Forum {
                    tags, require_tag, ..
                } = &permission_channel
                else {
                    return Err(create_error!(InvalidOperation));
                };

                crate::util::threads::validate_applied_tags(
                    tags,
                    &new_applied_tags,
                    *require_tag,
                    &permissions,
                )?;

                *applied_tags = new_applied_tags.clone();
                partial.applied_tags = Some(new_applied_tags);
            }
        }
        Channel::Forum {
            id,
            name,
            description,
            icon,
            nsfw,
            spoiler,
            tags,
            require_tag,
            default_sort,
            force_sort,
            default_layout,
            default_auto_archive_minutes,
            ..
        } => {
            if data.remove.contains(&v0::FieldsChannel::Icon) {
                if let Some(icon) = &icon {
                    db.mark_attachment_as_deleted(&icon.id).await?;
                }
            }

            for field in &data.remove {
                match field {
                    v0::FieldsChannel::Description => {
                        description.take();
                    }
                    v0::FieldsChannel::Icon => {
                        icon.take();
                    }
                    v0::FieldsChannel::Tags => {
                        tags.clear();
                    }
                    _ => {}
                }
            }

            if let Some(icon_id) = data.icon {
                partial.icon = Some(File::use_channel_icon(db, &icon_id, id, &user.id).await?);
                *icon = partial.icon.clone();
            }

            if let Some(new_name) = data.name {
                *name = new_name.clone();
                partial.name = Some(new_name);
            }

            if let Some(new_description) = data.description {
                partial.description = Some(new_description);
                *description = partial.description.clone();
            }

            if let Some(new_nsfw) = data.nsfw {
                *nsfw = new_nsfw;
                partial.nsfw = Some(new_nsfw);
            }

            if let Some(new_spoiler) = data.spoiler {
                *spoiler = new_spoiler;
                partial.spoiler = Some(new_spoiler);
            }

            if let Some(new_tags) = data.tags {
                let new_tags = validate_forum_tags(tags, new_tags)?;
                *tags = new_tags.clone();
                partial.tags = Some(new_tags);
            }

            if let Some(new_require_tag) = data.require_tag {
                *require_tag = new_require_tag;
                partial.require_tag = Some(new_require_tag);
            }

            if let Some(new_default_sort) = data.default_sort {
                *default_sort = new_default_sort.clone().into();
                partial.default_sort = Some(new_default_sort.into());
            }

            if let Some(new_force_sort) = data.force_sort {
                *force_sort = new_force_sort;
                partial.force_sort = Some(new_force_sort);
            }

            if let Some(new_default_layout) = data.default_layout {
                *default_layout = new_default_layout.clone().into();
                partial.default_layout = Some(new_default_layout.into());
            }

            if let Some(new_default_auto_archive_minutes) = data.default_auto_archive_minutes {
                *default_auto_archive_minutes = new_default_auto_archive_minutes;
                partial.default_auto_archive_minutes = Some(new_default_auto_archive_minutes);
            }
        }
        _ => return Err(create_error!(InvalidOperation)),
    };

    // An edit whose only ask is a `voice` body that asks for the settings
    // as they are stored (`VoiceEdit::asks_for_stored`) has nothing to
    // store: no write and no update, as for an edit that asks nothing. The
    // steps after the write still run (`follow_up_voice_edit`).
    let stores_nothing = voice_edit.asks_for_stored
        && partial == PartialChannel::default()
        && data.remove.is_empty();

    // A group's voice reset was written as a default configuration above, so
    // it must not also be cleared. The user limit is cleared inside the
    // `voice` written above, so that field goes no further: the model
    // refuses it, and apps and services from before it existed cannot read
    // it in an update's `clear`.
    //
    // A server text channel is written in one step that returns it as it
    // was stored right before the write (F3), and that becomes the
    // "before" of the audit entry and of `follow_up_voice_edit`: an edit
    // that raced this one is what the guest and call steps compare with,
    // never this request's stale read. An edit that writes `voice` (a body,
    // a cleared limit, or a removed `voice`) lands only over the settings
    // loaded above, taken before any arm changed them; a concurrent edit
    // of them refuses it (400 `VOICE_SETTINGS_CHANGED`, nothing written),
    // so a body built from a stale read, an app from before the mode
    // included, never writes over a mode stored in between. Any other edit
    // writes whatever `voice` is stored.
    let is_group = matches!(channel, Channel::Group { .. });
    let writes_voice = partial.voice.is_some()
        || data.voice.is_some()
        || data.remove.contains(&v0::FieldsChannel::Voice);
    let voice_read = channel_before_edit.stored_voice().cloned();
    if !stores_nothing {
        let remove = data
            .remove
            .into_iter()
            .filter(|field| !(is_group && matches!(field, v0::FieldsChannel::Voice)))
            .filter(|field| !matches!(field, v0::FieldsChannel::VoiceMaxUsers))
            .map(|f| f.into())
            .collect();
        if matches!(channel, Channel::TextChannel { .. }) {
            let expected = if writes_voice {
                VoiceExpectation::Stored(voice_read.as_ref())
            } else {
                VoiceExpectation::Any
            };
            channel_before_edit = channel
                .update_if_voice(db, partial, remove, expected)
                .await?;
        } else {
            channel.update(db, partial, remove).await?;
        }
    }

    // Written only once the edit is persisted, and before the de-voice block
    // below: its `?`s can still fail a request whose edit has already landed.
    record_channel_update(db, &user, &channel_before_edit, &channel, reason).await;

    // Protected channels (6.3 "Hooks", S2-D11): clearing the @everyone
    // override can take ViewChannel away (a channel allow over a server
    // default without it), so that edit reconciles the channel; no other
    // edit does, as nothing else this route writes is a permission. After
    // the write and its entry and BEFORE the voice teardown and sync below,
    // on every such edit (retrying it repairs a failed reconcile). The
    // result is kept: those always run, then a failed reconcile answers 500
    // with the edit in place (the `Member::remove` kept-second-release
    // shape), its error unchanged. A failed voice step is answered instead,
    // so the reconcile error is logged here. A channel without a seat list
    // is a no-op.
    let reconciled = if clears_default_permissions {
        log_reconcile_failure(channel.id(), reconcile_channel(db, channel.id()).await)
    } else {
        Ok(Vec::new())
    };

    // After every edit: guests out of a channel that no longer takes them,
    // and the call ended when the edit asked for that or changed the mode
    // with a call live after the write (see `follow_up_voice_edit` for
    // when each runs, and how a run that failed here is repaired). The
    // result is kept like the one above: the voice steps below always run,
    // then a failure is answered with the edit in place.
    let voice_followed_up = follow_up_voice_edit(
        db,
        voice_client,
        amqp,
        &user,
        &channel_before_edit,
        &channel,
        &voice_edit,
    )
    .await;

    if channel.voice().is_none() {
        // Pointer integrity: this PATCH may have just removed the channel's
        // voice information (remove: ["Voice"]) or disabled calling on it
        // (voice.disabled) - Channel::voice() returns None for both - which
        // tears the room down while Server.afk_channel_id may still point
        // here. This route never touches the server document, so without the
        // clear the designation survives as a pointer to what is now a plain
        // text channel. This block also runs for channels that never had
        // voice, so the clear is conditional: the helper compares the server's
        // current pointer and no-ops unless it is this channel.
        //
        // Ordered BEFORE the teardown on purpose. channel.update above has
        // already committed the voice removal, so the stale window is open
        // from that point and clearing first closes it as early as possible.
        // The reverse ordering would, on a teardown failure, leave the
        // designation pointing at a channel whose room is already destroyed -
        // exactly the defect being closed.
        if let Channel::TextChannel { server, id, .. } = &channel {
            Server::clear_afk_channel_if_pointing_at(db, server, id).await?;
        }

        // The server's guest voice channel is the same kind of pointer: a
        // channel with no voice is nowhere to take a guest. Cleared in this
        // place for the reasons given above.
        if let Channel::TextChannel { server, id, .. } = &channel {
            Server::clear_guest_voice_channel_if_pointing_at(db, server, id).await?;
        }

        delete_voice_channel(db, voice_client, &UserVoiceChannel::from_channel(&channel)).await?;
    }

    // A cleared default override changes what members may do in a call here:
    // push the new grants, as permissions_set_default does after its write. A
    // channel this edit de-voiced was torn down above instead.
    if clears_default_permissions && channel.voice().is_some() {
        if let Channel::TextChannel { server, .. } = &channel {
            let server = db.fetch_server(server).await?;
            revolt_database::voice::sync_voice_permissions(
                db,
                voice_client,
                &channel,
                Some(&server),
                None,
            )
            .await?;
        }
    }

    voice_followed_up?;
    reconciled?;

    Ok(Json(channel.into()))
}

/// What an edit does to a channel's voice settings, decided before anything
/// is written.
#[derive(Debug, Default, PartialEq)]
struct VoiceEdit {
    /// The settings to store in `voice`. Set only for a request that carries
    /// a `voice` body or clears the user limit, and not for one that asks
    /// for the settings as they are stored (`asks_for_stored`); nothing else
    /// writes `voice`.
    write: Option<VoiceInformation>,
    /// Whether the channel's call encryption mode differs after the edit.
    /// Without `ends_call`, the follow-up checks the call again after the
    /// write and ends a live one (`follow_up_voice_edit`).
    mode_changes: bool,
    /// Whether the request names the call encryption mode or the guest
    /// setting in its `voice` body, or removes `voice` (server channels
    /// only). No body an app from before the mode sends names either key.
    names_guest_or_mode: bool,
    /// Whether the request names the call encryption mode in its `voice`
    /// body (server channels only). With no end asked for and no change, a
    /// named Open or Encrypted-only mode has `follow_up_voice_edit` end a
    /// call that still runs another mode.
    names_mode: bool,
    /// Whether the request asks for the call to be ended: `end_call`
    /// together with a named mode or a removed `voice` (server channels
    /// only).
    ends_call: bool,
    /// Whether the request's `voice` body is `e2ee_mode: "Automatic"` and
    /// nothing else, on voice settings that store no mode: it asks for what
    /// is stored, so nothing is written for it, and an edit that asks
    /// nothing else stores and announces nothing (F17). Server channels
    /// only.
    asks_for_stored: bool,
}

fn mode_of(voice: Option<&VoiceInformation>) -> VoiceE2eeMode {
    voice.map(|voice| voice.mode()).unwrap_or_default()
}

fn guests_of(voice: Option<&VoiceInformation>) -> bool {
    voice.is_some_and(|voice| voice.guests_allowed())
}

/// The error a refused voice settings edit answers. Voice settings that
/// carry a mode this build does not know take no edit until the mode is
/// cleared, and say so; the rest are plain invalid requests.
fn voice_edit_refusal_error(refusal: VoiceEditRefusal) -> revolt_result::Error {
    match refusal {
        VoiceEditRefusal::StoredModeUnknown => create_error!(FailedValidation {
            error: VOICE_MODE_CLEAR_FIRST.to_string()
        }),
        VoiceEditRefusal::UnknownMode
        | VoiceEditRefusal::GuestsNeedOpen
        | VoiceEditRefusal::MaxUsersConflict => create_error!(InvalidOperation),
    }
}

/// Refuse an edit that a voice channel without a text chat never takes:
/// removing `voice`, a mode other than Encrypted only, letting guests in, or
/// becoming an announcement channel (`PartialChannel::refused_on_no_text`,
/// `InvalidOperation`). Every other channel passes.
///
/// The request is judged by the settings it would store, as
/// `plan_voice_edit` merges them, so an edit of the user limit alone goes
/// through and keeps the mode. `Channel::update_if_voice` and both drivers
/// refuse the same edits; the route asks first, before it claims or deletes
/// an icon.
fn refuse_edit_on_no_text(channel: &Channel, data: &v0::DataEditChannel) -> Result<()> {
    if channel.refuse_no_text().is_ok() {
        return Ok(());
    }

    let clears_limit = data.remove.contains(&v0::FieldsChannel::VoiceMaxUsers);
    let removes_voice = data.remove.contains(&v0::FieldsChannel::Voice);

    let voice = if !removes_voice && (data.voice.is_some() || clears_limit) {
        Some(
            merge_voice_edit(channel.stored_voice(), data.voice.as_ref(), clears_limit)
                .map_err(voice_edit_refusal_error)?,
        )
    } else {
        None
    };
    let edit = PartialChannel {
        voice,
        announcement: data.announcement,
        ..Default::default()
    };

    if removes_voice || edit.refused_on_no_text(&[]) {
        return Err(create_error!(InvalidOperation));
    }

    Ok(())
}

/// What this edit stores in `voice`, or its refusal. No reads: the channel
/// as loaded, the request, and whether the mode feature is on.
///
/// A body with neither `e2ee_mode` nor `allow_guests` is what apps from
/// before the mode existed send: it replaces the limit and the switch whole
/// and keeps the stored mode and guest setting. A body with either, or a
/// `VoiceMaxUsers` in `remove`, keeps every key it leaves out
/// (`merge_voice_edit`). `remove` runs first, as in the route, so a body
/// beside a removed `Voice` is merged onto nothing.
///
/// `e2ee_mode: "Automatic"` and nothing else, on voice settings that store
/// no mode, is what is stored: nothing is written for it
/// (`VoiceEdit::asks_for_stored`). It still names the mode, so the work
/// after the edit runs as for any other body that names it.
///
/// Refused with `InvalidOperation` unless named:
/// - the mode, the guest setting, `VoiceMaxUsers`, or `end_call` beside a
///   `voice` body, on anything but a server text channel (a thread's
///   creator gets here without ManageChannel);
/// - `VoiceMaxUsers` on a channel with no voice settings, or beside a
///   removed `Voice` or a body `max_users`;
/// - a removed `Voice` beside a body that names the mode or the guest
///   setting;
/// - guests without the Open mode, and a mode this build does not know;
/// - any voice edit but clearing the mode while the stored mode is one
///   this build does not know (`FailedValidation`, see
///   `voice_edit_refusal_error`);
/// - with the feature off, an edit that newly sets a mode or newly lets
///   guests in (`FeatureDisabled`). Going back to Automatic, turning guests
///   off and sending a stored value again stay allowed.
///
/// A group keeps its whole-settings replace and never gets a mode.
fn plan_voice_edit(
    channel: &Channel,
    data: &v0::DataEditChannel,
    mode_feature_enabled: bool,
) -> Result<VoiceEdit> {
    let body_mode = data.voice.as_ref().and_then(|voice| voice.e2ee_mode);
    let names_mode = body_mode.is_some();
    let has_new_key = names_mode
        || data
            .voice
            .as_ref()
            .is_some_and(|voice| voice.allow_guests.is_some());
    let clears_limit = data.remove.contains(&v0::FieldsChannel::VoiceMaxUsers);
    let removes_voice = data.remove.contains(&v0::FieldsChannel::Voice);
    let wants_call_ended = data.end_call == Some(true);

    let Channel::TextChannel { voice: stored, .. } = channel else {
        if has_new_key || clears_limit || (wants_call_ended && data.voice.is_some()) {
            return Err(create_error!(InvalidOperation));
        }

        let write = match (channel, &data.voice) {
            (Channel::Group { .. }, Some(body)) => {
                Some(merge_voice_edit(None, Some(body), false).map_err(voice_edit_refusal_error)?)
            }
            _ => None,
        };

        return Ok(VoiceEdit {
            write,
            ..Default::default()
        });
    };
    let stored = stored.as_ref();
    let stored_mode = mode_of(stored);

    if clears_limit && (removes_voice || stored.is_none()) {
        return Err(create_error!(InvalidOperation));
    }

    if removes_voice && has_new_key {
        return Err(create_error!(InvalidOperation));
    }

    if data.voice.is_none() && !clears_limit {
        // `voice` is left alone, or removed whole and its mode with it.
        return Ok(VoiceEdit {
            write: None,
            mode_changes: removes_voice && stored_mode != VoiceE2eeMode::Automatic,
            names_guest_or_mode: removes_voice,
            names_mode: false,
            ends_call: wants_call_ended && removes_voice,
            asks_for_stored: false,
        });
    }

    // Over a mode this build does not know, only clearing it is taken.
    if stored_mode == VoiceE2eeMode::Unknown
        && !removes_voice
        && body_mode.is_some_and(|mode| mode != v0::VoiceE2eeMode::Automatic)
    {
        return Err(voice_edit_refusal_error(
            VoiceEditRefusal::StoredModeUnknown,
        ));
    }

    let base = if removes_voice { None } else { stored };
    let merged = merge_voice_edit(base, data.voice.as_ref(), clears_limit)
        .map_err(voice_edit_refusal_error)?;

    if !mode_feature_enabled && voice_edit_needs_mode_feature(stored, Some(&merged)) {
        return Err(create_error!(FeatureDisabled {
            feature: "voice_e2ee_mode".to_string()
        }));
    }

    // Automatic alone over settings that store no mode (F17): what would
    // be written is what is stored, so nothing is. A written-out Automatic,
    // or any other key beside it, is still a write.
    let only_automatic = data.voice.as_ref().is_some_and(|body| {
        body.e2ee_mode == Some(v0::VoiceE2eeMode::Automatic)
            && body.allow_guests.is_none()
            && body.max_users.is_none()
            && body.disabled.is_none()
    });
    let asks_for_stored =
        only_automatic && !clears_limit && !removes_voice && stored == Some(&merged);

    Ok(VoiceEdit {
        mode_changes: merged.mode() != stored_mode,
        write: if asks_for_stored { None } else { Some(merged) },
        names_guest_or_mode: has_new_key || removes_voice,
        names_mode,
        ends_call: wants_call_ended && (names_mode || removes_voice),
        asks_for_stored,
    })
}

/// `plan_voice_edit` with the configured feature switch, then the two
/// refusals that need a read. See `check_voice_edit_with`.
async fn check_voice_edit(
    db: &Database,
    voice_client: &VoiceClient,
    channel: &Channel,
    data: &v0::DataEditChannel,
) -> Result<VoiceEdit> {
    let mode_feature_enabled = revolt_config::config()
        .await
        .features
        .voice_e2ee_mode
        .enabled;

    check_voice_edit_with(db, voice_client, channel, data, mode_feature_enabled).await
}

/// `check_voice_edit`, given the feature switch.
///
/// On a server text channel, after `plan_voice_edit`:
/// - the server's AFK channel may not start to require an encryption
///   device: the idle sweep moves members into it whatever app they use
///   (`InvalidOperation`);
/// - a mode change while a call is live is refused with `VoiceCallActive`
///   unless the request carries `end_call: true`. Removing `voice` from a
///   channel that has a mode is such a change. A failed read refuses too.
///   A call that goes live after this check and before the write is ended
///   by `follow_up_voice_edit`, which checks again.
async fn check_voice_edit_with(
    db: &Database,
    voice_client: &VoiceClient,
    channel: &Channel,
    data: &v0::DataEditChannel,
    mode_feature_enabled: bool,
) -> Result<VoiceEdit> {
    let edit = plan_voice_edit(channel, data, mode_feature_enabled)?;

    let Channel::TextChannel { server, id, .. } = channel else {
        return Ok(edit);
    };

    let requires_device_after = edit
        .write
        .as_ref()
        .is_some_and(|voice| voice.mode().requires_device());
    if requires_device_after && !channel.voice_mode().requires_device() {
        let designated = db.fetch_server(server).await?.afk_channel_id;
        if designated.as_deref() == Some(id.as_str()) {
            return Err(create_error!(InvalidOperation));
        }
    }

    if edit.mode_changes
        && data.end_call != Some(true)
        && voice_channel_call_live(db, voice_client, &UserVoiceChannel::from_channel(channel))
            .await?
    {
        return Err(create_error!(VoiceCallActive));
    }

    Ok(edit)
}

/// The work an edit leaves behind once it is stored. Server text channels
/// only; the route calls it after every edit.
///
/// - The channel now takes no guest calls (`channel_takes_guest_calls`),
///   and either the request named the guest setting, the mode or a
///   removed `voice` (`VoiceEdit::names_guest_or_mode`), or the channel
///   took guest calls before this edit, whatever field took that away (it
///   went mature, calling was turned off): the server's guest voice
///   channel is cleared if it is this channel, and guests are removed from
///   the call. Both halves at once run it once.
/// - The request asked for the call to be ended (`VoiceEdit::ends_call`):
///   it is ended, whether or not the mode changed this time.
/// - The mode changed and the request did not ask for the call to be
///   ended: the call is checked again (`voice_channel_call_live`) and, if
///   it is live, ended as above. The check before the write
///   (`check_voice_edit_with`) refused a live call, but a join can complete
///   between that check and the write, admitted under the old mode
///   (FA-M1 (c)). It runs after the guest step, as the asked-for end does.
/// - Neither, the stored mode is Open or Encrypted-only, and the request
///   names that mode (`VoiceEdit::names_mode`) or this edit let guests in
///   (the channel takes guest calls now and did not before): the call is
///   ended if a connection in it was minted under another mode
///   (`voice_call_runs_another_mode`). That repairs a mode change whose end
///   failed when the mode is sent again (shipped apps send it only with a
///   change, or with `end_call` on their retry, which the first arm takes),
///   and it keeps guests out of a call that still holds Encrypted-only
///   devices. A call that runs the stored mode is not touched.
///
///   Automatic is not checked: the check would ask the media server on every
///   `e2ee_mode: "Automatic"` body (F17). So an Encrypted-only to Automatic
///   change whose end failed is repaired only by `end_call: true`; until then
///   Encrypted-only devices sit beside Automatic joiners, and that mixed room
///   is what the media MAJOR-4 check (an Encrypted-only app never shows green
///   and never publishes plaintext there) has to hold for.
///
/// An edit of a channel that took no guest calls, naming neither key
/// (every body an app from before the mode sends, on an ordinary voice
/// channel), asks nothing of the call: no roster read and no question to
/// the media server, so a failing media server cannot fail that edit.
///
/// Every step is safe to run again. A request that names the key runs the
/// guest step whatever is stored, so sending a guest toggle-off, a mode
/// change or a removed `voice` again repairs a run that failed, although
/// the channel no longer took guest calls before the second send (F1). A
/// change that names neither key (going mature) runs it on the transition
/// only; after a failed run, an edit naming `allow_guests: false` repairs
/// it, and a disabled or removed `voice` is torn down whole by the route.
///
/// Every step runs; the first error is answered, with the edit stored,
/// except a failed guest step on a channel that took no guest calls before
/// this edit, which is logged (MINOR-1). There the step is only a repair
/// (of a run that failed earlier, or of nothing): answering it would fail
/// an edit, such as `remove: ["Voice"]` on a channel with a stale node key
/// and nobody in the call, that answered 200 before the guest step existed.
/// An edit that asks for the stored settings (`VoiceEdit::asks_for_stored`,
/// F17) is one of these, as settings with no mode take no guests, and is
/// named as well so that it never fails whatever the guest rule becomes.
///
/// A failed end after a mode change that did not ask for it is re-driven
/// by sending the same edit again only through the mode check above (Open
/// and Encrypted-only): the mode no longer changes, so neither the check
/// before the write nor the one after it runs. The same edit with
/// `end_call: true` re-drives it for every mode (`VoiceEdit::ends_call`
/// ends the call whether or not the mode changes this time), as it does a
/// failed asked-for end. A stale settings screen that sends the stored
/// mode again now asks the media server, and a failure there answers the
/// edit with an error, the edit stored.
///
/// The notice describes a change, so it is posted only when this edit made
/// calls less protected, into the channel's own chat. A failed send does
/// not fail the edit.
async fn follow_up_voice_edit(
    db: &Database,
    voice_client: &VoiceClient,
    amqp: &AMQP,
    actor: &User,
    before: &Channel,
    after: &Channel,
    edit: &VoiceEdit,
) -> Result<()> {
    let Channel::TextChannel { server, id, .. } = after else {
        return Ok(());
    };

    let call = UserVoiceChannel::from_channel(after);
    let mut outcome: Result<()> = Ok(());

    // Never keyed on a `voice` body alone: every limit or switch edit from
    // an app before the mode would then read the roster and ask the media
    // server, and fail when it fails (R1/R2-M1).
    if !channel_takes_guest_calls(after)
        && (edit.names_guest_or_mode || channel_takes_guest_calls(before))
    {
        let cleared = Server::clear_guest_voice_channel_if_pointing_at(db, server, id).await;
        let removed = remove_guests_from_voice_channel(db, voice_client, &call).await;
        let guests_out = cleared.and(removed);
        if edit.asks_for_stored || !channel_takes_guest_calls(before) {
            // The channel took no guest calls before this edit, so the step
            // is a repair (MINOR-1). `e2ee_mode: "Automatic"` over no mode
            // is one such edit: it does nothing and gives no error, flag on
            // or off (the steward's F17 rule). The step still runs, so
            // sending the edit again repairs a run that failed (F1), but
            // its own failure (a stale node key, a media server that is
            // down) is logged and not answered. On a channel that took
            // guest calls the failure is answered: guests may still be in
            // the call.
            if let Err(error) = guests_out {
                log::warn!(
                    "guest repair after an edit of channel {} failed: {:?}",
                    id,
                    error
                );
            }
        } else {
            outcome = outcome.and(guests_out);
        }
    }

    if edit.ends_call {
        let ended = end_voice_channel_call(db, voice_client, &call).await;
        outcome = outcome.and(ended);
    } else if edit.mode_changes {
        // FA-M1 (c): a join can complete between the live check before the
        // write and the write itself, under the old mode. The new mode is
        // stored now, so the call is checked again and a live one is ended
        // as an asked-for end is. A failed check or end is answered like a
        // failed asked-for end, with the edit stored; the same edit with
        // `end_call: true` re-drives it (see the doc above).
        let ended = match voice_channel_call_live(db, voice_client, &call).await {
            Ok(true) => end_voice_channel_call(db, voice_client, &call).await,
            Ok(false) => Ok(()),
            Err(error) => Err(error),
        };
        outcome = outcome.and(ended);
    } else if (edit.names_mode
        || (channel_takes_guest_calls(after) && !channel_takes_guest_calls(before)))
        && matches!(
            after.voice_mode(),
            VoiceE2eeMode::Open | VoiceE2eeMode::EncryptedOnly
        )
    {
        // (iv): the request names the mode it finds stored, or lets guests
        // in. A call whose end failed after an earlier mode change is still
        // up, its connections minted under the old mode; sending the mode
        // again, or turning guests on, ends it. Ended whole, never only the
        // mismatched connections (see `voice_call_runs_another_mode`). A
        // call that runs the stored mode is left alone. A failed check or
        // end is answered as above.
        let mode = after.voice_mode();
        let ended = match voice_call_runs_another_mode(db, voice_client, &call, mode).await {
            Ok(true) => end_voice_channel_call(db, voice_client, &call).await,
            Ok(false) => Ok(()),
            Err(error) => Err(error),
        };
        outcome = outcome.and(ended);
    }

    if let Some(content) = weakening_notice(before.stored_voice(), after.stored_voice()) {
        SystemMessage::Text { content }
            .into_message(id.to_string())
            .send(
                db,
                Some(amqp),
                actor.as_author_for_system(),
                None,
                None,
                after,
                false,
            )
            .await
            .ok();
    }

    outcome
}

/// The notice for an edit that made calls in a channel less protected, if
/// it did (`voice_edit_weakens`): the mode went to Open, or from one that
/// requires encryption back to Automatic, or guests were let in.
fn weakening_notice(
    before: Option<&VoiceInformation>,
    after: Option<&VoiceInformation>,
) -> Option<String> {
    if !voice_edit_weakens(before, after) {
        return None;
    }

    let (old, new) = (mode_of(before), mode_of(after));
    let mut lines = Vec::new();

    if new == VoiceE2eeMode::Open && old != VoiceE2eeMode::Open {
        lines.push("Calls in this channel are no longer end-to-end encrypted.");
    } else if new == VoiceE2eeMode::Automatic && old.requires_device() {
        lines.push(
            "Calls in this channel no longer require encryption. A call here is \
             unencrypted while someone in it cannot encrypt.",
        );
    }

    if guests_of(after) && !guests_of(before) {
        lines.push("Guests can now join calls in this channel.");
    }

    if lines.is_empty() {
        None
    } else {
        Some(lines.join(" "))
    }
}

/// Write the `channel_update` audit entry for an edit that has been persisted.
///
/// Server channels only: a text channel, a forum, or a thread, which is logged
/// under its own server with the thread as the target. Groups never log,
/// whatever changed. No entry when the edit changed nothing (see
/// `channel_update_changes`). A thread creator's edits of their own thread
/// (rename, archive, auto-archive, applied tags) are logged like anyone
/// else's: the target is the channel, never the actor.
async fn record_channel_update(
    db: &Database,
    actor: &User,
    before: &Channel,
    after: &Channel,
    reason: Option<String>,
) {
    let Some(server) = after.server() else {
        return;
    };

    let changes = channel_update_changes(before, after);
    if changes.is_empty() {
        return;
    }

    AuditLogEntry::record(
        db,
        AuditLogDraft {
            server: server.to_string(),
            actor: Some(actor.id.clone()),
            action: AuditLogAction::ChannelUpdate,
            target: Some(after.id().to_string()),
            changes,
            reason,
            ..Default::default()
        },
    )
    .await;
}

/// The `channel_update` changes between a server channel as loaded before an
/// edit and as it stands after the update.
///
/// One change for each field `DataEditChannel` can set or `FieldsChannel` can
/// remove on that channel type, and only when the value really differs, so
/// saving an unchanged settings form records nothing. Value shapes:
/// - Scalars carry old and new with their natural type: `name`,
///   `description` as `String`; `nsfw`, `spoiler`, `announcement`,
///   `archived`, `require_tag`, `force_sort` as `Bool`; `slowmode` and the
///   auto-archive durations as `Int`; `applied_tags` as a `StringList` of tag
///   ids; `default_sort` / `default_layout` as their variant names. An empty
///   description counts as no description (no `old` / no `new`), an unset
///   `announcement` as `false` and an unset `slowmode` as `0`, because that
///   is what each means.
/// - `icon` carries only `new`: `Bool(true)` when one was set or replaced,
///   `Bool(false)` when it was removed. File ids are not recorded.
/// - `voice`, `tags` and `default_permissions` are structured, so they carry
///   only `new: Bool(true)`, meaning "changed". Their contents are not copied
///   into the log.
/// - `voice.e2ee_mode` (the mode's name) and `voice.allow_guests` (`Bool`)
///   carry old and new, beside the `voice` marker and right after it. No
///   voice settings, or none of that key, read as `Automatic` and `false`.
///
/// Left out: `archived_timestamp`, which the route stamps as a side effect of
/// `archived`, and `owner`, which only groups have. A group, or any other
/// channel type that is not a server channel, answers no changes.
fn channel_update_changes(before: &Channel, after: &Channel) -> Vec<AuditLogChange> {
    fn push_if_changed(
        changes: &mut Vec<AuditLogChange>,
        key: &str,
        old: Option<AuditValue>,
        new: Option<AuditValue>,
    ) {
        if old != new {
            changes.push(AuditLogChange::new(key, old, new));
        }
    }

    fn changed_marker(changes: &mut Vec<AuditLogChange>, key: &str, changed: bool, new: bool) {
        if changed {
            changes.push(AuditLogChange::new(key, None, Some(AuditValue::Bool(new))));
        }
    }

    /// A unit enum's variant name, which is also its name on the wire.
    fn variant_name<T: std::fmt::Debug>(value: &T) -> Option<AuditValue> {
        Some(AuditValue::String(format!("{:?}", value)))
    }

    let text = |value: &Option<String>| {
        value
            .clone()
            .filter(|value| !value.is_empty())
            .map(AuditValue::String)
    };
    let flag = |value: bool| Some(AuditValue::Bool(value));
    let minutes = |value: u32| Some(AuditValue::Int(i64::from(value)));
    let seconds = |value: &Option<u64>| {
        Some(AuditValue::Int(
            value.unwrap_or(0).min(i64::MAX as u64) as i64
        ))
    };
    let file_id = |file: &Option<File>| file.as_ref().map(|file| file.id.clone());

    let mut changes = Vec::new();

    if let (
        Channel::TextChannel { name: old, .. }
        | Channel::Thread { name: old, .. }
        | Channel::Forum { name: old, .. },
        Channel::TextChannel { name: new, .. }
        | Channel::Thread { name: new, .. }
        | Channel::Forum { name: new, .. },
    ) = (before, after)
    {
        push_if_changed(
            &mut changes,
            "name",
            Some(AuditValue::String(old.clone())),
            Some(AuditValue::String(new.clone())),
        );
    }

    if let (
        Channel::TextChannel {
            description: old_description,
            icon: old_icon,
            nsfw: old_nsfw,
            spoiler: old_spoiler,
            default_permissions: old_default_permissions,
            ..
        }
        | Channel::Forum {
            description: old_description,
            icon: old_icon,
            nsfw: old_nsfw,
            spoiler: old_spoiler,
            default_permissions: old_default_permissions,
            ..
        },
        Channel::TextChannel {
            description,
            icon,
            nsfw,
            spoiler,
            default_permissions,
            ..
        }
        | Channel::Forum {
            description,
            icon,
            nsfw,
            spoiler,
            default_permissions,
            ..
        },
    ) = (before, after)
    {
        push_if_changed(
            &mut changes,
            "description",
            text(old_description),
            text(description),
        );
        changed_marker(
            &mut changes,
            "icon",
            file_id(old_icon) != file_id(icon),
            icon.is_some(),
        );
        push_if_changed(&mut changes, "nsfw", flag(*old_nsfw), flag(*nsfw));
        push_if_changed(&mut changes, "spoiler", flag(*old_spoiler), flag(*spoiler));
        changed_marker(
            &mut changes,
            "default_permissions",
            old_default_permissions != default_permissions,
            true,
        );
    }

    match (before, after) {
        (
            Channel::TextChannel {
                voice: old_voice,
                slowmode: old_slowmode,
                announcement: old_announcement,
                ..
            },
            Channel::TextChannel {
                voice,
                slowmode,
                announcement,
                ..
            },
        ) => {
            changed_marker(&mut changes, "voice", old_voice != voice, true);
            push_if_changed(
                &mut changes,
                "voice.e2ee_mode",
                variant_name(&mode_of(old_voice.as_ref())),
                variant_name(&mode_of(voice.as_ref())),
            );
            push_if_changed(
                &mut changes,
                "voice.allow_guests",
                flag(guests_of(old_voice.as_ref())),
                flag(guests_of(voice.as_ref())),
            );
            push_if_changed(
                &mut changes,
                "slowmode",
                seconds(old_slowmode),
                seconds(slowmode),
            );
            push_if_changed(
                &mut changes,
                "announcement",
                flag(old_announcement.unwrap_or(false)),
                flag(announcement.unwrap_or(false)),
            );
        }
        (
            Channel::Thread {
                archived: old_archived,
                auto_archive_minutes: old_auto_archive_minutes,
                applied_tags: old_applied_tags,
                ..
            },
            Channel::Thread {
                archived,
                auto_archive_minutes,
                applied_tags,
                ..
            },
        ) => {
            push_if_changed(
                &mut changes,
                "archived",
                flag(*old_archived),
                flag(*archived),
            );
            push_if_changed(
                &mut changes,
                "auto_archive_minutes",
                minutes(*old_auto_archive_minutes),
                minutes(*auto_archive_minutes),
            );
            push_if_changed(
                &mut changes,
                "applied_tags",
                Some(AuditValue::StringList(old_applied_tags.clone())),
                Some(AuditValue::StringList(applied_tags.clone())),
            );
        }
        (
            Channel::Forum {
                tags: old_tags,
                require_tag: old_require_tag,
                default_sort: old_default_sort,
                force_sort: old_force_sort,
                default_layout: old_default_layout,
                default_auto_archive_minutes: old_default_auto_archive_minutes,
                ..
            },
            Channel::Forum {
                tags,
                require_tag,
                default_sort,
                force_sort,
                default_layout,
                default_auto_archive_minutes,
                ..
            },
        ) => {
            changed_marker(&mut changes, "tags", old_tags != tags, true);
            push_if_changed(
                &mut changes,
                "require_tag",
                flag(*old_require_tag),
                flag(*require_tag),
            );
            push_if_changed(
                &mut changes,
                "default_sort",
                variant_name(old_default_sort),
                variant_name(default_sort),
            );
            push_if_changed(
                &mut changes,
                "force_sort",
                flag(*old_force_sort),
                flag(*force_sort),
            );
            push_if_changed(
                &mut changes,
                "default_layout",
                variant_name(old_default_layout),
                variant_name(default_layout),
            );
            push_if_changed(
                &mut changes,
                "default_auto_archive_minutes",
                minutes(*old_default_auto_archive_minutes),
                minutes(*default_auto_archive_minutes),
            );
        }
        _ => {}
    }

    changes
}

/// Whether this edit leaves a server text channel behind a client gate (see
/// `client_gate_is_set`) that does not already hold it as an enabled voice
/// channel: gated after the edit, and not both gated and an enabled voice
/// channel before it. Together with `voice_after_edit` that is exactly an
/// edit that makes the channel a gated, enabled voice channel when it was
/// not one (wave BG audit BGA-1). On an enabled voice channel it is the plain
/// transition, no gate before and at least one after. On a gated channel
/// whose voice is disabled or absent it is any edit that keeps a gate, so an
/// edit that also turns the voice back on counts as putting the gate on.
///
/// The values after the edit follow the route's in-memory order in the
/// `TextChannel` arm: `remove` runs first, then the body's fields, so here a
/// `description` in the body wins over a `Description` in `remove`. The
/// stored result of that conflict is driver-dependent: the Reference driver
/// applies the body and unsets last, so the removal wins there, and MongoDB
/// rejects an update that sets and unsets the same field. Reading the
/// in-memory order can only refuse an edit that would not have stored a
/// gate, never let one through. Any other channel type answers `false`; only
/// a `TextChannel` can be a voice channel, and so an AFK channel.
fn gates_turned_on(channel: &Channel, data: &v0::DataEditChannel) -> bool {
    let Channel::TextChannel {
        description,
        nsfw,
        spoiler,
        voice,
        ..
    } = channel
    else {
        return false;
    };

    let description_after = match &data.description {
        Some(description) => Some(description.as_str()),
        None if data.remove.contains(&v0::FieldsChannel::Description) => None,
        None => description.as_deref(),
    };

    let gated_voice_before = client_gate_is_set(*nsfw, *spoiler, description.as_deref())
        && voice.as_ref().is_some_and(|voice| !voice.disabled);

    !gated_voice_before
        && client_gate_is_set(
            data.nsfw.unwrap_or(*nsfw),
            data.spoiler.unwrap_or(*spoiler),
            description_after,
        )
}

/// Whether a server text channel is still an enabled voice channel once this
/// edit lands (`Channel::voice()` on the result: voice information present
/// and not disabled). Same in-memory order as above: a `voice` in the body
/// wins over a `Voice` in `remove` here, and the stored result of that
/// conflict is driver-dependent in the same way. Any other channel type
/// answers `false`.
///
/// The settings after the edit are the ones the route stores
/// (`merge_voice_edit`): a body from before the mode existed turns calling
/// on unless it says `disabled`, and a body that names the mode or the
/// guest setting keeps the stored switch. An edit the merge refuses answers
/// `false`; the route refuses it right after.
fn voice_after_edit(channel: &Channel, data: &v0::DataEditChannel) -> bool {
    let Channel::TextChannel { voice, .. } = channel else {
        return false;
    };

    let removes_voice = data.remove.contains(&v0::FieldsChannel::Voice);
    let clears_limit = data.remove.contains(&v0::FieldsChannel::VoiceMaxUsers);

    if data.voice.is_none() && !clears_limit {
        return !removes_voice && voice.as_ref().is_some_and(|voice| !voice.disabled);
    }

    let stored = if removes_voice { None } else { voice.as_ref() };
    merge_voice_edit(stored, data.voice.as_ref(), clears_limit)
        .is_ok_and(|voice| !voice.disabled)
}

/// Validate a submitted forum tag set against the forum's current tags and
/// resolve it into stored tags (existing ids must reference current tags; new
/// tags get server-assigned ids).
fn validate_forum_tags(
    current: &[revolt_database::ForumTag],
    submitted: Vec<v0::DataForumTag>,
) -> Result<Vec<revolt_database::ForumTag>> {
    if submitted.len() > crate::util::threads::MAX_FORUM_TAGS {
        return Err(create_error!(InvalidProperty));
    }

    let mut resolved: Vec<revolt_database::ForumTag> = Vec::with_capacity(submitted.len());
    for tag in submitted {
        let name = tag.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 32 {
            return Err(create_error!(InvalidProperty));
        }

        if let Some(emoji) = &tag.emoji {
            if emoji.is_empty() || emoji.chars().count() > 128 {
                return Err(create_error!(InvalidProperty));
            }
        }

        if resolved
            .iter()
            .any(|existing| existing.name.eq_ignore_ascii_case(&name))
        {
            return Err(create_error!(InvalidProperty));
        }

        let id = match tag.id {
            Some(id) => {
                // Must reference a tag that exists, exactly once.
                if !current.iter().any(|existing| existing.id == id)
                    || resolved.iter().any(|existing| existing.id == id)
                {
                    return Err(create_error!(InvalidProperty));
                }
                id
            }
            None => ulid::Ulid::new().to_string(),
        };

        resolved.push(revolt_database::ForumTag {
            id,
            name,
            emoji: tag.emoji,
            moderated: tag.moderated,
        });
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use crate::util::test::TestHarness;
    use revolt_models::v0;
    use rocket::http::{ContentType, Status};

    #[test]
    fn spoiler_only_edit_is_not_a_no_op() {
        crate::util::test::rt().block_on(spoiler_only_edit_is_not_a_no_op_case())
    }

    async fn spoiler_only_edit_is_not_a_no_op_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _channels) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        // A request that ONLY flips the spoiler flag must be applied — this
        // guards the early no-op return at the top of the route.
        let response = TestHarness::with_session(
            session,
            harness
                .client
                .patch(format!("/channels/{}", channel.id()))
                .header(ContentType::JSON)
                .body(json!({ "spoiler": true }).to_string()),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        let edited = response.into_json::<v0::Channel>().await.expect("channel");
        assert!(matches!(edited, v0::Channel::TextChannel { spoiler: true, .. }));

        // And it persisted, not just echoed.
        let stored = harness
            .db
            .fetch_channel(channel.id())
            .await
            .expect("channel");
        assert!(matches!(
            stored,
            revolt_database::Channel::TextChannel { spoiler: true, .. }
        ));
    }

    // ---- audit log (moderation slice 1) -----------------------------------

    /// Where the audit trail sits in the route:
    /// - the reason is validated before the channel is even loaded, so an
    ///   over-long reason refuses the edit instead of failing after it;
    /// - the "before" snapshot is the very next statement after the load,
    ///   ahead of every in-place write;
    /// - the entry is written after the update and before the de-voice block,
    ///   whose `?`s must not lose the record of an edit that has landed.
    ///
    /// Control: the record call moved above `channel .update_if_voice(`.
    #[test]
    fn the_route_audits_from_a_snapshot_taken_before_any_write() {
        let body = route_body();

        assert_eq!(
            body.matches(
                "let mut channel = target.as_channel(db).await?; \
                 let mut channel_before_edit = channel.clone();"
            )
            .count(),
            1,
            "the snapshot must directly follow the load: {body}"
        );

        let mut previous = 0;
        for step in [
            "let reason = reason.validated()?;",
            "let mut channel = target.as_channel(db).await?;",
            "permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;",
            "let mut partial",
            "channel .update_if_voice(",
            "record_channel_update(db, &user, &channel_before_edit, &channel, reason).await;",
            "if channel.voice().is_none()",
        ] {
            let at = body
                .find(step)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", step, body));
            assert!(previous <= at, "`{}` is out of order: {}", step, body);
            previous = at;
        }
        assert_eq!(body.matches("reason.validated()").count(), 1, "{body}");
        assert_eq!(body.matches("record_channel_update(").count(), 1, "{body}");
    }

    /// PATCH a channel with an optional `X-Audit-Log-Reason` header. Returns
    /// the status and the response body.
    async fn audit_patch(
        harness: &TestHarness,
        session: &revolt_database::Session,
        channel_id: &str,
        body: serde_json::Value,
        reason: Option<&str>,
    ) -> (Status, String) {
        let mut request = harness
            .client
            .patch(format!("/channels/{}", channel_id))
            .header(ContentType::JSON)
            .body(body.to_string());
        if let Some(reason) = reason {
            request = request.header(rocket::http::Header::new(
                "X-Audit-Log-Reason",
                reason.to_string(),
            ));
        }

        let response = TestHarness::with_session(session.clone(), request).await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    async fn audit_entries(
        harness: &TestHarness,
        server_id: &str,
    ) -> Vec<revolt_database::AuditLogEntry> {
        harness
            .db
            .fetch_audit_log(server_id, None, 50, None, None)
            .await
            .expect("audit log")
    }

    /// The `channel_update` entries in `server_id` that target `channel_id`.
    async fn channel_updates(
        harness: &TestHarness,
        server_id: &str,
        channel_id: &str,
    ) -> Vec<revolt_database::AuditLogEntry> {
        audit_entries(harness, server_id)
            .await
            .into_iter()
            .filter(|entry| {
                entry.action == revolt_database::AuditLogAction::ChannelUpdate
                    && entry.target.as_deref() == Some(channel_id)
            })
            .collect()
    }

    async fn stored_channel_name(harness: &TestHarness, id: &str) -> String {
        match harness.db.fetch_channel(id).await.expect("channel") {
            revolt_database::Channel::TextChannel { name, .. }
            | revolt_database::Channel::Thread { name, .. }
            | revolt_database::Channel::Forum { name, .. }
            | revolt_database::Channel::Group { name, .. } => name,
            other => panic!("expected a named channel, got {:?}", other),
        }
    }

    /// A rename: exactly one `channel_update` entry under the channel's
    /// server, with the owner as actor, the channel as target, the old and new
    /// name, and the percent-encoded reason header decoded. Control: the
    /// record call deleted.
    #[test]
    fn a_rename_records_one_channel_update_with_its_reason() {
        crate::util::test::rt().block_on(a_rename_records_one_channel_update_with_its_reason_case())
    }

    async fn a_rename_records_one_channel_update_with_its_reason_case() {
        use revolt_database::{AuditLogAction, AuditLogChange, AuditValue};

        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = harness.new_channel(&server).await;
        let before = stored_channel_name(&harness, channel.id()).await;
        assert_ne!(before, "renamed", "fixture must not already carry the name");

        let (status, body) = audit_patch(
            &harness,
            &session,
            channel.id(),
            json!({ "name": "renamed" }),
            Some("rename%20reason"),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(stored_channel_name(&harness, channel.id()).await, "renamed");

        let entries = channel_updates(&harness, &server.id, channel.id()).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        let entry = &entries[0];
        assert_eq!(entry.server, server.id);
        assert_eq!(entry.action, AuditLogAction::ChannelUpdate);
        assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(entry.target.as_deref(), Some(channel.id()));
        assert_eq!(entry.channel, None);
        assert_eq!(entry.count, None);
        assert_eq!(entry.reason.as_deref(), Some("rename reason"));
        assert_eq!(
            entry.changes,
            vec![AuditLogChange::new(
                "name",
                Some(AuditValue::String(before)),
                Some(AuditValue::String("renamed".to_string())),
            )]
        );
    }

    /// Edits that change nothing record nothing: the early return for an
    /// empty body, a rename to the current name, flags set to the values they
    /// already hold (an unset announcement and slowmode mean off), and
    /// removing an icon that is not there. Control: the empty-changes check
    /// dropped from `record_channel_update`.
    #[test]
    fn edits_that_change_nothing_record_nothing() {
        crate::util::test::rt().block_on(edits_that_change_nothing_record_nothing_case())
    }

    async fn edits_that_change_nothing_record_nothing_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = harness.new_channel(&server).await;
        let name = stored_channel_name(&harness, channel.id()).await;

        for body in [
            json!({}),
            json!({ "remove": [] }),
            json!({ "name": name }),
            json!({ "nsfw": false, "spoiler": false }),
            json!({ "announcement": false, "slowmode": 0 }),
            json!({ "remove": ["Icon"] }),
        ] {
            let (status, response) = audit_patch(
                &harness,
                &session,
                channel.id(),
                body.clone(),
                Some("nothing%20at%20all"),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}: {response}");
        }

        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);
    }

    /// Groups are not server channels: editing one, with a reason, records
    /// nothing, neither under the group's id nor under a server the same user
    /// owns. The edit itself goes through. Control: the entry keyed on the
    /// channel id when the channel has no server.
    #[test]
    fn a_group_edit_records_nothing() {
        crate::util::test::rt().block_on(a_group_edit_records_nothing_case())
    }

    async fn a_group_edit_records_nothing_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let group = revolt_database::Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "group".to_string(),
                ..Default::default()
            },
            owner.id.clone(),
        )
        .await
        .expect("group");

        let (status, body) = audit_patch(
            &harness,
            &session,
            group.id(),
            json!({ "name": "renamed", "nsfw": true }),
            Some("group%20reason"),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(stored_channel_name(&harness, group.id()).await, "renamed");

        assert_eq!(audit_entries(&harness, group.id()).await, vec![]);
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);
    }

    /// Refused edits record nothing and store nothing: a member without
    /// ManageChannel (403), and the owner sending a field this channel type
    /// does not take (400), each with a reason.
    #[test]
    fn refused_edits_record_nothing() {
        crate::util::test::rt().block_on(refused_edits_record_nothing_case())
    }

    async fn refused_edits_record_nothing_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        revolt_database::Member::create(&harness.db, &server, &member, None)
            .await
            .expect("member joins");
        let channel = harness.new_channel(&server).await;
        let name = stored_channel_name(&harness, channel.id()).await;

        let (status, body) = audit_patch(
            &harness,
            &member_session,
            channel.id(),
            json!({ "name": "taken" }),
            Some("hostile"),
        )
        .await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert!(body.contains("MissingPermission"), "{}", body);

        let (status, body) = audit_patch(
            &harness,
            &owner_session,
            channel.id(),
            json!({ "name": "taken", "default_layout": "Classic" }),
            Some("wrong%20type"),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert!(body.contains("InvalidOperation"), "{}", body);

        assert_eq!(stored_channel_name(&harness, channel.id()).await, name);
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);
    }

    /// A 513-char reason is refused with `AuditLogReasonTooLong` before
    /// anything is written: the name is unchanged and nothing is recorded.
    /// 512 chars is accepted and stored whole.
    #[test]
    fn an_overlong_reason_refuses_the_edit() {
        crate::util::test::rt().block_on(an_overlong_reason_refuses_the_edit_case())
    }

    async fn an_overlong_reason_refuses_the_edit_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = harness.new_channel(&server).await;
        let name = stored_channel_name(&harness, channel.id()).await;

        let too_long = "a".repeat(513);
        let (status, body) = audit_patch(
            &harness,
            &session,
            channel.id(),
            json!({ "name": "renamed" }),
            Some(too_long.as_str()),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert!(body.contains("AuditLogReasonTooLong"), "{}", body);
        assert_eq!(stored_channel_name(&harness, channel.id()).await, name);
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);

        let longest = "b".repeat(512);
        let (status, body) = audit_patch(
            &harness,
            &session,
            channel.id(),
            json!({ "name": "renamed" }),
            Some(longest.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(stored_channel_name(&harness, channel.id()).await, "renamed");
        let entries = channel_updates(&harness, &server.id, channel.id()).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        assert_eq!(entries[0].reason.as_deref(), Some(longest.as_str()));
    }

    /// A forum post's creator archiving their own post, without
    /// ManageChannel, is logged under the forum's server with the creator as
    /// actor and the post as target. Only `archived` is recorded, not the
    /// timestamp the route stamps alongside it. Archiving it again changes
    /// nothing and records nothing.
    #[test]
    fn a_creator_archiving_their_post_is_logged_under_its_server() {
        crate::util::test::rt()
            .block_on(a_creator_archiving_their_post_is_logged_under_its_server_case())
    }

    async fn a_creator_archiving_their_post_is_logged_under_its_server_case() {
        use revolt_database::{AuditLogChange, AuditValue};

        let fx = forum_fixture().await;

        for _ in 0..2 {
            let (status, body) = audit_patch(
                &fx.harness,
                &fx.creator_session,
                fx.post.id(),
                json!({ "archived": true }),
                None,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
        }

        let entries = channel_updates(&fx.harness, &fx.server.id, fx.post.id()).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        let entry = &entries[0];
        assert_eq!(entry.server, fx.server.id);
        assert_eq!(
            entry.actor.as_deref(),
            Some(fx.creator_session.user_id.as_str())
        );
        assert_eq!(entry.reason, None);
        assert_eq!(
            entry.changes,
            vec![AuditLogChange::new(
                "archived",
                Some(AuditValue::Bool(false)),
                Some(AuditValue::Bool(true)),
            )]
        );
    }

    /// The change shapes for every field the route can change, per channel
    /// type, without a database. The channels are decoded from JSON rather
    /// than built as struct literals, so a field added to a variant does not
    /// break this test.
    #[test]
    fn channel_update_changes_cases() {
        use super::channel_update_changes;
        use revolt_database::{AuditLogChange, AuditValue, Channel};

        let decode = |value: serde_json::Value| -> Channel {
            serde_json::from_value(value.clone())
                .unwrap_or_else(|error| panic!("{}: {}", value, error))
        };
        let icon = |id: &str| {
            json!({
                "_id": id, "tag": "icons", "filename": "icon.png",
                "metadata": { "type": "File" }, "content_type": "image/png", "size": 10
            })
        };
        let string = |value: &str| Some(AuditValue::String(value.to_string()));
        let flag = |value: bool| Some(AuditValue::Bool(value));
        let int = |value: i64| Some(AuditValue::Int(value));
        let changed = |key: &str, value: bool| AuditLogChange::new(key, None, flag(value));

        // Text channel: every field, set from its unset state.
        let text = decode(json!({
            "channel_type": "TextChannel", "_id": "C", "server": "S", "name": "general",
            "description": "about", "default_permissions": { "a": 0, "d": 1 }
        }));
        assert_eq!(channel_update_changes(&text, &text.clone()), vec![]);
        let edited = decode(json!({
            "channel_type": "TextChannel", "_id": "C", "server": "S", "name": "renamed",
            "icon": icon("I1"), "nsfw": true, "spoiler": true, "voice": {},
            "slowmode": 30, "announcement": true
        }));
        assert_eq!(
            channel_update_changes(&text, &edited),
            vec![
                AuditLogChange::new("name", string("general"), string("renamed")),
                AuditLogChange::new("description", string("about"), None),
                changed("icon", true),
                AuditLogChange::new("nsfw", flag(false), flag(true)),
                AuditLogChange::new("spoiler", flag(false), flag(true)),
                changed("default_permissions", true),
                changed("voice", true),
                AuditLogChange::new("slowmode", int(0), int(30)),
                AuditLogChange::new("announcement", flag(false), flag(true)),
            ]
        );

        // Icon: replaced is `true`, removed is `false`, the same file is no
        // change. An empty description is no description; an explicit
        // `false` / `0` is the same as unset.
        let with_icon = |id: &str| {
            decode(json!({
                "channel_type": "TextChannel", "_id": "C", "server": "S", "name": "general",
                "icon": icon(id)
            }))
        };
        let plain = decode(json!({
            "channel_type": "TextChannel", "_id": "C", "server": "S", "name": "general"
        }));
        assert_eq!(
            channel_update_changes(&with_icon("I1"), &with_icon("I2")),
            vec![changed("icon", true)]
        );
        assert_eq!(
            channel_update_changes(&with_icon("I1"), &plain),
            vec![changed("icon", false)]
        );
        assert_eq!(
            channel_update_changes(&with_icon("I1"), &with_icon("I1")),
            vec![]
        );
        let unset_defaults = decode(json!({
            "channel_type": "TextChannel", "_id": "C", "server": "S", "name": "general",
            "description": "", "slowmode": 0, "announcement": false
        }));
        assert_eq!(channel_update_changes(&plain, &unset_defaults), vec![]);

        // Thread: archived, auto-archive and applied tags; the archive
        // timestamp is not recorded.
        let thread = decode(json!({
            "channel_type": "Thread", "_id": "T", "server": "S", "parent_channel": "F",
            "name": "post", "creator": "U", "auto_archive_minutes": 1440
        }));
        let archived = decode(json!({
            "channel_type": "Thread", "_id": "T", "server": "S", "parent_channel": "F",
            "name": "post", "creator": "U", "auto_archive_minutes": 0,
            "archived": true, "archived_timestamp": "2026-10-06T00:00:00.000Z",
            "applied_tags": ["G1"]
        }));
        assert_eq!(
            channel_update_changes(&thread, &archived),
            vec![
                AuditLogChange::new("archived", flag(false), flag(true)),
                AuditLogChange::new("auto_archive_minutes", int(1440), int(0)),
                AuditLogChange::new(
                    "applied_tags",
                    Some(AuditValue::StringList(vec![])),
                    Some(AuditValue::StringList(vec!["G1".to_string()])),
                ),
            ]
        );

        // Forum: the forum configuration, with the enums by their wire names.
        let forum = decode(json!({
            "channel_type": "Forum", "_id": "F", "server": "S", "name": "forum",
            "default_auto_archive_minutes": 4320
        }));
        let configured = decode(json!({
            "channel_type": "Forum", "_id": "F", "server": "S", "name": "forum",
            "tags": [{ "id": "G1", "name": "news" }], "require_tag": true,
            "default_sort": "Alphabetical", "force_sort": true,
            "default_layout": "ClassicPlus", "default_auto_archive_minutes": 60
        }));
        assert_eq!(
            channel_update_changes(&forum, &configured),
            vec![
                changed("tags", true),
                AuditLogChange::new("require_tag", flag(false), flag(true)),
                AuditLogChange::new(
                    "default_sort",
                    string("LatestActivity"),
                    string("Alphabetical")
                ),
                AuditLogChange::new("force_sort", flag(false), flag(true)),
                AuditLogChange::new("default_layout", string("Modern"), string("ClassicPlus")),
                AuditLogChange::new("default_auto_archive_minutes", int(4320), int(60)),
            ]
        );

        // A group answers nothing, whatever changed.
        let group = decode(json!({
            "channel_type": "Group", "_id": "G", "name": "group", "owner": "O",
            "recipients": []
        }));
        let renamed_group = decode(json!({
            "channel_type": "Group", "_id": "G", "name": "renamed", "owner": "O",
            "recipients": [], "nsfw": true
        }));
        assert_eq!(channel_update_changes(&group, &renamed_group), vec![]);
    }

    /// A server (owned by `owner`) with a forum, a plain member `creator`
    /// who authored one post in it, and a second plain member `outsider`.
    struct ForumFixture {
        harness: TestHarness,
        server: revolt_database::Server,
        owner_session: revolt_database::Session,
        forum: revolt_database::Channel,
        creator_session: revolt_database::Session,
        post: revolt_database::Channel,
        outsider_session: revolt_database::Session,
    }

    async fn forum_fixture() -> ForumFixture {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, creator_session, creator) = harness.new_user().await;
        let (_, outsider_session, outsider) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;

        revolt_database::Member::create(&harness.db, &server, &creator, None)
            .await
            .expect("creator joins");
        revolt_database::Member::create(&harness.db, &server, &outsider, None)
            .await
            .expect("outsider joins");

        let forum = revolt_database::Channel::create_server_channel(
            &harness.db,
            &mut server,
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Forum,
                name: "forum".to_string(),
                ..Default::default()
            },
            true,
        )
        .await
        .expect("forum created");

        let post = revolt_database::Channel::create_forum_post(
            &harness.db,
            &forum,
            &creator,
            "a post".to_string(),
            vec![],
            None,
        )
        .await
        .expect("post created");

        ForumFixture {
            harness,
            server,
            owner_session,
            forum,
            creator_session,
            post,
            outsider_session,
        }
    }

    /// Give `user_id` a server role granting ManageChannel.
    async fn grant_manage_channel(fx: &ForumFixture, user_id: &str) {
        let role = fx
            .harness
            .new_role(
                &fx.server,
                1,
                Some(revolt_permissions::OverrideField {
                    a: revolt_permissions::ChannelPermission::ManageChannel as i64,
                    d: 0,
                }),
            )
            .await;
        let mut member = fx
            .harness
            .db
            .fetch_member(&fx.server.id, user_id)
            .await
            .expect("member");
        member
            .update(
                &fx.harness.db,
                revolt_database::PartialMember {
                    roles: Some(vec![role.id.clone()]),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("grant ManageChannel role");
    }

    /// Make the forum read-only: SendMessage denied for everyone by default.
    async fn deny_send_message_on_forum(fx: &ForumFixture) {
        let mut forum = fx.forum.clone();
        forum
            .update(
                &fx.harness.db,
                revolt_database::PartialChannel {
                    default_permissions: Some(revolt_permissions::OverrideField {
                        a: 0,
                        d: revolt_permissions::ChannelPermission::SendMessage as i64,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny SendMessage on the forum");
    }

    async fn patch<'a>(
        harness: &'a TestHarness,
        session: &revolt_database::Session,
        channel_id: &str,
        body: serde_json::Value,
    ) -> rocket::local::asynchronous::LocalResponse<'a> {
        TestHarness::with_session(
            session.clone(),
            harness
                .client
                .patch(format!("/channels/{}", channel_id))
                .header(ContentType::JSON)
                .body(body.to_string()),
        )
        .await
    }

    async fn assert_error(
        response: rocket::local::asynchronous::LocalResponse<'_>,
        status: Status,
        needle: &str,
    ) {
        assert_eq!(response.status(), status);
        let body = response.into_string().await.unwrap_or_default();
        assert!(body.contains(needle), "expected {}, got {}", needle, body);
    }

    async fn stored_post_minutes(harness: &TestHarness, id: &str) -> u32 {
        match harness.db.fetch_channel(id).await.expect("post") {
            revolt_database::Channel::Thread {
                auto_archive_minutes,
                ..
            } => auto_archive_minutes,
            other => panic!("expected a thread, got {:?}", other),
        }
    }

    async fn stored_forum_default(harness: &TestHarness, id: &str) -> u32 {
        match harness.db.fetch_channel(id).await.expect("forum") {
            revolt_database::Channel::Forum {
                default_auto_archive_minutes,
                ..
            } => default_auto_archive_minutes,
            other => panic!("expected a forum, got {:?}", other),
        }
    }

    /// (a) + (g): the post's creator can pin their own post open with a body
    /// carrying ONLY `auto_archive_minutes` (not swallowed by the no-op check);
    /// it persists and fans out in the ChannelUpdate partial.
    #[test]
    fn creator_sets_auto_archive_on_own_post() {
        crate::util::test::rt().block_on(creator_sets_auto_archive_on_own_post_case())
    }

    async fn creator_sets_auto_archive_on_own_post_case() {
        let mut fx = forum_fixture().await;
        assert_ne!(
            stored_post_minutes(&fx.harness, fx.post.id()).await,
            0,
            "fixture must not already be Never"
        );

        let response = patch(
            &fx.harness,
            &fx.creator_session,
            fx.post.id(),
            json!({ "auto_archive_minutes": 0 }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        let edited = response.into_json::<v0::Channel>().await.expect("channel");
        assert!(matches!(
            edited,
            v0::Channel::Thread {
                auto_archive_minutes: 0,
                ..
            }
        ));

        assert_eq!(stored_post_minutes(&fx.harness, fx.post.id()).await, 0);

        let post_id = fx.post.id().to_string();
        fx.harness
            .wait_for_event(&fx.server.id, |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::ChannelUpdate { id, data, .. }
                        if id == &post_id && data.auto_archive_minutes == Some(0)
                )
            })
            .await;
    }

    /// (b): a creator who lost SendMessage may not retune auto-archive.
    #[test]
    fn creator_without_send_message_cannot_set_auto_archive() {
        crate::util::test::rt()
            .block_on(creator_without_send_message_cannot_set_auto_archive_case())
    }

    async fn creator_without_send_message_cannot_set_auto_archive_case() {
        let fx = forum_fixture().await;
        deny_send_message_on_forum(&fx).await;

        let before = stored_post_minutes(&fx.harness, fx.post.id()).await;
        let response = patch(
            &fx.harness,
            &fx.creator_session,
            fx.post.id(),
            json!({ "auto_archive_minutes": 0 }),
        )
        .await;
        assert_error(response, Status::Forbidden, "MissingPermission").await;
        assert_eq!(stored_post_minutes(&fx.harness, fx.post.id()).await, before);

        // The creator can still perform other own-thread edits (rename).
        let response = patch(
            &fx.harness,
            &fx.creator_session,
            fx.post.id(),
            json!({ "name": "renamed" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
    }

    /// (c): a non-creator without ManageChannel cannot touch the post.
    #[test]
    fn non_creator_cannot_set_auto_archive() {
        crate::util::test::rt().block_on(non_creator_cannot_set_auto_archive_case())
    }

    async fn non_creator_cannot_set_auto_archive_case() {
        let fx = forum_fixture().await;
        let before = stored_post_minutes(&fx.harness, fx.post.id()).await;
        let response = patch(
            &fx.harness,
            &fx.outsider_session,
            fx.post.id(),
            json!({ "auto_archive_minutes": 0 }),
        )
        .await;
        assert_error(response, Status::Forbidden, "MissingPermission").await;
        assert_eq!(stored_post_minutes(&fx.harness, fx.post.id()).await, before);
    }

    /// (d): the forum default is ManageChannel-gated.
    #[test]
    fn forum_default_auto_archive_requires_manage_channel() {
        crate::util::test::rt().block_on(forum_default_auto_archive_requires_manage_channel_case())
    }

    async fn forum_default_auto_archive_requires_manage_channel_case() {
        let fx = forum_fixture().await;

        // Plain members (including a post creator) cannot change it.
        for session in [&fx.outsider_session, &fx.creator_session] {
            let response = patch(
                &fx.harness,
                session,
                fx.forum.id(),
                json!({ "default_auto_archive_minutes": 129600 }),
            )
            .await;
            assert_error(response, Status::Forbidden, "MissingPermission").await;
        }
        assert_ne!(
            stored_forum_default(&fx.harness, fx.forum.id()).await,
            129600
        );

        let response = patch(
            &fx.harness,
            &fx.owner_session,
            fx.forum.id(),
            json!({ "default_auto_archive_minutes": 129600 }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            stored_forum_default(&fx.harness, fx.forum.id()).await,
            129600
        );
    }

    /// (e): values outside the accepted set (0 = never, or 1 up to
    /// `Channel::MAX_AUTO_ARCHIVE_MINUTES`) are rejected before any write.
    /// The probe is one minute past the maximum; the old seven-value
    /// allow-list is gone, so a gap value such as 30 is now legal.
    #[test]
    fn auto_archive_outside_allowlist_is_rejected() {
        crate::util::test::rt().block_on(auto_archive_outside_allowlist_is_rejected_case())
    }

    async fn auto_archive_outside_allowlist_is_rejected_case() {
        let fx = forum_fixture().await;
        let before = stored_post_minutes(&fx.harness, fx.post.id()).await;
        let too_long = revolt_database::Channel::MAX_AUTO_ARCHIVE_MINUTES + 1;

        let response = patch(
            &fx.harness,
            &fx.creator_session,
            fx.post.id(),
            json!({ "auto_archive_minutes": too_long }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidProperty").await;
        assert_eq!(stored_post_minutes(&fx.harness, fx.post.id()).await, before);

        let forum_before = stored_forum_default(&fx.harness, fx.forum.id()).await;
        let response = patch(
            &fx.harness,
            &fx.owner_session,
            fx.forum.id(),
            json!({ "default_auto_archive_minutes": too_long }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidProperty").await;
        assert_eq!(
            stored_forum_default(&fx.harness, fx.forum.id()).await,
            forum_before
        );
    }

    /// (f): each field is rejected on the wrong channel type.
    #[test]
    fn auto_archive_fields_rejected_on_wrong_channel_type() {
        crate::util::test::rt().block_on(auto_archive_fields_rejected_on_wrong_channel_type_case())
    }

    async fn auto_archive_fields_rejected_on_wrong_channel_type_case() {
        let fx = forum_fixture().await;

        // Forum default on a post.
        let response = patch(
            &fx.harness,
            &fx.owner_session,
            fx.post.id(),
            json!({ "default_auto_archive_minutes": 60 }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;

        // Concrete duration on the forum itself.
        let response = patch(
            &fx.harness,
            &fx.owner_session,
            fx.forum.id(),
            json!({ "auto_archive_minutes": 60 }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;

        // Concrete duration on a plain text channel.
        let text = fx.harness.new_channel(&fx.server).await;
        let response = patch(
            &fx.harness,
            &fx.owner_session,
            text.id(),
            json!({ "auto_archive_minutes": 60 }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;

        // (j) Forum default on a plain text channel.
        let response = patch(
            &fx.harness,
            &fx.owner_session,
            text.id(),
            json!({ "default_auto_archive_minutes": 60 }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;
    }

    /// (h): in a read-only forum (SendMessage denied for everyone), a post
    /// creator who holds ManageChannel may still retune their own post.
    #[test]
    fn creator_with_manage_channel_is_exempt_from_send_message_gate() {
        crate::util::test::rt()
            .block_on(creator_with_manage_channel_is_exempt_from_send_message_gate_case())
    }

    async fn creator_with_manage_channel_is_exempt_from_send_message_gate_case() {
        let fx = forum_fixture().await;
        grant_manage_channel(&fx, &fx.creator_session.user_id).await;
        deny_send_message_on_forum(&fx).await;

        let response = patch(
            &fx.harness,
            &fx.creator_session,
            fx.post.id(),
            json!({ "auto_archive_minutes": 0 }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(stored_post_minutes(&fx.harness, fx.post.id()).await, 0);
    }

    /// (i): a non-creator holding ManageChannel may set a post's duration.
    #[test]
    fn manager_can_set_auto_archive_on_others_post() {
        crate::util::test::rt().block_on(manager_can_set_auto_archive_on_others_post_case())
    }

    async fn manager_can_set_auto_archive_on_others_post_case() {
        let fx = forum_fixture().await;
        grant_manage_channel(&fx, &fx.outsider_session.user_id).await;

        let response = patch(
            &fx.harness,
            &fx.outsider_session,
            fx.post.id(),
            json!({ "auto_archive_minutes": 43200 }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(stored_post_minutes(&fx.harness, fx.post.id()).await, 43200);
    }

    // ---- Forum default layout ---------------------------------------------

    async fn stored_forum_layout(harness: &TestHarness, id: &str) -> revolt_database::ForumLayout {
        match harness.db.fetch_channel(id).await.expect("forum") {
            revolt_database::Channel::Forum { default_layout, .. } => default_layout,
            other => panic!("expected a forum, got {:?}", other),
        }
    }

    /// A member holding ManageChannel (not the owner, who would hold
    /// GrantAllSafe) sets the forum's default layout: it persists and fans
    /// out in the ChannelUpdate partial. Control: the Forum arm without the
    /// `partial.default_layout` write echoes the layout but stores nothing.
    #[test]
    fn manager_sets_forum_default_layout() {
        crate::util::test::rt().block_on(manager_sets_forum_default_layout_case())
    }

    async fn manager_sets_forum_default_layout_case() {
        let mut fx = forum_fixture().await;
        grant_manage_channel(&fx, &fx.outsider_session.user_id).await;
        assert_eq!(
            stored_forum_layout(&fx.harness, fx.forum.id()).await,
            revolt_database::ForumLayout::Modern,
            "fixture must start on Modern"
        );

        let response = patch(
            &fx.harness,
            &fx.outsider_session,
            fx.forum.id(),
            json!({ "default_layout": "ClassicPlus" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        let edited = response.into_json::<v0::Channel>().await.expect("channel");
        assert!(matches!(
            edited,
            v0::Channel::Forum {
                default_layout: v0::ForumLayout::ClassicPlus,
                ..
            }
        ));

        assert_eq!(
            stored_forum_layout(&fx.harness, fx.forum.id()).await,
            revolt_database::ForumLayout::ClassicPlus
        );

        let forum_id = fx.forum.id().to_string();
        fx.harness
            .wait_for_event(&fx.server.id, |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::ChannelUpdate { id, data, .. }
                        if id == &forum_id
                            && matches!(data.default_layout, Some(v0::ForumLayout::ClassicPlus))
                )
            })
            .await;
    }

    /// A body carrying ONLY `default_layout` is applied, not swallowed by the
    /// early no-op return. Control: `default_layout` missing from that guard.
    #[test]
    fn default_layout_only_edit_is_not_a_no_op() {
        crate::util::test::rt().block_on(default_layout_only_edit_is_not_a_no_op_case())
    }

    async fn default_layout_only_edit_is_not_a_no_op_case() {
        let fx = forum_fixture().await;

        let response = patch(
            &fx.harness,
            &fx.owner_session,
            fx.forum.id(),
            json!({ "default_layout": "Classic" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        let edited = response.into_json::<v0::Channel>().await.expect("channel");
        assert!(matches!(
            edited,
            v0::Channel::Forum {
                default_layout: v0::ForumLayout::Classic,
                ..
            }
        ));
        assert_eq!(
            stored_forum_layout(&fx.harness, fx.forum.id()).await,
            revolt_database::ForumLayout::Classic
        );
    }

    /// `default_layout` only exists on forums: a text channel or a forum
    /// post refuses it instead of silently dropping it.
    #[test]
    fn default_layout_rejected_outside_forums() {
        crate::util::test::rt().block_on(default_layout_rejected_outside_forums_case())
    }

    async fn default_layout_rejected_outside_forums_case() {
        let fx = forum_fixture().await;

        let text = fx.harness.new_channel(&fx.server).await;
        let response = patch(
            &fx.harness,
            &fx.owner_session,
            text.id(),
            json!({ "default_layout": "ClassicPlus" }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;

        let response = patch(
            &fx.harness,
            &fx.owner_session,
            fx.post.id(),
            json!({ "default_layout": "ClassicPlus" }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;
    }

    /// The forum default layout is ManageChannel-gated: plain members,
    /// including a post creator, are refused and nothing is stored.
    #[test]
    fn forum_default_layout_requires_manage_channel() {
        crate::util::test::rt().block_on(forum_default_layout_requires_manage_channel_case())
    }

    async fn forum_default_layout_requires_manage_channel_case() {
        let fx = forum_fixture().await;

        for session in [&fx.outsider_session, &fx.creator_session] {
            let response = patch(
                &fx.harness,
                session,
                fx.forum.id(),
                json!({ "default_layout": "ClassicPlus" }),
            )
            .await;
            assert_error(response, Status::Forbidden, "MissingPermission").await;
        }
        assert_eq!(
            stored_forum_layout(&fx.harness, fx.forum.id()).await,
            revolt_database::ForumLayout::Modern
        );
    }

    // ---- AFK pointer integrity on de-voice (AFK Stage 6 F-B6) -------------

    /// The braced block opening at byte `open` of `text` (inclusive).
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0usize;
        for (i, ch) in text[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &text[open..=open + i];
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced braces from byte {}", open);
    }

    /// `edit`'s body, comment lines dropped and whitespace collapsed.
    fn route_body() -> String {
        const SOURCE: &str = include_str!("channel_edit.rs");
        let at = SOURCE
            .find("pub async fn edit(")
            .expect("the route is defined");
        let open = at + SOURCE[at..].find('\u{7b}').expect("a body");
        braced(SOURCE, open)
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A PATCH that removes or disables a channel's voice tears the room
    /// down, and this route never touches the server document - so the
    /// server's AFK designation has to be cleared here, or it survives as a
    /// pointer to what is now a plain text channel. The clear sits INSIDE the
    /// de-voice block (it must not run on every edit) and BEFORE
    /// `delete_voice_channel(` (a failed teardown must not leave the pointer
    /// behind). Mutations: the clear deleted, or the two swapped.
    #[test]
    fn devoicing_clears_the_afk_designation_before_the_teardown() {
        const DEVOICE: &str = "if channel.voice().is_none() \u{7b}";
        const CLEAR: &str = "if let Channel::TextChannel \u{7b} server, id, .. \u{7d} = &channel \
             \u{7b} Server::clear_afk_channel_if_pointing_at(db, server, id).await?; \u{7d}";
        const TEARDOWN: &str = "delete_voice_channel(db, voice_client, \
             &UserVoiceChannel::from_channel(&channel)).await?;";

        let body = route_body();
        assert_eq!(body.matches(DEVOICE).count(), 1, "{body}");
        assert_eq!(
            body.matches("clear_afk_channel_if_pointing_at(").count(),
            1,
            "the route clears the designation in exactly one place: {body}"
        );

        let block = braced(
            &body,
            body.find(DEVOICE).expect("counted above") + DEVOICE.len() - 1,
        );
        let clear = block
            .find(CLEAR)
            .unwrap_or_else(|| panic!("the de-voice block lost the AFK clear: {}", block));
        let teardown = block
            .find(TEARDOWN)
            .unwrap_or_else(|| panic!("the de-voice block lost the teardown: {}", block));
        assert!(
            clear < teardown,
            "the AFK clear must precede `delete_voice_channel(`: {}",
            block
        );
    }

    // ---- The AFK channel behind a client gate (wave BG) ---------------------

    /// A password line as the client writes it, after `before`.
    fn password_description(before: &str) -> String {
        [
            before,
            revolt_database::CHANNEL_PASSWORD_PREFIX,
            "0123abcd",
            revolt_database::CHANNEL_PASSWORD_SUFFIX,
        ]
        .concat()
    }

    fn text_channel(
        nsfw: bool,
        spoiler: bool,
        description: Option<String>,
        voice: Option<revolt_database::VoiceInformation>,
    ) -> revolt_database::Channel {
        revolt_database::Channel::TextChannel {
            id: "C".to_string(),
            server: "S".to_string(),
            name: "voice".to_string(),
            description,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: Default::default(),
            nsfw,
            spoiler,
            voice,
            slowmode: None,
            announcement: None,
            protected: false,
            protected_history: None,
            no_text: false,
        }
    }

    fn enabled() -> Option<revolt_database::VoiceInformation> {
        Some(Default::default())
    }

    fn edit_body(body: serde_json::Value) -> v0::DataEditChannel {
        serde_json::from_value(body).expect("`DataEditChannel`")
    }

    /// Only the transition from no gate to some gate counts. Controls: the
    /// "no gate before" half dropped (the already-gated rows go red), and the
    /// remove-then-set order reversed (the same-edit row goes red).
    #[test]
    fn gates_turned_on_cases() {
        use super::gates_turned_on;

        let password = password_description("");
        let open = text_channel(false, false, None, enabled());
        for body in [
            json!({ "nsfw": true }),
            json!({ "spoiler": true }),
            json!({ "description": password }),
            json!({ "description": password_description("Welcome\n") }),
            // `remove` runs first, then the body's description lands.
            json!({ "remove": ["Description"], "description": password }),
        ] {
            assert!(gates_turned_on(&open, &edit_body(body.clone())), "{}", body);
        }

        for body in [
            json!({ "name": "renamed" }),
            json!({ "nsfw": false, "spoiler": false }),
            json!({ "description": "Welcome" }),
            // Not the last line, so no password.
            json!({ "description": password_description("") + "\nWelcome" }),
            json!({ "remove": ["Description"] }),
        ] {
            assert!(
                !gates_turned_on(&open, &edit_body(body.clone())),
                "{}",
                body
            );
        }

        // Already gated: nothing is turned ON, whatever the edit does.
        let gated = [
            text_channel(true, false, None, enabled()),
            text_channel(false, true, None, enabled()),
            text_channel(false, false, Some(password.clone()), enabled()),
        ];
        for channel in &gated {
            for body in [
                json!({ "nsfw": true, "spoiler": true }),
                json!({ "name": "renamed" }),
                json!({ "nsfw": false, "spoiler": false }),
                json!({ "remove": ["Description"] }),
            ] {
                assert!(
                    !gates_turned_on(channel, &edit_body(body.clone())),
                    "{} on {:?}",
                    body,
                    channel
                );
            }
        }

        // Only a server text channel answers.
        let group = revolt_database::Channel::Group {
            id: "G".to_string(),
            name: "group".to_string(),
            owner: "O".to_string(),
            description: None,
            recipients: vec![],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: false,
        };
        assert!(!gates_turned_on(
            &group,
            &edit_body(json!({ "nsfw": true }))
        ));
    }

    /// Whether the channel is still an enabled voice channel once the edit
    /// lands. Controls: the body's `voice` ignored when `remove` also names
    /// Voice, and `disabled` ignored.
    #[test]
    fn voice_after_edit_cases() {
        use super::voice_after_edit;

        let voice = text_channel(false, false, None, enabled());
        assert!(voice_after_edit(
            &voice,
            &edit_body(json!({ "nsfw": true }))
        ));
        assert!(!voice_after_edit(
            &voice,
            &edit_body(json!({ "remove": ["Voice"] }))
        ));
        assert!(!voice_after_edit(
            &voice,
            &edit_body(json!({ "voice": { "disabled": true } }))
        ));
        assert!(voice_after_edit(
            &voice,
            &edit_body(json!({ "remove": ["Voice"], "voice": { "max_users": 5 } }))
        ));

        let disabled = text_channel(
            false,
            false,
            None,
            Some(revolt_database::VoiceInformation {
                max_users: None,
                disabled: true,
                ..Default::default()
            }),
        );
        assert!(!voice_after_edit(&disabled, &edit_body(json!({}))));
        assert!(voice_after_edit(
            &disabled,
            &edit_body(json!({ "voice": { "disabled": false } }))
        ));

        let text = text_channel(false, false, None, None);
        assert!(!voice_after_edit(
            &text,
            &edit_body(json!({ "nsfw": true }))
        ));
    }

    /// The refusal comes after the permission check (a caller who may not
    /// edit the channel learns nothing about the designation) and before
    /// anything is written or announced. It reads the server's designation
    /// itself and refuses with `InvalidOperation`. Control: the block moved
    /// below `let mut partial`.
    #[test]
    fn the_afk_gate_refusal_precedes_every_write() {
        const REFUSAL: &str =
            "if gates_turned_on(&channel, &data) && voice_after_edit(&channel, &data) \u{7b}";

        let body = route_body();
        assert_eq!(body.matches(REFUSAL).count(), 1, "{body}");
        let refusal = body.find(REFUSAL).expect("counted above");

        let permission = body
            .find("permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;")
            .expect("the permission check");
        assert!(permission < refusal, "{}", body);

        for needle in [
            "let mut partial",
            "db.mark_attachment_as_deleted(",
            "File::use_channel_icon(",
            "SystemMessage::",
            "channel .update_if_voice(",
        ] {
            let at = body
                .find(needle)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", needle, body));
            assert!(
                refusal < at,
                "the refusal must precede `{}`: {}",
                needle,
                body
            );
        }

        let block = braced(&body, refusal + REFUSAL.len() - 1);
        assert!(
            block.contains("db.fetch_server(server).await?.afk_channel_id"),
            "{}",
            block
        );
        assert!(
            block.contains("return Err(create_error!(InvalidOperation));"),
            "{}",
            block
        );
    }

    async fn new_voice_channel(
        harness: &TestHarness,
        server: &revolt_database::Server,
        body: serde_json::Value,
    ) -> revolt_database::Channel {
        let mut data: v0::DataCreateServerChannel =
            serde_json::from_value(body).expect("`DataCreateServerChannel`");
        data.channel_type = v0::LegacyServerChannelType::Voice;
        revolt_database::Channel::create_server_channel(
            &harness.db,
            &mut server.clone(),
            data,
            true,
        )
        .await
        .expect("voice channel")
    }

    async fn designate(harness: &TestHarness, server: &mut revolt_database::Server, id: &str) {
        server
            .update(
                &harness.db,
                revolt_database::PartialServer {
                    afk_channel_id: Some(id.to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("designate the AFK channel");
    }

    async fn designated(harness: &TestHarness, server_id: &str) -> Option<String> {
        harness
            .db
            .fetch_server(server_id)
            .await
            .expect("server")
            .afk_channel_id
    }

    /// (nsfw, spoiler, description, voice present) as stored.
    async fn stored_gates(harness: &TestHarness, id: &str) -> (bool, bool, Option<String>, bool) {
        match harness.db.fetch_channel(id).await.expect("channel") {
            revolt_database::Channel::TextChannel {
                nsfw,
                spoiler,
                description,
                voice,
                ..
            } => (nsfw, spoiler, description, voice.is_some()),
            other => panic!("expected a text channel, got {:?}", other),
        }
    }

    /// Putting any gate on the designated AFK channel is refused, and nothing
    /// is written. The actor is the server OWNER: the permission calculus
    /// grants the owner everything before it reads anything, so a refusal
    /// written as a permission check would let this through. Control: the
    /// refusal deleted.
    #[test]
    fn gating_the_afk_channel_is_refused_even_for_the_owner() {
        crate::util::test::rt()
            .block_on(gating_the_afk_channel_is_refused_even_for_the_owner_case())
    }

    async fn gating_the_afk_channel_is_refused_even_for_the_owner_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;
        let afk = new_voice_channel(&harness, &server, json!({ "name": "AFK" })).await;
        designate(&harness, &mut server, afk.id()).await;

        for body in [
            json!({ "nsfw": true }),
            json!({ "spoiler": true }),
            json!({ "description": password_description("Welcome\n") }),
            json!({ "remove": ["Description"], "description": password_description("") }),
            json!({ "name": "Idle", "nsfw": true }),
        ] {
            let response = patch(&harness, &session, afk.id(), body.clone()).await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;

            assert_eq!(
                stored_gates(&harness, afk.id()).await,
                (false, false, None, true),
                "{body} must write nothing"
            );
            assert_eq!(
                designated(&harness, &server.id).await.as_deref(),
                Some(afk.id())
            );
        }
        assert!(matches!(
            harness.db.fetch_channel(afk.id()).await.expect("channel"),
            revolt_database::Channel::TextChannel { name, .. } if name == "AFK"
        ));
    }

    /// The refusal is scoped to the designated channel: gating any other
    /// voice channel in the same server goes through. Control: the
    /// designation comparison dropped.
    #[test]
    fn gating_another_voice_channel_is_allowed() {
        crate::util::test::rt().block_on(gating_another_voice_channel_is_allowed_case())
    }

    async fn gating_another_voice_channel_is_allowed_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;
        let afk = new_voice_channel(&harness, &server, json!({ "name": "AFK" })).await;
        designate(&harness, &mut server, afk.id()).await;

        for (body, want) in [
            (json!({ "nsfw": true }), (true, false, None, true)),
            (json!({ "spoiler": true }), (false, true, None, true)),
            (
                json!({ "description": password_description("") }),
                (false, false, Some(password_description("")), true),
            ),
        ] {
            let lounge = new_voice_channel(&harness, &server, json!({ "name": "Lounge" })).await;
            let response = patch(&harness, &session, lounge.id(), body.clone()).await;
            assert_eq!(response.status(), Status::Ok, "{body}");
            assert_eq!(stored_gates(&harness, lounge.id()).await, want, "{body}");
        }

        assert_eq!(
            designated(&harness, &server.id).await.as_deref(),
            Some(afk.id())
        );
    }

    /// A designated channel that is ALREADY gated can only arise from a race
    /// between two admins, but it must never be locked: unrelated edits and
    /// removing gates go through, one gate at a time. Control: refusing on
    /// "gated after the edit" alone, without "not gated before" (the rename
    /// and the partial un-gate go red).
    #[test]
    fn a_gated_afk_channel_can_still_be_edited_and_ungated() {
        crate::util::test::rt().block_on(a_gated_afk_channel_can_still_be_edited_and_ungated_case())
    }

    async fn a_gated_afk_channel_can_still_be_edited_and_ungated_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;
        // Seeded straight through the model, past every route check.
        let afk = new_voice_channel(
            &harness,
            &server,
            json!({
                "name": "AFK", "nsfw": true, "spoiler": true,
                "description": password_description("")
            }),
        )
        .await;
        designate(&harness, &mut server, afk.id()).await;

        for (body, want) in [
            (
                json!({ "name": "Idle" }),
                (true, true, Some(password_description("")), true),
            ),
            (
                json!({ "spoiler": false }),
                (true, false, Some(password_description("")), true),
            ),
            (
                json!({ "remove": ["Description"] }),
                (true, false, None, true),
            ),
            (json!({ "nsfw": false }), (false, false, None, true)),
        ] {
            let response = patch(&harness, &session, afk.id(), body.clone()).await;
            assert_eq!(response.status(), Status::Ok, "{body}");
            assert_eq!(stored_gates(&harness, afk.id()).await, want, "{body}");
        }

        assert_eq!(
            designated(&harness, &server.id).await.as_deref(),
            Some(afk.id())
        );
    }

    /// Gating and de-voicing in one edit is not refused: the channel stops
    /// being a voice channel, and the existing de-voice path clears the
    /// designation. Both de-voice shapes.
    #[test]
    fn gating_while_devoicing_takes_the_devoice_path() {
        crate::util::test::rt().block_on(gating_while_devoicing_takes_the_devoice_path_case())
    }

    async fn gating_while_devoicing_takes_the_devoice_path_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;

        for body in [
            json!({ "nsfw": true, "remove": ["Voice"] }),
            json!({ "spoiler": true, "voice": { "disabled": true } }),
        ] {
            let afk = new_voice_channel(&harness, &server, json!({ "name": "AFK" })).await;
            designate(&harness, &mut server, afk.id()).await;

            let response = patch(&harness, &session, afk.id(), body.clone()).await;
            assert_eq!(response.status(), Status::Ok, "{body}");

            let stored = harness.db.fetch_channel(afk.id()).await.expect("channel");
            assert!(stored.voice().is_none(), "{}", body);
            assert!(stored.has_client_gate(), "{}", body);
            assert_eq!(designated(&harness, &server.id).await, None, "{body}");
        }
    }

    // ---- Entering the gated voice state by its voice (BG audit BGA-1) -------

    /// The route's condition, `gates_turned_on && voice_after_edit`: the edit
    /// makes the channel a gated, enabled voice channel when it was not one.
    /// A gated channel whose voice is disabled or absent enters that state
    /// when its voice is turned (back) on, whichever gate it carries.
    /// Control: `gates_turned_on` back to the gate-only transition (the
    /// re-enable rows go red). This test spells the condition itself, so
    /// `voice_after_edit` dropped from the ROUTE's condition is caught by
    /// `the_afk_gate_refusal_precedes_every_write` and
    /// `gating_while_devoicing_takes_the_devoice_path` instead.
    #[test]
    fn turning_the_voice_on_behind_a_gate_enters_the_gated_voice_state() {
        use super::{gates_turned_on, voice_after_edit};

        let enters = |channel: &revolt_database::Channel, body: &serde_json::Value| {
            let data = edit_body(body.clone());
            gates_turned_on(channel, &data) && voice_after_edit(channel, &data)
        };
        let disabled = || {
            Some(revolt_database::VoiceInformation {
                max_users: None,
                disabled: true,
                ..Default::default()
            })
        };

        let password = password_description("");
        for voice in [disabled(), None] {
            let gated = [
                text_channel(true, false, None, voice.clone()),
                text_channel(false, true, None, voice.clone()),
                text_channel(false, false, Some(password.clone()), voice.clone()),
            ];
            for channel in &gated {
                for body in [
                    json!({ "voice": { "disabled": false } }),
                    json!({ "voice": {} }),
                    json!({ "name": "Idle", "voice": { "max_users": 5 } }),
                ] {
                    assert!(enters(channel, &body), "{} on {:?}", body, channel);
                }
                for body in [
                    // The voice stays off: not a voice channel after the edit.
                    json!({ "name": "Idle" }),
                    json!({ "voice": { "disabled": true } }),
                    json!({ "remove": ["Voice"] }),
                    // Every gate removed in the same edit.
                    json!({
                        "nsfw": false, "spoiler": false, "remove": ["Description"],
                        "voice": { "disabled": false }
                    }),
                ] {
                    assert!(!enters(channel, &body), "{} on {:?}", body, channel);
                }
            }
        }

        // Already a gated, enabled voice channel: nothing is entered.
        let gated_voice = text_channel(true, false, None, enabled());
        for body in [
            json!({ "voice": { "disabled": false } }),
            json!({ "name": "Idle" }),
            json!({ "spoiler": true }),
        ] {
            assert!(!enters(&gated_voice, &body), "{}", body);
        }

        // An ungated channel with its voice off: turning the voice on alone
        // enters nothing, turning it on together with a gate does.
        let open = text_channel(false, false, None, disabled());
        assert!(!enters(&open, &json!({ "voice": { "disabled": false } })));
        assert!(enters(
            &open,
            &json!({ "nsfw": true, "voice": { "disabled": false } })
        ));
    }

    /// (nsfw, spoiler, description, voice) exactly as stored.
    async fn stored_voice_channel(
        harness: &TestHarness,
        id: &str,
    ) -> (
        bool,
        bool,
        Option<String>,
        Option<revolt_database::VoiceInformation>,
    ) {
        match harness.db.fetch_channel(id).await.expect("channel") {
            revolt_database::Channel::TextChannel {
                nsfw,
                spoiler,
                description,
                voice,
                ..
            } => (nsfw, spoiler, description, voice),
            other => panic!("expected a text channel, got {:?}", other),
        }
    }

    /// BGA-1: a designated channel that is gated with its voice disabled can
    /// only arise from a race or from older data, but turning its voice back
    /// on would make the AFK channel a gated voice channel all the same, so
    /// that edit is refused like the gating one, owner included, and nothing
    /// is written. A designated channel that is gated with its voice enabled
    /// can still be renamed. Control: `gates_turned_on` back to the
    /// gate-only transition (the re-enable goes through).
    #[test]
    fn enabling_the_voice_of_a_gated_afk_channel_is_refused() {
        crate::util::test::rt()
            .block_on(enabling_the_voice_of_a_gated_afk_channel_is_refused_case())
    }

    async fn enabling_the_voice_of_a_gated_afk_channel_is_refused_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;

        let off = revolt_database::VoiceInformation {
            max_users: None,
            disabled: true,
            ..Default::default()
        };
        // Seeded straight through the model, past every route check.
        let mut afk = new_voice_channel(
            &harness,
            &server,
            json!({
                "name": "AFK", "nsfw": true,
                "description": password_description("")
            }),
        )
        .await;
        afk.update(
            &harness.db,
            revolt_database::PartialChannel {
                voice: Some(off.clone()),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("disable the voice");
        designate(&harness, &mut server, afk.id()).await;

        let seeded = (true, false, Some(password_description("")), Some(off));
        assert_eq!(stored_voice_channel(&harness, afk.id()).await, seeded);

        for body in [
            json!({ "voice": { "disabled": false } }),
            json!({ "voice": {} }),
            json!({ "name": "Idle", "voice": { "max_users": 5 } }),
        ] {
            let response = patch(&harness, &session, afk.id(), body.clone()).await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;
            assert_eq!(
                stored_voice_channel(&harness, afk.id()).await,
                seeded,
                "{body} must write nothing"
            );
            assert_eq!(
                designated(&harness, &server.id).await.as_deref(),
                Some(afk.id())
            );
        }
        assert!(matches!(
            harness.db.fetch_channel(afk.id()).await.expect("channel"),
            revolt_database::Channel::TextChannel { name, .. } if name == "AFK"
        ));

        // The same channel with its voice enabled: a rename goes through.
        let gated = new_voice_channel(
            &harness,
            &server,
            json!({ "name": "Gated", "spoiler": true }),
        )
        .await;
        designate(&harness, &mut server, gated.id()).await;
        let response = patch(&harness, &session, gated.id(), json!({ "name": "Idle" })).await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            stored_gates(&harness, gated.id()).await,
            (false, true, None, true)
        );
        assert!(matches!(
            harness.db.fetch_channel(gated.id()).await.expect("channel"),
            revolt_database::Channel::TextChannel { name, voice: Some(voice), .. }
                if name == "Idle" && !voice.disabled
        ));
        assert_eq!(
            designated(&harness, &server.id).await.as_deref(),
            Some(gated.id())
        );
    }

    // ---- Clearing the @everyone override (`remove: ["DefaultPermissions"]`) --

    const VIEW: u64 = revolt_permissions::ChannelPermission::ViewChannel as u64;
    const SEND: u64 = revolt_permissions::ChannelPermission::SendMessage as u64;
    const MANAGE_CHANNEL: u64 = revolt_permissions::ChannelPermission::ManageChannel as u64;
    const MANAGE_PERMISSIONS: u64 = revolt_permissions::ChannelPermission::ManagePermissions as u64;

    fn override_field(allow: u64, deny: u64) -> revolt_permissions::OverrideField {
        revolt_permissions::OverrideField {
            a: allow as i64,
            d: deny as i64,
        }
    }

    /// Give `user_id` one server role allowing `allow` at the server level.
    async fn grant_server_role(
        fx: &ForumFixture,
        user_id: &str,
        allow: u64,
    ) -> revolt_database::Role {
        let role = fx
            .harness
            .new_role(&fx.server, 1, Some(override_field(allow, 0)))
            .await;
        let mut member = fx
            .harness
            .db
            .fetch_member(&fx.server.id, user_id)
            .await
            .expect("member");
        member
            .update(
                &fx.harness.db,
                revolt_database::PartialMember {
                    roles: Some(vec![role.id.clone()]),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("assign the role");
        role
    }

    /// Write a channel's @everyone override and one role's override on it.
    /// Through `update`, not `set_role_permission`: the reference driver's
    /// `set_channel_role_permission` only replaces an EXISTING role entry.
    async fn set_channel_overrides(
        harness: &TestHarness,
        channel_id: &str,
        everyone: revolt_permissions::OverrideField,
        role_id: &str,
        role: revolt_permissions::OverrideField,
    ) {
        let mut channel = harness.db.fetch_channel(channel_id).await.expect("channel");
        let mut role_permissions = match &channel {
            revolt_database::Channel::TextChannel {
                role_permissions, ..
            }
            | revolt_database::Channel::Forum {
                role_permissions, ..
            } => role_permissions.clone(),
            other => panic!("expected a text channel or a forum, got {:?}", other),
        };
        role_permissions.insert(role_id.to_string(), role);
        channel
            .update(
                &harness.db,
                revolt_database::PartialChannel {
                    default_permissions: Some(everyone),
                    role_permissions: Some(role_permissions),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("channel overrides");
    }

    /// The channel's @everyone override as stored.
    async fn stored_default_override(
        harness: &TestHarness,
        id: &str,
    ) -> Option<revolt_permissions::OverrideField> {
        match harness.db.fetch_channel(id).await.expect("channel") {
            revolt_database::Channel::TextChannel {
                default_permissions,
                ..
            }
            | revolt_database::Channel::Forum {
                default_permissions,
                ..
            } => default_permissions,
            other => panic!("expected a text channel or a forum, got {:?}", other),
        }
    }

    /// Clearing the @everyone override is a permission edit: ManageChannel
    /// alone is refused with ManagePermissions named, alone or alongside
    /// another removal, on a text channel and on a forum, and nothing is
    /// written. The caller sees the hidden channel through a role override.
    /// Control: the same caller may still remove the description. Mutation:
    /// the ManagePermissions check deleted.
    #[test]
    fn manage_channel_alone_cannot_clear_the_default_override() {
        crate::util::test::rt()
            .block_on(manage_channel_alone_cannot_clear_the_default_override_case())
    }

    async fn manage_channel_alone_cannot_clear_the_default_override_case() {
        let fx = forum_fixture().await;
        let text = fx.harness.new_channel(&fx.server).await;
        let role = grant_server_role(&fx, &fx.outsider_session.user_id, MANAGE_CHANNEL).await;
        let hidden = override_field(0, VIEW);

        for channel in [&text, &fx.forum] {
            set_channel_overrides(
                &fx.harness,
                channel.id(),
                hidden,
                &role.id,
                override_field(VIEW, 0),
            )
            .await;

            for body in [
                json!({ "remove": ["DefaultPermissions"] }),
                json!({ "remove": ["DefaultPermissions", "Description"] }),
            ] {
                let response = patch(
                    &fx.harness,
                    &fx.outsider_session,
                    channel.id(),
                    body.clone(),
                )
                .await;
                assert_error(
                    response,
                    Status::Forbidden,
                    "\"permission\":\"ManagePermissions\"",
                )
                .await;
                assert_eq!(
                    stored_default_override(&fx.harness, channel.id()).await,
                    Some(hidden),
                    "{} must write nothing",
                    body
                );
            }

            let response = patch(
                &fx.harness,
                &fx.outsider_session,
                channel.id(),
                json!({ "remove": ["Description"] }),
            )
            .await;
            assert_eq!(response.status(), Status::Ok);
            assert_eq!(
                stored_default_override(&fx.harness, channel.id()).await,
                Some(hidden)
            );
        }
    }

    /// A caller holding ManageChannel and ManagePermissions clears it, on a
    /// text channel and on a forum: stored as unset, and the ChannelUpdate
    /// fan-out names the cleared field.
    #[test]
    fn manage_permissions_clears_the_default_override() {
        crate::util::test::rt().block_on(manage_permissions_clears_the_default_override_case())
    }

    async fn manage_permissions_clears_the_default_override_case() {
        let mut fx = forum_fixture().await;
        let text = fx.harness.new_channel(&fx.server).await;
        let role = grant_server_role(
            &fx,
            &fx.outsider_session.user_id,
            MANAGE_CHANNEL | MANAGE_PERMISSIONS,
        )
        .await;
        let forum = fx.forum.clone();

        for channel in [&text, &forum] {
            set_channel_overrides(
                &fx.harness,
                channel.id(),
                override_field(0, VIEW),
                &role.id,
                override_field(VIEW, 0),
            )
            .await;

            let response = patch(
                &fx.harness,
                &fx.outsider_session,
                channel.id(),
                json!({ "remove": ["DefaultPermissions"] }),
            )
            .await;
            assert_eq!(response.status(), Status::Ok);
            let edited = response.into_json::<v0::Channel>().await.expect("channel");
            assert!(matches!(
                edited,
                v0::Channel::TextChannel {
                    default_permissions: None,
                    ..
                } | v0::Channel::Forum {
                    default_permissions: None,
                    ..
                }
            ));
            assert_eq!(
                stored_default_override(&fx.harness, channel.id()).await,
                None
            );

            let channel_id = channel.id().to_string();
            fx.harness
                .wait_for_event(&fx.server.id, |event| {
                    matches!(
                        event,
                        revolt_database::events::client::EventV1::ChannelUpdate { id, clear, .. }
                            if id == &channel_id
                                && clear.contains(&v0::FieldsChannel::DefaultPermissions)
                    )
                })
                .await;
        }
    }

    /// Clearing lifts every deny in the override, so the caller must hold
    /// each denied permission, as on the PUT route: a caller with
    /// ManagePermissions who cannot post here may not lift a SendMessage
    /// deny, and nothing is written. Control: once a role override lets the
    /// same caller post, the clear goes through. Mutation: the
    /// `throw_permission_override` call dropped.
    #[test]
    fn clearing_cannot_lift_a_deny_the_caller_lacks() {
        crate::util::test::rt().block_on(clearing_cannot_lift_a_deny_the_caller_lacks_case())
    }

    async fn clearing_cannot_lift_a_deny_the_caller_lacks_case() {
        let fx = forum_fixture().await;
        let text = fx.harness.new_channel(&fx.server).await;
        let role = grant_server_role(
            &fx,
            &fx.outsider_session.user_id,
            MANAGE_CHANNEL | MANAGE_PERMISSIONS,
        )
        .await;
        let read_only_hidden = override_field(0, VIEW | SEND);

        for channel in [&text, &fx.forum] {
            // The role shows the caller the channel, but does not let them post.
            set_channel_overrides(
                &fx.harness,
                channel.id(),
                read_only_hidden,
                &role.id,
                override_field(VIEW, 0),
            )
            .await;

            let response = patch(
                &fx.harness,
                &fx.outsider_session,
                channel.id(),
                json!({ "remove": ["DefaultPermissions"] }),
            )
            .await;
            assert_error(response, Status::Forbidden, "CannotGiveMissingPermissions").await;
            assert_eq!(
                stored_default_override(&fx.harness, channel.id()).await,
                Some(read_only_hidden)
            );

            set_channel_overrides(
                &fx.harness,
                channel.id(),
                read_only_hidden,
                &role.id,
                override_field(VIEW | SEND, 0),
            )
            .await;

            let response = patch(
                &fx.harness,
                &fx.outsider_session,
                channel.id(),
                json!({ "remove": ["DefaultPermissions"] }),
            )
            .await;
            assert_eq!(response.status(), Status::Ok);
            assert_eq!(
                stored_default_override(&fx.harness, channel.id()).await,
                None
            );
        }
    }

    /// Only server text channels and forums carry the override: on a thread
    /// the removal is refused instead of answered with a silent 200, for the
    /// thread's creator and for the server owner. Mutation: the non-text
    /// arm answering `None`.
    #[test]
    fn clearing_the_default_override_is_refused_on_threads() {
        crate::util::test::rt().block_on(clearing_the_default_override_is_refused_on_threads_case())
    }

    async fn clearing_the_default_override_is_refused_on_threads_case() {
        let fx = forum_fixture().await;

        for session in [&fx.creator_session, &fx.owner_session] {
            let response = patch(
                &fx.harness,
                session,
                fx.post.id(),
                json!({ "remove": ["DefaultPermissions"] }),
            )
            .await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;
        }
    }

    /// On a voice channel the clear also re-syncs the call's grants. With no
    /// room open the sync has nothing to push, and the edit succeeds.
    #[test]
    fn clearing_the_default_override_on_a_voice_channel_succeeds() {
        crate::util::test::rt()
            .block_on(clearing_the_default_override_on_a_voice_channel_succeeds_case())
    }

    async fn clearing_the_default_override_on_a_voice_channel_succeeds_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let mut lounge = new_voice_channel(&harness, &server, json!({ "name": "Lounge" })).await;
        let hidden = override_field(0, VIEW);
        lounge
            .update(
                &harness.db,
                revolt_database::PartialChannel {
                    default_permissions: Some(hidden),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("hide the voice channel");
        assert_eq!(
            stored_default_override(&harness, lounge.id()).await,
            Some(hidden)
        );

        let response = patch(
            &harness,
            &session,
            lounge.id(),
            json!({ "remove": ["DefaultPermissions"] }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(stored_default_override(&harness, lounge.id()).await, None);
        assert!(harness
            .db
            .fetch_channel(lounge.id())
            .await
            .expect("channel")
            .voice()
            .is_some());
    }

    /// The gate on clearing the override runs after the edit permission check
    /// and before anything is written or announced, demands ManagePermissions,
    /// checks the lifted denies, and refuses channel types without the
    /// override. Mutation: the gate moved below `let mut partial`.
    #[test]
    fn the_default_override_gate_precedes_every_write() {
        const FLAG: &str =
            "let clears_default_permissions = data.remove.contains(&v0::FieldsChannel::DefaultPermissions);";
        const GATE: &str =
            "if clears_default_permissions \u{7b} let current = match &channel \u{7b}";
        const OPEN: &str = "if clears_default_permissions \u{7b}";

        let body = route_body();
        assert_eq!(body.matches(FLAG).count(), 1, "{}", body);
        assert_eq!(body.matches(GATE).count(), 1, "{}", body);
        let flag = body.find(FLAG).expect("counted above");
        let gate = body.find(GATE).expect("counted above");
        assert!(flag < gate, "{}", body);

        let permission = body
            .find("permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;")
            .expect("the permission check");
        assert!(permission < gate, "{}", body);

        for needle in [
            "let mut partial",
            "db.mark_attachment_as_deleted(",
            "File::use_channel_icon(",
            "SystemMessage::",
            "channel .update_if_voice(",
        ] {
            let at = body
                .find(needle)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", needle, body));
            assert!(
                gate < at,
                "the default override gate must precede `{}`: {}",
                needle,
                body
            );
        }

        let block = braced(&body, gate + OPEN.len() - 1);
        for needle in [
            "_ => return Err(create_error!(InvalidOperation)),",
            "permissions.throw_if_lacking_channel_permission(ChannelPermission::ManagePermissions)?;",
            "permissions .throw_permission_override( \
             current.map(revolt_permissions::Override::from), \
             &revolt_permissions::Override::default(), ) .await?;",
        ] {
            assert!(
                block.contains(needle),
                "the gate lost `{}`: {}",
                needle,
                block
            );
        }
    }

    /// A cleared override on a voice channel re-syncs the call's grants, as
    /// the PUT route does: one sync, after the write, only when the override
    /// was cleared and the channel is still a voice channel. Mutation: the
    /// re-sync deleted.
    #[test]
    fn clearing_the_default_override_resyncs_voice() {
        const GUARD: &str = "if clears_default_permissions && channel.voice().is_some() \u{7b}";
        const SYNC: &str = "revolt_database::voice::sync_voice_permissions( db, voice_client, \
             &channel, Some(&server), None, ) .await?;";

        let body = route_body();
        assert_eq!(
            body.matches("sync_voice_permissions(").count(),
            1,
            "{}",
            body
        );
        assert_eq!(body.matches(GUARD).count(), 1, "{}", body);
        let guard = body.find(GUARD).expect("counted above");
        let update = body.find("channel .update_if_voice(").expect("the write");
        assert!(
            update < guard,
            "the re-sync must follow the write: {}",
            body
        );

        let block = braced(&body, guard + GUARD.len() - 1);
        assert!(
            block.contains("let server = db.fetch_server(server).await?;"),
            "{}",
            block
        );
        assert!(
            block.contains(SYNC),
            "the guard lost the re-sync: {}",
            block
        );
    }

    // ---- Protected channels (W2 B35) ----------------------------------------

    /// Seed an unclaimed file in the `icons` bucket, as Autumn leaves one
    /// after an upload.
    async fn upload_icon(harness: &TestHarness, uploader: &revolt_database::User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_attachment(&revolt_database::File {
                id: id.clone(),
                tag: "icons".to_string(),
                filename: "icon.png".to_string(),
                hash: None,
                uploaded_at: Some(iso8601_timestamp::Timestamp::now_utc()),
                uploader_id: Some(uploader.id.clone()),
                used_for: None,
                deleted: None,
                reported: None,
                metadata: revolt_database::Metadata::File,
                content_type: "image/png".to_string(),
                size: 10,
                message_id: None,
                user_id: None,
                server_id: None,
                object_id: None,
            })
            .await
            .expect("insert icon");
        id
    }

    /// (claimed, deleted) as stored.
    async fn icon_state(harness: &TestHarness, id: &str) -> (bool, bool) {
        let file = harness
            .db
            .fetch_attachment("icons", id)
            .await
            .expect("icon");
        (file.used_for.is_some(), file.deleted.unwrap_or_default())
    }

    /// (name, icon id, voice present, announcement, protected) as stored.
    async fn stored_text_channel(
        harness: &TestHarness,
        id: &str,
    ) -> (String, Option<String>, bool, Option<bool>, bool) {
        match harness.db.fetch_channel(id).await.expect("channel") {
            revolt_database::Channel::TextChannel {
                name,
                icon,
                voice,
                announcement,
                protected,
                ..
            } => (
                name,
                icon.map(|icon| icon.id),
                voice.is_some(),
                announcement,
                protected,
            ),
            other => panic!("expected a text channel, got {:?}", other),
        }
    }

    /// A protected channel refuses `voice` and `announcement: true` with
    /// `ChannelProtected`, before any side effect: an icon in the same body
    /// is not claimed, a `remove: ["Icon"]` does not delete the stored icon,
    /// nothing is stored, and no `ChannelUpdate` carries any of it. A rename
    /// with an icon, and a description edit, still go through. Control: the
    /// route refusal deleted (the database still answers `ChannelProtected`,
    /// but only after the icon has been claimed).
    #[test]
    fn protected_channel_refuses_voice_and_announcement_before_any_side_effect() {
        crate::util::test::rt().block_on(
            protected_channel_refuses_voice_and_announcement_before_any_side_effect_case(),
        )
    }

    async fn protected_channel_refuses_voice_and_announcement_before_any_side_effect_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let channel_id = protected.channel.id().to_string();
        let server_id = protected.server.id.clone();

        // An allowed edit, which also seeds a stored icon.
        let stored_icon = upload_icon(&harness, &owner).await;
        let response = patch(
            &harness,
            &session,
            &channel_id,
            json!({ "name": "renamed", "icon": stored_icon }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);
        let seeded = (
            "renamed".to_string(),
            Some(stored_icon.clone()),
            false,
            None,
            true,
        );
        assert_eq!(stored_text_channel(&harness, &channel_id).await, seeded);
        assert_eq!(icon_state(&harness, &stored_icon).await, (true, false));

        let fresh_icon = upload_icon(&harness, &owner).await;
        for body in [
            json!({ "voice": {}, "icon": fresh_icon }),
            json!({ "voice": { "disabled": true }, "icon": fresh_icon }),
            json!({ "announcement": true, "icon": fresh_icon }),
            json!({ "voice": {}, "remove": ["Icon"] }),
            json!({ "announcement": true, "remove": ["Icon"], "name": "leaked" }),
        ] {
            let response = patch(&harness, &session, &channel_id, body.clone()).await;
            assert_eq!(response.status(), Status::BadRequest, "{body}");
            let error: serde_json::Value =
                serde_json::from_str(&response.into_string().await.unwrap_or_default())
                    .expect("an error body");
            assert_eq!(error["type"], "ChannelProtected", "{body}: {error}");

            assert_eq!(
                icon_state(&harness, &fresh_icon).await,
                (false, false),
                "{body} claimed the icon"
            );
            assert_eq!(
                icon_state(&harness, &stored_icon).await,
                (true, false),
                "{body} deleted the stored icon"
            );
            assert_eq!(
                stored_text_channel(&harness, &channel_id).await,
                seeded,
                "{body} must write nothing"
            );
        }

        // A later allowed edit is the marker: every event published before
        // it is buffered once it is observed.
        let response = patch(
            &harness,
            &session,
            &channel_id,
            json!({ "description": "marker" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);
        harness
            .wait_for_event(&server_id, |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::ChannelUpdate { id, data, .. }
                        if id == &channel_id && data.description.as_deref() == Some("marker")
                )
            })
            .await;
        harness.assert_no_buffered_event(&server_id, |event| {
            matches!(
                event,
                revolt_database::events::client::EventV1::ChannelUpdate { id, data, clear }
                    if id == &channel_id
                        && (data.voice.is_some()
                            || data.announcement.is_some()
                            || data.name.as_deref() == Some("leaked")
                            || data.icon.as_ref().is_some_and(|icon| icon.id == fresh_icon)
                            || clear.contains(&v0::FieldsChannel::Icon))
            )
        });
    }

    /// Positive control: the same edits on an unprotected channel of the
    /// same server go through and are stored.
    #[test]
    fn unprotected_channel_takes_voice_and_announcement() {
        crate::util::test::rt().block_on(unprotected_channel_takes_voice_and_announcement_case())
    }

    async fn unprotected_channel_takes_voice_and_announcement_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let protected = harness.new_protected_channel(&owner, &session, &[]).await;

        let voice = harness.new_channel(&protected.server).await;
        let icon = upload_icon(&harness, &owner).await;
        let response = patch(
            &harness,
            &session,
            voice.id(),
            json!({ "voice": {}, "icon": icon }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            stored_text_channel(&harness, voice.id()).await,
            (
                "Test Channel".to_string(),
                Some(icon.clone()),
                true,
                None,
                false
            )
        );
        assert_eq!(icon_state(&harness, &icon).await, (true, false));

        let news = harness.new_channel(&protected.server).await;
        let response = patch(
            &harness,
            &session,
            news.id(),
            json!({ "announcement": true }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            stored_text_channel(&harness, news.id()).await,
            ("Test Channel".to_string(), None, false, Some(true), false)
        );
    }

    /// A caller who may not edit the channel (a member without
    /// ManageChannel, and a stranger) gets the pre-W2 error, byte-identical
    /// on a protected and an unprotected channel, so the refusal tells them
    /// nothing (decision 18). Control: the refusal moved above the
    /// permission check (also caught by
    /// `the_protected_refusal_precedes_every_side_effect`).
    #[test]
    fn a_caller_who_may_not_edit_gets_the_same_error_either_way() {
        crate::util::test::rt()
            .block_on(a_caller_who_may_not_edit_gets_the_same_error_either_way_case())
    }

    async fn a_caller_who_may_not_edit_gets_the_same_error_either_way_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, stranger_session, _) = harness.new_user().await;
        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        harness.join_server(&protected.server, &member).await;
        let plain = harness.new_channel(&protected.server).await;

        for (caller, session) in [("member", &member_session), ("stranger", &stranger_session)] {
            for body in [json!({ "voice": {} }), json!({ "announcement": true })] {
                let mut answers = vec![];
                for id in [protected.channel.id(), plain.id()] {
                    let response = patch(&harness, session, id, body.clone()).await;
                    let status = response.status();
                    answers.push((status, response.into_string().await.unwrap_or_default()));
                }
                assert_eq!(answers[0], answers[1], "{caller} {body}");
                assert!(
                    !answers[0].1.contains("ChannelProtected"),
                    "{caller} {body}: {:?}",
                    answers[0]
                );
                if caller == "member" {
                    assert_eq!(answers[0].0, Status::Forbidden, "{body}");
                    assert!(
                        answers[0].1.contains("MissingPermission"),
                        "{:?}",
                        answers[0]
                    );
                }
            }
        }

        assert_eq!(
            stored_text_channel(&harness, protected.channel.id()).await,
            ("Test Channel".to_string(), None, false, None, true)
        );
    }

    /// The protected refusal sits after the no-op return and the permission
    /// checks, and before every read of the server and every side effect.
    /// Control: the refusal deleted, or moved below the icon claim.
    #[test]
    fn the_protected_refusal_precedes_every_side_effect() {
        const REFUSAL: &str = "if channel.is_protected() && (data.voice.is_some() || \
             data.announcement == Some(true)) { return Err(create_error!(ChannelProtected)); }";

        let body = route_body();
        assert_eq!(body.matches(REFUSAL).count(), 1, "{}", body);
        let refusal = body.find(REFUSAL).expect("counted above");

        for needle in [
            "permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;",
            "permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;",
            "return Ok(Json(channel.into()));",
        ] {
            let at = body
                .find(needle)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", needle, body));
            assert!(
                at < refusal,
                "the refusal must follow `{}`: {}",
                needle,
                body
            );
        }

        for needle in [
            "db.fetch_server(",
            "let mut partial",
            "db.mark_attachment_as_deleted(",
            "File::use_channel_icon(",
            "SystemMessage::",
            "channel .update_if_voice(",
        ] {
            let at = body
                .find(needle)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", needle, body));
            assert!(
                refusal < at,
                "the refusal must precede `{}`: {}",
                needle,
                body
            );
        }
    }

    // ---- Protected channels: the reconcile hook (6.3 "Hooks", S2-D11) -------

    /// A protected channel seating its owner (the session's user) and `target`
    struct Hooked {
        session: revolt_database::Session,
        target: revolt_database::User,
        server: revolt_database::Server,
        channel_id: String,
    }

    async fn hooked_channel(harness: &TestHarness) -> Hooked {
        let (_, session, owner) = harness.new_user().await;
        let (_, _, target) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &session, &[&target])
            .await;
        let channel_id = protected.channel.id().to_string();
        Hooked {
            session,
            target,
            server: protected.server,
            channel_id,
        }
    }

    async fn hooked_seat_active(harness: &TestHarness, channel_id: &str, user_id: &str) -> bool {
        harness
            .db
            .fetch_channel_seats(channel_id)
            .await
            .expect("the seats read")
            .into_iter()
            .find(|seat| seat.user_id == user_id)
            .expect("a seat row")
            .is_active()
    }

    async fn hooked_entries(
        harness: &TestHarness,
        server_id: &str,
        action: revolt_database::AuditLogAction,
    ) -> Vec<revolt_database::AuditLogEntry> {
        harness
            .db
            .fetch_audit_log(server_id, None, 50, Some(action), None)
            .await
            .expect("the audit log")
    }

    /// The server's own default loses ViewChannel and the channel's
    /// @everyone override grants it back, both written straight to the store
    async fn hide_behind_the_default_override(harness: &TestHarness, hooked: &Hooked) {
        let server = harness
            .db
            .fetch_server(&hooked.server.id)
            .await
            .expect("server");
        harness
            .db
            .update_server(
                &server.id,
                &revolt_database::PartialServer {
                    default_permissions: Some(server.default_permissions & !(VIEW as i64)),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("a server default without ViewChannel");
        harness
            .db
            .update_channel(
                &hooked.channel_id,
                &revolt_database::PartialChannel {
                    default_permissions: Some(override_field(VIEW, 0)),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the channel grants ViewChannel");
    }

    /// The server's default lacks ViewChannel and only the channel's
    /// @everyone override grants it: clearing that override hides the
    /// channel from T, and the PATCH releases T's seat with its
    /// `ProtectedSeatRelease` entry and the seat event. Control: the hook
    /// deleted.
    #[test]
    fn clearing_the_default_override_reconciles_a_protected_channel() {
        crate::util::test::rt().block_on(Box::pin(
            clearing_the_default_override_reconciles_a_protected_channel_case(),
        ))
    }

    async fn clearing_the_default_override_reconciles_a_protected_channel_case() {
        let mut harness = TestHarness::new().await;
        let hooked = hooked_channel(&harness).await;
        hide_behind_the_default_override(&harness, &hooked).await;
        assert!(
            revolt_database::util::protected_access::reconcile_channel(
                &harness.db,
                &hooked.channel_id
            )
            .await
            .expect("reconciled")
            .is_empty(),
            "precondition: T still sees the channel"
        );

        let response = patch(
            &harness,
            &hooked.session,
            &hooked.channel_id,
            json!({ "remove": ["DefaultPermissions"] }),
        )
        .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(
            stored_default_override(&harness, &hooked.channel_id).await,
            None
        );
        assert!(
            !hooked_seat_active(&harness, &hooked.channel_id, &hooked.target.id).await,
            "T's seat is released"
        );

        let releases = hooked_entries(
            &harness,
            &hooked.server.id,
            revolt_database::AuditLogAction::ProtectedSeatRelease,
        )
        .await;
        assert_eq!(releases.len(), 1, "{releases:?}");
        assert_eq!(releases[0].target.as_deref(), Some(hooked.target.id.as_str()));
        let channel_id = hooked.channel_id.clone();
        harness
            .wait_for_event(&channel_id, |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::ProtectedChannelChanged { id, scope }
                        if id == &channel_id
                            && *scope == vec![revolt_database::PROTECTED_SCOPE_SEATS.to_string()]
                )
            })
            .await;
    }

    /// T has lost ViewChannel behind the route's back (the @everyone
    /// override written straight to the store): a rename, a description
    /// and a `remove` of it go through and reconcile nothing, so T's seat
    /// stays. Only clearing the default override reconciles (the test
    /// above). Control: the hook run on every edit.
    #[test]
    fn other_edits_do_not_reconcile() {
        crate::util::test::rt().block_on(Box::pin(other_edits_do_not_reconcile_case()))
    }

    async fn other_edits_do_not_reconcile_case() {
        let harness = TestHarness::new().await;
        let hooked = hooked_channel(&harness).await;
        harness
            .db
            .update_channel(
                &hooked.channel_id,
                &revolt_database::PartialChannel {
                    default_permissions: Some(override_field(0, VIEW)),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("hide the channel");

        for body in [
            json!({ "name": "renamed" }),
            json!({ "description": "about" }),
            json!({ "remove": ["Description"] }),
        ] {
            let response = patch(&harness, &hooked.session, &hooked.channel_id, body.clone()).await;
            assert_eq!(response.status(), Status::Ok, "{body}");
        }

        assert!(
            hooked_seat_active(&harness, &hooked.channel_id, &hooked.target.id).await,
            "no other edit reconciles the channel"
        );
        let releases = hooked_entries(
            &harness,
            &hooked.server.id,
            revolt_database::AuditLogAction::ProtectedSeatRelease,
        )
        .await;
        assert!(releases.is_empty(), "{:?}", releases);
    }

    /// Every seat release refused (MONGODB only: the reference store cannot
    /// fail a write): clearing the override answers the kept reconcile
    /// error (500) after the edit landed and was recorded. Fault lifted,
    /// the same PATCH again releases T's seat. Control: the kept result
    /// dropped (the clear answers 200).
    #[test]
    fn a_failed_reconcile_answers_500_after_the_clear() {
        crate::util::test::rt().block_on(Box::pin(
            a_failed_reconcile_answers_500_after_the_clear_case(),
        ))
    }

    async fn a_failed_reconcile_answers_500_after_the_clear_case() {
        use revolt_database::mongodb::bson::{doc, Document};

        let harness = TestHarness::new().await;
        let revolt_database::Database::MongoDb(mongo) = &harness.db else {
            return;
        };
        let seat_validator = |validator: Document| {
            doc! {
                "collMod": "channel_seats",
                "validator": validator,
                "validationLevel": "strict",
                "validationAction": "error",
            }
        };
        let hooked = hooked_channel(&harness).await;
        hide_behind_the_default_override(&harness, &hooked).await;
        mongo
            .db()
            .run_command(seat_validator(doc! { "released_at": null }))
            .await
            .expect("the seat validator");

        let clear = json!({ "remove": ["DefaultPermissions"] });
        let response = patch(&harness, &hooked.session, &hooked.channel_id, clear.clone()).await;
        let failed = (
            response.status(),
            response.into_string().await.unwrap_or_default(),
        );
        let kept_seat = hooked_seat_active(&harness, &hooked.channel_id, &hooked.target.id).await;
        mongo
            .db()
            .run_command(seat_validator(doc! {}))
            .await
            .expect("the seat validator lifted");

        assert_eq!(failed.0, Status::InternalServerError, "{:?}", failed);
        assert!(failed.1.contains("DatabaseError"), "{:?}", failed);
        assert!(kept_seat, "the refused release leaves the seat active");
        assert_eq!(
            stored_default_override(&harness, &hooked.channel_id).await,
            None,
            "the edit is never undone"
        );
        let updates = hooked_entries(
            &harness,
            &hooked.server.id,
            revolt_database::AuditLogAction::ChannelUpdate,
        )
        .await;
        assert_eq!(updates.len(), 1, "the edit is recorded: {updates:?}");

        let response = patch(&harness, &hooked.session, &hooked.channel_id, clear).await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);
        assert!(
            !hooked_seat_active(&harness, &hooked.channel_id, &hooked.target.id).await,
            "the retry releases the seat"
        );
    }

    /// 6.3 "Hooks" on `edit`'s text, the ORDER no single fault shows on a
    /// protected channel (it never has voice, so the voice steps never fail
    /// there): the reconcile is bound, whole, to a name and runs only for a
    /// cleared default override, after the audit record and BEFORE the
    /// de-voice block; the kept result is answered last, after every voice
    /// step. Mutations: `?` on the reconcile; the reconcile moved below the
    /// voice steps; the kept result dropped.
    #[test]
    fn the_default_clear_reconcile_is_kept_across_the_voice_steps() {
        const KEPT: &str = "let reconciled = if clears_default_permissions \u{7b} \
             log_reconcile_failure(channel.id(), reconcile_channel(db, channel.id()).await) \
             \u{7d} else \u{7b} Ok(Vec::new()) \u{7d};";
        const RECORD: &str =
            "record_channel_update(db, &user, &channel_before_edit, &channel, reason).await;";
        const DEVOICE: &str = "if channel.voice().is_none() \u{7b}";
        const TAIL: &str = "reconciled?; Ok(Json(channel.into())) \u{7d}";

        let body = route_body();
        assert_eq!(body.matches("reconcile_channel(").count(), 1, "{}", body);
        assert_eq!(
            body.matches(KEPT).count(),
            1,
            "the reconcile must be kept, and only for a cleared override: {}",
            body
        );
        let kept = body.find(KEPT).expect("counted above");
        let record = body.find(RECORD).expect("the audit record");
        let devoice = body.find(DEVOICE).expect("the de-voice block");
        assert!(
            record < kept && kept < devoice,
            "after the audit record, before the voice steps: {}",
            body
        );
        assert!(
            body.ends_with(TAIL),
            "the kept result is answered last: {}",
            body
        );
        assert_eq!(body.matches("reconciled").count(), 2, "{}", body);
    }

    // ---- The guest voice channel pointer on de-voice ------------------------

    /// The guest voice channel is cleared where the AFK designation is: in
    /// the de-voice block, in exactly one place, before the teardown, as a
    /// statement of its own. Mutations: the clear deleted; the clear moved
    /// below the teardown or out of the block.
    #[test]
    fn devoicing_clears_the_guest_voice_channel_before_the_teardown() {
        const DEVOICE: &str = "if channel.voice().is_none() \u{7b}";
        const CLEAR: &str = "if let Channel::TextChannel \u{7b} server, id, .. \u{7d} = &channel \
             \u{7b} \
             Server::clear_guest_voice_channel_if_pointing_at(db, server, id).await?; \u{7d}";
        const TEARDOWN: &str = "delete_voice_channel(db, voice_client, \
             &UserVoiceChannel::from_channel(&channel)).await?;";

        let body = route_body();
        assert_eq!(
            body.matches("clear_guest_voice_channel_if_pointing_at(").count(),
            1,
            "the route clears the guest voice channel in exactly one place: {body}"
        );

        let block = braced(
            &body,
            body.find(DEVOICE).expect("the de-voice block") + DEVOICE.len() - 1,
        );
        let clear = block.find(CLEAR).unwrap_or_else(|| {
            panic!(
                "the de-voice block lost the guest voice channel clear: {}",
                block
            )
        });
        let teardown = block
            .find(TEARDOWN)
            .unwrap_or_else(|| panic!("the de-voice block lost the teardown: {}", block));
        assert!(
            clear < teardown,
            "the clear must precede `delete_voice_channel(`: {}",
            block
        );
    }

    /// A new voice channel made from the stored server, so the server's
    /// channel list is never written from a stale copy
    async fn new_listed_voice_channel(
        harness: &TestHarness,
        server_id: &str,
        name: &str,
    ) -> revolt_database::Channel {
        let server = harness.db.fetch_server(server_id).await.expect("server");
        new_voice_channel(harness, &server, json!({ "name": name })).await
    }

    async fn point_guests_at(harness: &TestHarness, server_id: &str, channel_id: &str) {
        harness
            .db
            .update_server(
                server_id,
                &revolt_database::PartialServer {
                    guest_voice_channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the guest voice channel is set");
    }

    async fn guest_voice_channel(harness: &TestHarness, server_id: &str) -> Option<String> {
        harness
            .db
            .fetch_server(server_id)
            .await
            .expect("server")
            .guest_voice_channel
    }

    #[test]
    fn devoicing_the_guest_voice_channel_clears_the_pointer() {
        crate::util::test::rt()
            .block_on(devoicing_the_guest_voice_channel_clears_the_pointer_case())
    }

    /// Removing a channel's voice, or turning calling off in it, clears the
    /// server's guest voice channel when it is that channel, and only then:
    /// an edit that leaves the voice alone, and the de-voice of another
    /// channel, both leave the pointer where it is. Both de-voice shapes.
    /// Mutation: the clear deleted from the route.
    async fn devoicing_the_guest_voice_channel_clears_the_pointer_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        for body in [
            json!({ "remove": ["Voice"] }),
            json!({ "voice": { "disabled": true } }),
        ] {
            let lobby = new_listed_voice_channel(&harness, &server.id, "Lobby").await;
            let other = new_listed_voice_channel(&harness, &server.id, "Other").await;
            point_guests_at(&harness, &server.id, lobby.id()).await;

            let response = patch(&harness, &session, lobby.id(), json!({ "name": "Hall" })).await;
            assert_eq!(response.status(), Status::Ok, "{body}");
            assert_eq!(
                guest_voice_channel(&harness, &server.id).await.as_deref(),
                Some(lobby.id()),
                "an edit that keeps the voice keeps the pointer ({body})"
            );

            let response = patch(&harness, &session, other.id(), body.clone()).await;
            assert_eq!(response.status(), Status::Ok, "{body}");
            assert_eq!(
                guest_voice_channel(&harness, &server.id).await.as_deref(),
                Some(lobby.id()),
                "de-voicing another channel keeps the pointer ({body})"
            );

            let response = patch(&harness, &session, lobby.id(), body.clone()).await;
            assert_eq!(response.status(), Status::Ok, "{body}");
            let stored = harness.db.fetch_channel(lobby.id()).await.expect("channel");
            assert!(stored.voice().is_none(), "{}", body);
            assert_eq!(
                guest_voice_channel(&harness, &server.id).await,
                None,
                "de-voicing the guest voice channel clears the pointer ({body})"
            );
        }
    }

    // ---- Call encryption mode and the guest setting --------------------------
    //
    // The HTTP tests below run with the mode feature off, as shipped, unless
    // their name says otherwise: a stored mode is seeded straight into the
    // database. The ones that turn it on overwrite the config, which a
    // process can do once, so they are for nextest (one process a test).

    use revolt_database::{events::client::EventV1, VoiceE2eeMode, VoiceInformation};

    /// What a refused voice edit over a mode this build does not know says.
    const CLEAR_FIRST: &str = "clear the channel's encryption mode first";

    fn settings(
        max_users: Option<usize>,
        disabled: bool,
        e2ee_mode: Option<VoiceE2eeMode>,
        allow_guests: Option<bool>,
    ) -> VoiceInformation {
        VoiceInformation {
            max_users,
            disabled,
            e2ee_mode,
            allow_guests,
        }
    }

    fn decoded(value: serde_json::Value) -> revolt_database::Channel {
        serde_json::from_value(value.clone()).unwrap_or_else(|error| panic!("{}: {}", value, error))
    }

    /// `plan_voice_edit`, a refusal as the debug text of its error type.
    fn planned(
        channel: &revolt_database::Channel,
        body: serde_json::Value,
        mode_feature_enabled: bool,
    ) -> std::result::Result<super::VoiceEdit, String> {
        super::plan_voice_edit(channel, &edit_body(body), mode_feature_enabled)
            .map_err(|error| format!("{:?}", error.error_type))
    }

    /// The route's text around the voice edit: the check runs once, after
    /// the protected refusal and before anything is written; `voice` is
    /// written only from its answer; `VoiceMaxUsers` is taken out of what
    /// the model gets; the follow-up is bound once to a name, after the
    /// audit record and the kept reconcile and before the de-voice block,
    /// and answered just before the kept reconcile. Mutations: the check
    /// moved below `let mut partial`; an arm writing `data.voice`; the
    /// filter dropped; `?` on the follow-up call; the kept result dropped.
    ///
    /// None of these strings is in the route as it was before the mode
    /// existed.
    #[test]
    fn the_voice_edit_is_checked_before_any_write_and_followed_up_after_it() {
        const CHECK: &str =
            "let mut voice_edit = check_voice_edit(db, voice_client, &channel, &data).await?;";
        const PROTECTED: &str = "return Err(create_error!(ChannelProtected));";
        const WRITE: &str = "if let Some(new_voice) = voice_edit.write.take() { \
             *voice = Some(new_voice.clone()); partial.voice = Some(new_voice); }";
        const STRIP: &str =
            ".filter(|field| !matches!(field, v0::FieldsChannel::VoiceMaxUsers))";
        const RECORD: &str =
            "record_channel_update(db, &user, &channel_before_edit, &channel, reason).await;";
        const KEPT: &str = "let reconciled = if clears_default_permissions {";
        const FOLLOW: &str = "let voice_followed_up = follow_up_voice_edit( db, voice_client, \
             amqp, &user, &channel_before_edit, &channel, &voice_edit, ) .await;";
        const DEVOICE: &str = "if channel.voice().is_none() {";
        const TAIL: &str = "voice_followed_up?; reconciled?; Ok(Json(channel.into())) }";

        let body = route_body();
        let at = |needle: &str| {
            assert_eq!(body.matches(needle).count(), 1, "`{}` in {}", needle, body);
            body.find(needle).expect("counted above")
        };

        let check = at(CHECK);
        assert!(at(PROTECTED) < check, "{}", body);
        for needle in [
            "let mut partial",
            "db.mark_attachment_as_deleted(",
            "File::use_channel_icon(",
            "SystemMessage::",
            "channel .update_if_voice(",
        ] {
            let first = body.find(needle).expect("the route has it");
            assert!(check < first, "the check must precede `{}`: {}", needle, body);
        }

        // Both arms that can hold voice settings write the check's answer,
        // and nothing else writes them but the group reset.
        assert_eq!(body.matches(WRITE).count(), 2, "{}", body);
        assert_eq!(body.matches("partial.voice =").count(), 3, "{}", body);
        assert_eq!(
            body.matches("partial.voice = Some(Default::default());").count(),
            1,
            "{}",
            body
        );
        assert!(!body.contains("= data.voice"), "{}", body);

        let update = body.find("channel .update_if_voice(").expect("the write");
        let strip = at(STRIP);
        let record = at(RECORD);
        assert!(strip < update && update < record, "{}", body);

        let follow = at(FOLLOW);
        assert!(
            record < follow && at(KEPT) < follow && follow < at(DEVOICE),
            "after the record and the kept reconcile, before the voice steps: {}",
            body
        );
        assert!(body.ends_with(TAIL), "{}", body);
        assert_eq!(body.matches("voice_followed_up").count(), 2, "{}", body);
        assert_eq!(body.matches("follow_up_voice_edit(").count(), 1, "{}", body);
    }

    /// The three bodies shipped apps send, on voice settings without a mode
    /// and with one, the feature on or off: the limit and the switch are
    /// replaced whole exactly as before (a limit left out is cleared,
    /// `disabled` left out turns calling on) and the stored mode and guest
    /// setting are kept. They name neither the mode nor the guest setting,
    /// so on a channel that took no guest calls they run no guest step
    /// (R1/R2-M1). Controls: the legacy rule merged per key (the limit and
    /// the switch survive); every `voice` body counted as naming a key.
    #[test]
    fn shipped_app_bodies_replace_the_limit_and_the_switch_and_keep_the_mode() {
        for (mode, guests) in [
            (None, None),
            (Some(VoiceE2eeMode::EncryptedOnly), None),
            (Some(VoiceE2eeMode::Open), Some(true)),
        ] {
            let channel = text_channel(
                false,
                false,
                None,
                Some(settings(Some(9), true, mode, guests)),
            );
            for enabled in [false, true] {
                for (voice, max_users, disabled) in [
                    (json!({}), None, false),
                    (json!({ "disabled": true }), None, true),
                    (json!({ "max_users": 5 }), Some(5), false),
                ] {
                    let edit = planned(&channel, json!({ "voice": voice }), enabled)
                        .unwrap_or_else(|error| panic!("{} refused: {}", voice, error));
                    assert_eq!(
                        edit,
                        super::VoiceEdit {
                            write: Some(settings(max_users, disabled, mode, guests)),
                            mode_changes: false,
                            names_guest_or_mode: false,
                            names_mode: false,
                            ends_call: false,
                            asks_for_stored: false,
                        },
                        "{voice} over {mode:?}, feature {enabled}"
                    );
                }
            }
        }

        // On a plain text channel each still makes it a voice channel.
        let plain = text_channel(false, false, None, None);
        for voice in [json!({}), json!({ "max_users": 5 })] {
            let edit = planned(&plain, json!({ "voice": voice }), false).expect("taken");
            assert!(edit.write.is_some(), "{}", voice);
        }
    }

    /// What each edit stores in `voice`, or how it is refused. Controls:
    /// the feature check dropped (the `FeatureDisabled` rows go through),
    /// the feature check on the body instead of on what changes (the
    /// re-sent and the going-back rows are refused).
    #[test]
    fn voice_edit_plan_cases() {
        use revolt_database::VoiceE2eeMode::{EncryptedOnly, Open, Unknown};

        const REFUSED: &str = "InvalidOperation";
        const OFF: &str = "voice_e2ee_mode";

        let limited = settings(Some(9), true, None, None);
        let locked = settings(Some(9), true, Some(EncryptedOnly), None);
        let open = settings(None, false, Some(Open), Some(true));
        let open_no_guests = settings(None, false, Some(Open), None);
        let unknown = settings(Some(9), false, Some(Unknown), None);
        fn wrote(
            voice: VoiceInformation,
        ) -> std::result::Result<Option<VoiceInformation>, &'static str> {
            Ok(Some(voice))
        }

        let rows: Vec<(
            Option<&VoiceInformation>,
            serde_json::Value,
            bool,
            std::result::Result<Option<VoiceInformation>, &'static str>,
        )> = vec![
            // Automatic alone over no mode is what is stored: nothing is
            // written, the feature on or off (F17).
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                false,
                Ok(None),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                true,
                Ok(None),
            ),
            // A body with a new key keeps what it leaves out.
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "Automatic", "max_users": 9 } }),
                false,
                wrote(limited.clone()),
            ),
            (
                Some(&limited),
                json!({ "voice": { "allow_guests": false } }),
                false,
                wrote(limited.clone()),
            ),
            (
                Some(&locked),
                json!({ "voice": { "allow_guests": false, "max_users": 3 } }),
                false,
                wrote(settings(Some(3), true, Some(EncryptedOnly), None)),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
                true,
                wrote(locked.clone()),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "Open", "allow_guests": true } }),
                true,
                wrote(settings(Some(9), true, Some(Open), Some(true))),
            ),
            (
                Some(&open_no_guests),
                json!({ "voice": { "allow_guests": true } }),
                true,
                wrote(open.clone()),
            ),
            // The feature off: nothing new is set.
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
                false,
                Err(OFF),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "Open" } }),
                false,
                Err(OFF),
            ),
            (
                Some(&locked),
                json!({ "voice": { "e2ee_mode": "Open" } }),
                false,
                Err(OFF),
            ),
            (
                Some(&open_no_guests),
                json!({ "voice": { "allow_guests": true } }),
                false,
                Err(OFF),
            ),
            (
                None,
                json!({ "voice": { "e2ee_mode": "Open", "allow_guests": true } }),
                false,
                Err(OFF),
            ),
            // The feature off: a stored value sent again, and going back.
            (
                Some(&locked),
                json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
                false,
                wrote(locked.clone()),
            ),
            (
                Some(&open),
                json!({ "voice": { "e2ee_mode": "Open", "allow_guests": true } }),
                false,
                wrote(open.clone()),
            ),
            (
                Some(&locked),
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                false,
                wrote(limited.clone()),
            ),
            (
                Some(&open),
                json!({ "voice": { "allow_guests": false } }),
                false,
                wrote(open_no_guests.clone()),
            ),
            // Leaving Open drops the guest setting; Automatic is stored as
            // no key at all.
            (
                Some(&open),
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                false,
                wrote(settings(None, false, None, None)),
            ),
            (
                None,
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                false,
                wrote(VoiceInformation::default()),
            ),
            // Guests need Open; a mode nobody knows is never taken.
            (
                Some(&locked),
                json!({ "voice": { "allow_guests": true } }),
                true,
                Err(REFUSED),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "EncryptedOnly", "allow_guests": true } }),
                true,
                Err(REFUSED),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "Unknown" } }),
                true,
                Err(REFUSED),
            ),
            (
                Some(&limited),
                json!({ "voice": { "e2ee_mode": "SomethingNew" } }),
                true,
                Err(REFUSED),
            ),
            // The user limit, cleared through `remove`.
            (
                Some(&locked),
                json!({ "remove": ["VoiceMaxUsers"] }),
                false,
                wrote(settings(None, true, Some(EncryptedOnly), None)),
            ),
            (
                Some(&locked),
                json!({ "remove": ["VoiceMaxUsers"], "voice": {} }),
                false,
                wrote(settings(None, true, Some(EncryptedOnly), None)),
            ),
            (
                Some(&locked),
                json!({ "remove": ["VoiceMaxUsers"], "voice": { "disabled": false } }),
                false,
                wrote(settings(None, false, Some(EncryptedOnly), None)),
            ),
            (
                Some(&locked),
                json!({ "remove": ["VoiceMaxUsers"], "voice": { "max_users": 4 } }),
                false,
                Err(REFUSED),
            ),
            (
                None,
                json!({ "remove": ["VoiceMaxUsers"] }),
                false,
                Err(REFUSED),
            ),
            (
                Some(&locked),
                json!({ "remove": ["Voice", "VoiceMaxUsers"] }),
                false,
                Err(REFUSED),
            ),
            // `voice` removed: nothing is written into it, and a body with
            // a new key beside it is refused.
            (Some(&locked), json!({ "remove": ["Voice"] }), false, Ok(None)),
            (
                Some(&locked),
                json!({ "remove": ["Voice"], "voice": { "e2ee_mode": "Automatic" } }),
                true,
                Err(REFUSED),
            ),
            (
                Some(&locked),
                json!({ "remove": ["Voice"], "voice": { "max_users": 2 } }),
                false,
                wrote(settings(Some(2), false, None, None)),
            ),
            // An edit that is not about voice never writes it.
            (Some(&locked), json!({ "name": "renamed" }), false, Ok(None)),
            (Some(&unknown), json!({ "name": "renamed" }), false, Ok(None)),
            // A stored mode this build does not know: cleared, or left alone.
            (
                Some(&unknown),
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                false,
                wrote(settings(Some(9), false, None, None)),
            ),
            (
                Some(&unknown),
                json!({ "voice": { "e2ee_mode": "Open" } }),
                true,
                Err(CLEAR_FIRST),
            ),
            (
                Some(&unknown),
                json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
                true,
                Err(CLEAR_FIRST),
            ),
            (
                Some(&unknown),
                json!({ "voice": { "e2ee_mode": "Open" } }),
                false,
                Err(CLEAR_FIRST),
            ),
            (
                Some(&unknown),
                json!({ "voice": { "max_users": 5 } }),
                true,
                Err(CLEAR_FIRST),
            ),
            (
                Some(&unknown),
                json!({ "voice": { "disabled": true } }),
                false,
                Err(CLEAR_FIRST),
            ),
            (
                Some(&unknown),
                json!({ "voice": { "allow_guests": false } }),
                true,
                Err(CLEAR_FIRST),
            ),
            (
                Some(&unknown),
                json!({ "remove": ["VoiceMaxUsers"] }),
                true,
                Err(CLEAR_FIRST),
            ),
        ];

        for (stored, body, enabled, want) in rows {
            let channel = text_channel(false, false, None, stored.cloned());
            let got = planned(&channel, body.clone(), enabled);
            match want {
                Ok(write) => assert_eq!(
                    got.as_ref().map(|edit| &edit.write),
                    Ok(&write),
                    "{body} over {stored:?}, feature {enabled}"
                ),
                Err(kind) => {
                    assert!(
                        got.as_ref().is_err_and(|error| error.contains(kind)),
                        "{} over {:?}, feature {}: wanted {}, got {:?}",
                        body,
                        stored,
                        enabled,
                        kind,
                        got
                    );
                    if kind == CLEAR_FIRST {
                        assert!(
                            got.as_ref().is_err_and(|error| error.contains("FailedValidation")),
                            "{}: {:?}",
                            body,
                            got
                        );
                    }
                }
            }
        }
    }

    /// (mode changes, mode or guest setting named, call end asked for). A
    /// mode change is the mode before against the mode after, and removing
    /// `voice` from a channel with a mode is one. The mode or the guest
    /// setting is named by a key in the body or by a removed `voice`, never
    /// by a body from before the mode (R1/R2-M1). The call end is asked for
    /// by `end_call` beside a named mode or a removed `voice`, changed or
    /// not, and by nothing else. Controls: `ends_call` tied to
    /// `mode_changes` (the re-sent row goes red); `end_call` alone counted
    /// (the rename row); every `voice` body counted as naming a key (the
    /// two `disabled` rows).
    #[test]
    fn a_mode_change_and_an_asked_for_call_end_are_told_apart() {
        use revolt_database::VoiceE2eeMode::{EncryptedOnly, Unknown};

        let limited = settings(Some(9), true, None, None);
        let locked = settings(Some(9), false, Some(EncryptedOnly), None);
        let unknown = settings(None, false, Some(Unknown), None);

        for (stored, body, want) in [
            (
                &locked,
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                (true, true, false),
            ),
            (
                &locked,
                json!({ "voice": { "e2ee_mode": "Automatic" }, "end_call": true }),
                (true, true, true),
            ),
            // The same body again, once the mode is gone.
            (
                &limited,
                json!({ "voice": { "e2ee_mode": "Automatic" }, "end_call": true }),
                (false, true, true),
            ),
            (
                &limited,
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                (false, true, false),
            ),
            (
                &limited,
                json!({ "voice": { "disabled": false }, "end_call": true }),
                (false, false, false),
            ),
            (
                &limited,
                json!({ "name": "renamed", "end_call": true }),
                (false, false, false),
            ),
            (&locked, json!({ "remove": ["Voice"] }), (true, true, false)),
            (
                &locked,
                json!({ "remove": ["Voice"], "end_call": true }),
                (true, true, true),
            ),
            (&limited, json!({ "remove": ["Voice"] }), (false, true, false)),
            (
                &locked,
                json!({ "remove": ["Voice"], "voice": { "max_users": 2 } }),
                (true, true, false),
            ),
            (
                &locked,
                json!({ "voice": { "disabled": true } }),
                (false, false, false),
            ),
            (
                &locked,
                json!({ "remove": ["VoiceMaxUsers"] }),
                (false, false, false),
            ),
            (
                &unknown,
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                (true, true, false),
            ),
            (&unknown, json!({ "remove": ["Voice"] }), (true, true, false)),
        ] {
            let channel = text_channel(false, false, None, Some(stored.clone()));
            for enabled in [false, true] {
                let edit = planned(&channel, body.clone(), enabled)
                    .unwrap_or_else(|error| panic!("{} refused: {}", body, error));
                assert_eq!(
                    (edit.mode_changes, edit.names_guest_or_mode, edit.ends_call),
                    want,
                    "{body} over {stored:?}, feature {enabled}"
                );
            }
        }
    }

    /// `e2ee_mode: "Automatic"` and nothing else, on voice settings that
    /// store no mode, asks for what is stored (F17): nothing to write, the
    /// feature on or off. It still names the mode, so the guest step and an
    /// asked-for call end run as for any body that names it. Any other key
    /// beside it, a stored mode, a written-out Automatic, or no voice
    /// settings at all is a write as before. Controls: the "nothing else"
    /// half dropped (the `max_users` and `allow_guests` rows stop writing);
    /// the comparison with what is stored dropped (the EncryptedOnly, the
    /// written-out and the unknown rows stop writing).
    #[test]
    fn automatic_alone_over_no_mode_asks_for_what_is_stored() {
        use revolt_database::VoiceE2eeMode::{Automatic, EncryptedOnly, Unknown};

        let limited = settings(Some(9), true, None, None);
        let asked = |ends_call: bool| super::VoiceEdit {
            write: None,
            mode_changes: false,
            names_guest_or_mode: true,
            names_mode: true,
            ends_call,
            asks_for_stored: true,
        };

        for enabled in [false, true] {
            let channel = text_channel(false, false, None, Some(limited.clone()));
            assert_eq!(
                planned(&channel, json!({ "voice": { "e2ee_mode": "Automatic" } }), enabled),
                Ok(asked(false)),
                "feature {enabled}"
            );
            assert_eq!(
                planned(
                    &channel,
                    json!({ "voice": { "e2ee_mode": "Automatic" }, "end_call": true }),
                    enabled,
                ),
                Ok(asked(true)),
                "feature {enabled}"
            );

            for (stored, body, want) in [
                (
                    Some(limited.clone()),
                    json!({ "voice": { "e2ee_mode": "Automatic", "max_users": 9 } }),
                    limited.clone(),
                ),
                (
                    Some(limited.clone()),
                    json!({ "voice": { "e2ee_mode": "Automatic", "allow_guests": false } }),
                    limited.clone(),
                ),
                (
                    Some(settings(Some(9), true, Some(EncryptedOnly), None)),
                    json!({ "voice": { "e2ee_mode": "Automatic" } }),
                    limited.clone(),
                ),
                (
                    Some(settings(Some(9), true, Some(Automatic), None)),
                    json!({ "voice": { "e2ee_mode": "Automatic" } }),
                    limited.clone(),
                ),
                (
                    Some(settings(Some(9), false, Some(Unknown), None)),
                    json!({ "voice": { "e2ee_mode": "Automatic" } }),
                    settings(Some(9), false, None, None),
                ),
                (
                    None,
                    json!({ "voice": { "e2ee_mode": "Automatic" } }),
                    VoiceInformation::default(),
                ),
            ] {
                let channel = text_channel(false, false, None, stored.clone());
                let edit = planned(&channel, body.clone(), enabled)
                    .unwrap_or_else(|error| panic!("{} refused: {}", body, error));
                assert_eq!(edit.write, Some(want), "{body} over {stored:?}, feature {enabled}");
                assert!(!edit.asks_for_stored, "{} over {:?}", body, stored);
            }
        }
    }

    /// The body of the function whose definition starts with `definition`
    /// in this file, comment lines dropped and whitespace collapsed (as
    /// `route_body`).
    fn fn_body(definition: &str) -> String {
        const SOURCE: &str = include_str!("channel_edit.rs");
        let at = SOURCE.find(definition).expect("the function is defined");
        let open = at + SOURCE[at..].find('{').expect("a body");
        braced(SOURCE, open)
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// R1/R2-M1, M2 and MINOR-1 on the text. The follow-up's guest step,
    /// and only it, clears the guest voice channel and removes guests; it
    /// runs when the channel takes no guest calls after the edit and the
    /// request named the key or the channel took guest calls before it,
    /// never on a `voice` body alone. Its failure is answered only when the
    /// channel took guest calls before the edit; otherwise the step is a
    /// repair and its failure is logged, which covers an edit that asks for
    /// the stored settings (F17: that edit never fails). The route skips
    /// its write only for an edit that asks for the stored settings and
    /// nothing else. Mutations: the rule before this fix
    /// (`edit.touches_voice && ...`); the `before` half dropped; the
    /// failure answered whatever was asked (the MINOR-1 route test goes red
    /// too); the write run whatever is asked (the F17 route tests go red
    /// too).
    #[test]
    fn the_guest_step_follows_a_named_key_or_a_lost_guest_channel() {
        const GUARD: &str = "if !channel_takes_guest_calls(after) && \
             (edit.names_guest_or_mode || channel_takes_guest_calls(before)) {";
        const STEP: &str = "let cleared = Server::clear_guest_voice_channel_if_pointing_at(db, \
             server, id).await; let removed = remove_guests_from_voice_channel(db, \
             voice_client, &call).await; let guests_out = cleared.and(removed); \
             if edit.asks_for_stored || !channel_takes_guest_calls(before) { if let Err(error) \
             = guests_out { log::warn!(";
        const ANSWERED: &str = "} else { outcome = outcome.and(guests_out); } }";
        const NOTHING: &str = "let stores_nothing = voice_edit.asks_for_stored && \
             partial == PartialChannel::default() && data.remove.is_empty();";
        const SKIP: &str = "if !stores_nothing { let remove = data .remove .into_iter()";

        let body = fn_body("async fn follow_up_voice_edit(");
        assert_eq!(body.matches(GUARD).count(), 1, "{}", body);
        let guard = body.find(GUARD).expect("counted above");
        let step = braced(&body, guard + GUARD.len() - 1);
        assert!(step[2..].starts_with(STEP), "{}", step);
        assert!(step.ends_with(ANSWERED), "{}", step);
        assert_eq!(step.matches("guests_out").count(), 3, "{}", step);
        for needle in [
            "clear_guest_voice_channel_if_pointing_at(",
            "remove_guests_from_voice_channel(",
            "names_guest_or_mode",
            "asks_for_stored",
        ] {
            assert_eq!(body.matches(needle).count(), 1, "`{}` in {}", needle, body);
        }

        let route = route_body();
        assert_eq!(route.matches(NOTHING).count(), 1, "{}", route);
        assert_eq!(route.matches(SKIP).count(), 1, "{}", route);
        assert_eq!(
            route.matches("channel .update_if_voice(").count(),
            1,
            "{}",
            route
        );
        assert_eq!(
            route
                .matches("channel.update(db, partial, remove).await?;")
                .count(),
            1,
            "{}",
            route
        );
        assert!(
            route.find(NOTHING) < route.find(SKIP),
            "the decision precedes the write: {}",
            route
        );
    }

    /// FA-M1 (c) on the text. In the follow-up, after the guest step and
    /// before the notice: an asked-for end ends the call; otherwise a mode
    /// change checks the call again and ends a live one, a failed check or
    /// end answered as a failed asked-for end is. In the route the
    /// follow-up runs after the write and is answered before the reply.
    /// Mutations: the recheck deleted; keyed on `names_guest_or_mode`
    /// instead of `mode_changes`; its result dropped (`let _ =`); a failed
    /// check read as no call (`Err(_) => Ok(())`); the recheck moved above
    /// the guest step.
    #[test]
    fn a_mode_change_checks_the_call_again_after_the_write() {
        const GUEST_STEP: &str = "if !channel_takes_guest_calls(after) && \
             (edit.names_guest_or_mode || channel_takes_guest_calls(before))";
        const END: &str = "if edit.ends_call { let ended = end_voice_channel_call(db, \
             voice_client, &call).await; outcome = outcome.and(ended); } else if \
             edit.mode_changes { let ended = match voice_channel_call_live(db, voice_client, \
             &call).await { Ok(true) => end_voice_channel_call(db, voice_client, &call).await, \
             Ok(false) => Ok(()), Err(error) => Err(error), }; outcome = outcome.and(ended); }";
        const NOTICE: &str = "if let Some(content) = weakening_notice(";
        const FOLLOW: &str = "let voice_followed_up = follow_up_voice_edit(";
        const ANSWERED: &str = "voice_followed_up?;";

        let body = fn_body("async fn follow_up_voice_edit(");
        let at = |needle: &str| {
            assert_eq!(body.matches(needle).count(), 1, "`{}` in {}", needle, body);
            body.find(needle).expect("counted above")
        };
        assert!(at(GUEST_STEP) < at(END), "after the guest step: {}", body);
        assert!(at(END) < at(NOTICE), "before the notice: {}", body);
        assert_eq!(
            body.matches("end_voice_channel_call(").count(),
            3,
            "{}",
            body
        );
        assert_eq!(
            body.matches("voice_channel_call_live(").count(),
            1,
            "{}",
            body
        );

        let route = route_body();
        let at = |needle: &str| {
            assert_eq!(
                route.matches(needle).count(),
                1,
                "`{}` in {}",
                needle,
                route
            );
            route.find(needle).expect("counted above")
        };
        assert!(
            at("channel .update_if_voice(") < at(FOLLOW) && at(FOLLOW) < at(ANSWERED),
            "after the write, answered before the reply: {}",
            route
        );
    }

    /// `VoiceEdit::names_mode`: set by an `e2ee_mode` key in the body and by
    /// nothing else (a guest key, a removed `voice`, a body from before the
    /// mode, a rename). Control: `names_mode` set from `has_new_key` (the
    /// guest row goes red) or from `names_guest_or_mode` (the remove row).
    #[test]
    fn only_an_e2ee_mode_key_names_the_mode() {
        use revolt_database::VoiceE2eeMode::{EncryptedOnly, Open};

        let locked = settings(Some(9), false, Some(EncryptedOnly), None);
        let lobby = settings(None, false, Some(Open), Some(true));
        for (stored, body, want) in [
            (&locked, json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }), true),
            (&locked, json!({ "voice": { "e2ee_mode": "Automatic" } }), true),
            (&lobby, json!({ "voice": { "e2ee_mode": "Open", "allow_guests": false } }), true),
            (&lobby, json!({ "voice": { "allow_guests": false } }), false),
            (&locked, json!({ "remove": ["Voice"] }), false),
            (&locked, json!({ "voice": { "max_users": 2 } }), false),
            (&locked, json!({ "remove": ["VoiceMaxUsers"] }), false),
            (&locked, json!({ "name": "renamed" }), false),
        ] {
            let channel = text_channel(false, false, None, Some(stored.clone()));
            for enabled in [false, true] {
                let edit = planned(&channel, body.clone(), enabled)
                    .unwrap_or_else(|error| panic!("{} refused: {}", body, error));
                assert_eq!(edit.names_mode, want, "{body} over {stored:?}, feature {enabled}");
            }
        }
    }

    /// F3 on the route's text. A server text channel is written through
    /// `update_if_voice`; an edit that writes `voice` compares the settings
    /// in the snapshot taken right after the load (before any arm changed
    /// `channel`), every other edit compares nothing; the returned pre-image
    /// becomes `channel_before_edit`, which the audit entry and the
    /// follow-up then read. Every other channel keeps `update`.
    ///
    /// Known-bad controls: the expectation taken from `channel` (the merged
    /// write, so it never conflicts); `writes_voice` from
    /// `voice_edit.write` (taken by the arm above, so always `Any`); the
    /// `data.voice` half dropped (a `voice` body that asks for what is stored
    /// rides along with a rename as `Any` and loses to a concurrent mode); the
    /// rebinding dropped (a stale "before"); every channel through `update`.
    #[test]
    fn a_server_channel_write_compares_the_loaded_voice_and_keeps_the_pre_image() {
        const SNAPSHOT: &str = "let mut channel_before_edit = channel.clone();";
        const WRITES: &str = "let writes_voice = partial.voice.is_some() || \
             data.voice.is_some() || data.remove.contains(&v0::FieldsChannel::Voice);";
        const READ: &str = "let voice_read = channel_before_edit.stored_voice().cloned();";
        const PICK: &str = "let expected = if writes_voice { \
             VoiceExpectation::Stored(voice_read.as_ref()) } else { VoiceExpectation::Any };";
        const REBIND: &str = "channel_before_edit = channel \
             .update_if_voice(db, partial, remove, expected) .await?;";
        const TEXT_ONLY: &str = "if matches!(channel, Channel::TextChannel { .. }) {";
        const OTHERS: &str = "} else { channel.update(db, partial, remove).await?; }";
        const RECORD: &str =
            "record_channel_update(db, &user, &channel_before_edit, &channel, reason).await;";
        const FOLLOW: &str = "let voice_followed_up = follow_up_voice_edit(";

        let body = route_body();
        let at = |needle: &str| {
            assert_eq!(body.matches(needle).count(), 1, "`{}` in {}", needle, body);
            body.find(needle).expect("counted above")
        };
        assert!(at(SNAPSHOT) < at(WRITES), "{}", body);
        assert!(at(WRITES) < at(READ) && at(READ) < at(TEXT_ONLY), "{}", body);
        assert!(at(TEXT_ONLY) < at(PICK) && at(PICK) < at(REBIND), "{}", body);
        assert!(at(REBIND) < at(OTHERS) && at(OTHERS) < at(RECORD), "{}", body);
        assert!(at(RECORD) < at(FOLLOW), "{}", body);
        assert_eq!(body.matches("channel_before_edit =").count(), 2, "{body}");
        assert_eq!(body.matches("partial.voice =").count(), 3, "{body}");
    }

    /// (iv) on the follow-up's text: the third arm comes after the asked-for
    /// end and the mode-change recheck, before the notice; it is keyed on a
    /// named mode or guests newly let in, runs only for a stored Open or
    /// Encrypted-only mode, ends the call whole on a mismatch, and answers a
    /// failed check or end. Mutations: keyed on `names_guest_or_mode`; the
    /// guests-on half dropped; Automatic let in; the subset removal instead of
    /// the whole end; `Err(_) => Ok(())`.
    #[test]
    fn a_named_mode_ends_a_call_that_still_runs_another() {
        const RECHECK_END: &str = "Err(error) => Err(error), }; outcome = outcome.and(ended); }";
        const ARM: &str = "else if (edit.names_mode || (channel_takes_guest_calls(after) \
             && !channel_takes_guest_calls(before))) && matches!( after.voice_mode(), \
             VoiceE2eeMode::Open | VoiceE2eeMode::EncryptedOnly ) { let mode = after.voice_mode(); \
             let ended = match voice_call_runs_another_mode(db, voice_client, &call, mode).await { \
             Ok(true) => end_voice_channel_call(db, voice_client, &call).await, \
             Ok(false) => Ok(()), Err(error) => Err(error), }; outcome = outcome.and(ended); }";
        const NOTICE: &str = "if let Some(content) = weakening_notice(";

        let body = fn_body("async fn follow_up_voice_edit(");
        assert_eq!(body.matches(ARM).count(), 1, "{body}");
        let arm = body.find(ARM).expect("counted above");
        assert!(body[..arm].ends_with(&format!("{RECHECK_END} ")), "{}", body);
        assert!(arm < body.find(NOTICE).expect("the notice"), "{}", body);
        assert_eq!(body.matches("voice_call_runs_another_mode(").count(), 1, "{body}");
        assert!(!body.contains("remove_identity_if_present("), "{}", body);
    }

    #[test]
    fn a_named_mode_asks_the_media_server_only_for_open_and_encrypted_only() {
        crate::util::test::rt()
            .block_on(a_named_mode_asks_the_media_server_only_for_open_and_encrypted_only_case())
    }

    /// (iv) through the route, the feature off as shipped (sending a stored
    /// mode again is allowed), the call pinned to a node the test config
    /// does not have (`UnknownNode`). A body that names the stored Open or
    /// Encrypted-only mode asks the media server whether the call runs
    /// another mode, so it answers that failure, the edit stored. A body
    /// from before the mode over Encrypted-only, and a named Automatic,
    /// still ask it nothing (200). Control: the arm deleted (the first two
    /// rows answer 200).
    async fn a_named_mode_asks_the_media_server_only_for_open_and_encrypted_only_case() {
        use revolt_database::voice::{delete_channel_node, set_channel_node};

        let harness = TestHarness::new().await;
        assert!(!revolt_config::config().await.features.voice_e2ee_mode.enabled);
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        let locked = settings(Some(4), false, Some(VoiceE2eeMode::EncryptedOnly), None);
        let open = settings(None, false, Some(VoiceE2eeMode::Open), None);
        let limited = settings(Some(4), false, None, None);
        let rows = [
            (&locked, json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }), false, locked.clone()),
            (&open, json!({ "voice": { "e2ee_mode": "Open" } }), false, open.clone()),
            (
                &locked,
                json!({ "voice": { "max_users": 6 } }),
                true,
                settings(Some(6), false, Some(VoiceE2eeMode::EncryptedOnly), None),
            ),
            (&limited, json!({ "voice": { "e2ee_mode": "Automatic" } }), true, limited.clone()),
        ];

        let mut answers = Vec::new();
        for (seeded, body, _, _) in &rows {
            let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
            seed_voice(&harness, channel.id(), (*seeded).clone()).await;
            set_channel_node(channel.id(), "test-node-with-no-sfu")
                .await
                .expect("the node key");
            let answer = patched(&harness, &session, channel.id(), body.clone()).await;
            delete_channel_node(channel.id()).await.expect("cleanup");
            answers.push((answer, stored_voice(&harness, channel.id()).await));
        }

        for ((_, body, ok, want), ((status, reply), stored)) in rows.iter().zip(answers) {
            if *ok {
                assert_eq!(status, Status::Ok, "{body}: {reply}");
            } else {
                assert_eq!(status, Status::BadRequest, "{body}: {reply}");
                assert_eq!(reply, json!({ "type": "UnknownNode" }), "{body}");
            }
            assert_eq!(stored, Some(want.clone()), "{body}: the edit is stored");
        }
    }

    #[test]
    fn a_stale_voice_write_is_refused_and_any_write_returns_what_raced_it() {
        crate::util::test::rt()
            .block_on(a_stale_voice_write_is_refused_and_any_write_returns_what_raced_it_case())
    }

    /// F3 made deterministic one level below the route, on the model call
    /// the route makes: the channel is read, a concurrent edit stores
    /// Encrypted-only, then the read copy writes. A `voice` write from the
    /// read copy (a legacy limit body, and a removed `voice`) is refused
    /// with `VOICE_SETTINGS_CHANGED` and nothing is stored or announced; a
    /// write that names no voice settings lands and returns the channel as
    /// the concurrent edit left it, which is the "before" the route then
    /// hands the guest and call steps (code audit M2). Controls: the read
    /// copy's own voice passed as `Any` (the downgrade is stored); the
    /// returned pre-image ignored (the "before" still says Automatic).
    async fn a_stale_voice_write_is_refused_and_any_write_returns_what_raced_it_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        let limited = settings(Some(4), false, None, None);
        let locked = settings(Some(4), false, Some(VoiceE2eeMode::EncryptedOnly), None);
        seed_voice(&harness, channel.id(), limited.clone()).await;

        let read = harness
            .db
            .fetch_channel(channel.id())
            .await
            .expect("the read");
        seed_voice(&harness, channel.id(), locked.clone()).await;

        for (partial, remove) in [
            (
                revolt_database::PartialChannel {
                    voice: Some(settings(Some(6), false, None, None)),
                    ..Default::default()
                },
                vec![],
            ),
            (
                revolt_database::PartialChannel::default(),
                vec![revolt_database::FieldsChannel::Voice],
            ),
        ] {
            let mut stale = read.clone();
            let error = stale
                .update_if_voice(
                    &harness.db,
                    partial,
                    remove.clone(),
                    revolt_database::VoiceExpectation::Stored(read.stored_voice()),
                )
                .await
                .expect_err("a write over settings that changed");
            assert!(
                matches!(
                    &error.error_type,
                    revolt_result::ErrorType::FailedValidation { error }
                        if error == revolt_database::VOICE_SETTINGS_CHANGED
                ),
                "{:?}: {:?}",
                remove,
                error
            );
            assert_eq!(
                stored_voice(&harness, channel.id()).await,
                Some(locked.clone()),
                "{remove:?}"
            );
        }

        let mut stale = read.clone();
        let before = stale
            .update_if_voice(
                &harness.db,
                revolt_database::PartialChannel {
                    nsfw: Some(true),
                    ..Default::default()
                },
                vec![],
                revolt_database::VoiceExpectation::Any,
            )
            .await
            .expect("a write that names no voice settings");
        assert_eq!(before.stored_voice(), Some(&locked), "the pre-image");
        assert_eq!(stale.stored_voice(), Some(&locked), "self is what is stored");
        assert_eq!(stored_voice(&harness, channel.id()).await, Some(locked));
    }

    #[test]
    fn a_voice_body_beside_a_removed_voice_stores_the_body() {
        crate::util::test::rt().block_on(a_voice_body_beside_a_removed_voice_stores_the_body_case())
    }

    /// Code audit m2: `{voice: <legacy body>, remove: ["Voice"]}` is taken by
    /// the planner (the body is merged onto nothing) and stores the body, as
    /// `update` (remove, then set) always did. On MongoDB the removal must not
    /// reach the write beside the `$set` of `voice`: one update that sets and
    /// unsets one path is refused (a 500). Control: the `retain` in
    /// `Channel::update_if_voice` deleted (MongoDB answers 500).
    async fn a_voice_body_beside_a_removed_voice_stores_the_body_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        seed_voice(&harness, channel.id(), settings(Some(9), true, None, None)).await;

        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "max_users": 5 }, "remove": ["Voice"] }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{}", reply);
        assert_eq!(
            stored_voice(&harness, channel.id()).await,
            Some(settings(Some(5), false, None, None))
        );
    }

    /// A group, a forum and a thread take no mode, no guest setting, no
    /// `VoiceMaxUsers` and no `end_call` beside a `voice` body, feature on
    /// or off. A group still takes the old whole-settings body; a forum and
    /// a thread still ignore one. Control: the type refusal dropped.
    #[test]
    fn only_a_server_voice_channel_takes_the_new_voice_keys() {
        let group = decoded(json!({
            "channel_type": "Group", "_id": "G", "name": "group", "owner": "O",
            "recipients": [], "voice": { "max_users": 9, "disabled": true }
        }));
        let forum = decoded(json!({
            "channel_type": "Forum", "_id": "F", "server": "S", "name": "forum",
            "default_auto_archive_minutes": 4320
        }));
        let thread = decoded(json!({
            "channel_type": "Thread", "_id": "T", "server": "S", "parent_channel": "F",
            "name": "post", "creator": "U", "auto_archive_minutes": 1440
        }));

        for channel in [&group, &forum, &thread] {
            for enabled in [false, true] {
                for body in [
                    json!({ "voice": { "e2ee_mode": "Open" } }),
                    json!({ "voice": { "e2ee_mode": "Automatic" } }),
                    json!({ "voice": { "allow_guests": false } }),
                    json!({ "remove": ["VoiceMaxUsers"] }),
                    json!({ "voice": {}, "end_call": true }),
                ] {
                    let got = planned(channel, body.clone(), enabled);
                    assert!(
                        got.as_ref().is_err_and(|error| error.contains("InvalidOperation")),
                        "{} on {:?}: {:?}",
                        body,
                        channel,
                        got
                    );
                }

                assert_eq!(
                    planned(channel, json!({ "name": "renamed", "end_call": true }), enabled),
                    Ok(super::VoiceEdit::default()),
                    "{channel:?}"
                );
            }
        }

        for (voice, want) in [
            (json!({}), settings(None, false, None, None)),
            (json!({ "max_users": 4 }), settings(Some(4), false, None, None)),
            (json!({ "disabled": true }), settings(None, true, None, None)),
        ] {
            assert_eq!(
                planned(&group, json!({ "voice": voice }), false),
                Ok(super::VoiceEdit {
                    write: Some(want),
                    ..Default::default()
                }),
                "{voice}"
            );
            for channel in [&forum, &thread] {
                assert_eq!(
                    planned(channel, json!({ "voice": voice }), false),
                    Ok(super::VoiceEdit::default()),
                    "{voice} on {channel:?}"
                );
            }
        }
    }

    /// `voice_after_edit` answers for the settings the route stores: a body
    /// that names the mode or the guest setting keeps the stored switch,
    /// where a body from before the mode turns calling on. The rows of
    /// `voice_after_edit_cases` stay as they were. Control: the old rule
    /// (`!disabled.unwrap_or(false)`) for every body.
    #[test]
    fn voice_after_edit_reads_the_stored_result() {
        use super::voice_after_edit;

        let disabled = text_channel(
            false,
            false,
            None,
            Some(settings(Some(9), true, None, None)),
        );
        for (body, want) in [
            (json!({ "voice": {} }), true),
            (json!({ "voice": { "max_users": 5 } }), true),
            (json!({ "voice": { "e2ee_mode": "Automatic" } }), false),
            (json!({ "voice": { "allow_guests": false } }), false),
            (
                json!({ "voice": { "e2ee_mode": "Automatic", "disabled": false } }),
                true,
            ),
            (json!({ "remove": ["VoiceMaxUsers"] }), false),
            (json!({ "remove": ["VoiceMaxUsers"], "voice": {} }), false),
            // Refused by the merge, so not a voice channel by this answer.
            (
                json!({ "voice": { "e2ee_mode": "EncryptedOnly", "allow_guests": true } }),
                false,
            ),
        ] {
            assert_eq!(
                voice_after_edit(&disabled, &edit_body(body.clone())),
                want,
                "{body}"
            );
        }

        let enabled_voice = text_channel(false, false, None, enabled());
        for (body, want) in [
            (json!({ "voice": { "e2ee_mode": "Automatic" } }), true),
            (
                json!({ "voice": { "e2ee_mode": "Automatic", "disabled": true } }),
                false,
            ),
            (json!({ "remove": ["VoiceMaxUsers"] }), true),
        ] {
            assert_eq!(
                voice_after_edit(&enabled_voice, &edit_body(body.clone())),
                want,
                "{body}"
            );
        }
    }

    /// The audit rows: the `voice` marker as before, then the mode and the
    /// guest setting with old and new, each only when it really differs.
    /// Controls: the rows pushed whenever `voice` changed (the limit row
    /// goes red); the mode read as its stored option (text to voice gains a
    /// spurious row in `channel_update_changes_cases`).
    #[test]
    fn a_mode_or_guest_change_gets_its_own_audit_rows() {
        use super::channel_update_changes;
        use revolt_database::{AuditLogChange, AuditValue};
        use revolt_database::VoiceE2eeMode::{EncryptedOnly, Open};

        let at = |voice: Option<VoiceInformation>| text_channel(false, false, None, voice);
        let marker = || AuditLogChange::new("voice", None, Some(AuditValue::Bool(true)));
        let mode = |old: &str, new: &str| {
            AuditLogChange::new(
                "voice.e2ee_mode",
                Some(AuditValue::String(old.to_string())),
                Some(AuditValue::String(new.to_string())),
            )
        };
        let guests = |old: bool, new: bool| {
            AuditLogChange::new(
                "voice.allow_guests",
                Some(AuditValue::Bool(old)),
                Some(AuditValue::Bool(new)),
            )
        };

        let plain = settings(Some(9), false, None, None);
        let locked = settings(Some(9), false, Some(EncryptedOnly), None);
        let open = settings(Some(9), false, Some(Open), Some(true));

        assert_eq!(
            channel_update_changes(&at(Some(plain.clone())), &at(Some(locked.clone()))),
            vec![marker(), mode("Automatic", "EncryptedOnly")]
        );
        assert_eq!(
            channel_update_changes(&at(Some(locked.clone())), &at(Some(open.clone()))),
            vec![marker(), mode("EncryptedOnly", "Open"), guests(false, true)]
        );
        assert_eq!(
            channel_update_changes(&at(None), &at(Some(open.clone()))),
            vec![marker(), mode("Automatic", "Open"), guests(false, true)]
        );
        // `voice` removed: the mode and the guests go with it.
        assert_eq!(
            channel_update_changes(&at(Some(open.clone())), &at(None)),
            vec![marker(), mode("Open", "Automatic"), guests(true, false)]
        );
        // Only the limit: the marker alone, as before.
        assert_eq!(
            channel_update_changes(
                &at(Some(locked.clone())),
                &at(Some(settings(None, true, Some(EncryptedOnly), None)))
            ),
            vec![marker()]
        );
        assert_eq!(
            channel_update_changes(&at(Some(open.clone())), &at(Some(open))),
            vec![]
        );
    }

    /// The notice is for an edit that made calls less protected, and for no
    /// other. Control: the notice built whenever the mode changed (the
    /// Automatic to EncryptedOnly row gets one).
    #[test]
    fn the_notice_is_only_for_a_weakening() {
        use super::weakening_notice;
        use revolt_database::VoiceE2eeMode::{EncryptedOnly, Open, Unknown};

        let plain = settings(None, false, None, None);
        let locked = settings(None, false, Some(EncryptedOnly), None);
        let unknown = settings(None, false, Some(Unknown), None);
        let open = settings(None, false, Some(Open), None);
        let open_guests = settings(None, false, Some(Open), Some(true));
        let relimited = settings(Some(4), true, Some(EncryptedOnly), None);

        for (before, after, want) in [
            (Some(&plain), Some(&open), Some("no longer end-to-end encrypted")),
            (Some(&locked), Some(&open), Some("no longer end-to-end encrypted")),
            (None, Some(&open), Some("no longer end-to-end encrypted")),
            (Some(&locked), Some(&plain), Some("no longer require encryption")),
            (Some(&unknown), Some(&plain), Some("no longer require encryption")),
            (Some(&open), Some(&open_guests), Some("Guests can now join")),
            (Some(&plain), Some(&locked), None),
            (Some(&open), Some(&locked), None),
            (Some(&open), Some(&plain), None),
            (Some(&open_guests), Some(&open), None),
            (Some(&locked), None, None),
            (Some(&plain), Some(&plain), None),
            (Some(&locked), Some(&relimited), None),
        ] {
            let notice = weakening_notice(before, after);
            match want {
                Some(text) => assert!(
                    notice.as_deref().is_some_and(|notice| notice.contains(text)),
                    "{:?} to {:?}: {:?}",
                    before,
                    after,
                    notice
                ),
                None => assert_eq!(notice, None, "{before:?} to {after:?}"),
            }
        }

        // To Open with guests in one edit says both.
        let both = weakening_notice(Some(&plain), Some(&open_guests)).expect("a notice");
        assert!(
            both.contains("no longer end-to-end encrypted") && both.contains("Guests can now join"),
            "{}",
            both
        );
    }

    /// The voice settings, a channel update and its `clear` list as every
    /// build before the mode knew them.
    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct VoiceBefore {
        max_users: Option<usize>,
        #[serde(default)]
        disabled: bool,
    }

    #[derive(serde::Deserialize, Debug)]
    struct PartialBefore {
        voice: Option<VoiceBefore>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    enum FieldsBefore {
        Description,
        Icon,
        DefaultPermissions,
        Voice,
        Tags,
    }

    #[derive(serde::Deserialize, Debug)]
    #[serde(tag = "type")]
    enum EventBefore {
        ChannelUpdate {
            id: String,
            data: PartialBefore,
            #[serde(default)]
            clear: Vec<FieldsBefore>,
        },
    }

    /// A service or app from before the mode reads a channel update that
    /// carries the new keys: it sees the limit and the switch and ignores
    /// the rest. What it could NOT read is a `clear` value it does not
    /// know, which is why `VoiceMaxUsers` never goes into one. As JSON, the
    /// encoding this crate can produce; the keys and names are the same in
    /// the other encodings.
    #[test]
    fn a_build_from_before_the_mode_reads_an_update_that_carries_it() {
        let event: EventV1 = serde_json::from_value(json!({
            "type": "ChannelUpdate",
            "id": "C",
            "data": { "voice": {
                "max_users": 5, "disabled": true, "e2ee_mode": "Open", "allow_guests": true
            } },
            "clear": ["Icon"]
        }))
        .expect("the event");
        let wire = serde_json::to_string(&event).expect("encoded");
        assert!(
            wire.contains(r#""e2ee_mode":"Open""#) && wire.contains(r#""allow_guests":true"#),
            "the event carries the new keys: {}",
            wire
        );

        let EventBefore::ChannelUpdate { id, data, clear } =
            serde_json::from_str(&wire).expect("an older build reads it");
        assert_eq!(id, "C");
        assert_eq!(
            data.voice,
            Some(VoiceBefore {
                max_users: Some(5),
                disabled: true,
            })
        );
        assert_eq!(clear, vec![FieldsBefore::Icon]);

        // Every other old `clear` value still reads.
        for (name, field) in [
            ("Description", FieldsBefore::Description),
            ("DefaultPermissions", FieldsBefore::DefaultPermissions),
            ("Voice", FieldsBefore::Voice),
            ("Tags", FieldsBefore::Tags),
        ] {
            let EventBefore::ChannelUpdate { clear, .. } =
                serde_json::from_str(&wire.replace("\"Icon\"", &format!("\"{}\"", name)))
                    .expect("an older build reads it");
            assert_eq!(clear, vec![field]);
        }

        // Control: the one thing it cannot read.
        let unreadable = wire.replace("\"Icon\"", "\"VoiceMaxUsers\"");
        assert!(serde_json::from_str::<EventBefore>(&unreadable).is_err());
    }

    async fn seed_voice(harness: &TestHarness, id: &str, voice: VoiceInformation) {
        harness
            .db
            .update_channel(
                id,
                &revolt_database::PartialChannel {
                    voice: Some(voice),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("seed the voice settings");
    }

    async fn stored_voice(harness: &TestHarness, id: &str) -> Option<VoiceInformation> {
        stored_voice_channel(harness, id).await.3
    }

    /// PATCH, answered as the status and the JSON body.
    async fn patched(
        harness: &TestHarness,
        session: &revolt_database::Session,
        channel_id: &str,
        body: serde_json::Value,
    ) -> (Status, serde_json::Value) {
        let response = patch(harness, session, channel_id, body).await;
        let status = response.status();
        let text = response.into_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        )
    }

    /// The `voice` subdocument exactly as MongoDB holds it. `None` on the
    /// reference driver, which keeps values and no documents.
    async fn raw_voice(
        harness: &TestHarness,
        id: &str,
    ) -> Option<revolt_database::mongodb::bson::Document> {
        use revolt_database::mongodb::bson::{doc, Document};

        let revolt_database::Database::MongoDb(mongo) = &harness.db else {
            return None;
        };
        let channel = mongo
            .col::<Document>("channels")
            .find_one(doc! { "_id": id })
            .await
            .expect("the raw read")
            .expect("the channel document");
        Some(
            channel
                .get_document("voice")
                .expect("a voice subdocument")
                .clone(),
        )
    }

    /// No `e2ee_mode` and no `allow_guests` in what is stored: the value
    /// read back, and on MongoDB the document itself.
    async fn assert_no_mode_stored(harness: &TestHarness, id: &str) {
        let voice = stored_voice(harness, id).await.expect("voice settings");
        assert_eq!(voice.e2ee_mode, None, "{:?}", voice);
        assert_eq!(voice.allow_guests, None, "{:?}", voice);
        if let Some(raw) = raw_voice(harness, id).await {
            assert!(!raw.contains_key("e2ee_mode"), "{:?}", raw);
            assert!(!raw.contains_key("allow_guests"), "{:?}", raw);
        }
    }

    /// An open call group in the channel, which is one of the things that
    /// make its call live. Written straight to the database, so it is the
    /// same on both drivers and needs no media server.
    async fn open_call_group(harness: &TestHarness, channel_id: &str, user_id: &str) {
        let creator = revolt_database::MlsMemberDevice {
            user_id: user_id.to_string(),
            device_id: "aa".repeat(16),
        };
        let outcome = harness
            .db
            .create_mls_group(
                &revolt_database::MlsGroup {
                    id: format!("{:064x}", ulid::Ulid::new().0),
                    channel_id: channel_id.to_string(),
                    open: true,
                    created_by: creator.clone(),
                    created_at: iso8601_timestamp::Timestamp::now_utc(),
                    current_epoch: 1,
                    members: vec![creator],
                    closed_at: None,
                    superseded_by: None,
                    kind: revolt_database::MlsGroupKind::Call,
                    generation: None,
                    seat_list_ad_sha256: None,
                    pending_removals: vec![],
                    member_added: vec![],
                    pending_device_removals: vec![],
                    signer_lost: None,
                    rejoin_readd: vec![],
                    history_visible_at_create: None,
                },
                None,
            )
            .await
            .expect("the call group");
        assert!(matches!(
            outcome,
            revolt_database::MlsGroupCreateOutcome::Created
        ));
    }

    async fn call_group_is_open(harness: &TestHarness, channel_id: &str) -> bool {
        harness
            .db
            .fetch_open_mls_group_for_channel(channel_id, revolt_database::MlsGroupKind::Call)
            .await
            .expect("the group read")
            .is_some()
    }

    #[test]
    fn shipped_app_bodies_through_the_route_keep_the_mode() {
        crate::util::test::rt().block_on(shipped_app_bodies_through_the_route_keep_the_mode_case())
    }

    /// The three shipped-app bodies through the route, on voice settings
    /// with no mode, with EncryptedOnly and with Open and guests: the limit
    /// and the switch are replaced whole as before, the mode and the guest
    /// setting survive in the database and in the reply, and a channel with
    /// no mode stores and answers no new key. Control: the route writing
    /// the request's `voice` as it came (the mode is wiped).
    async fn shipped_app_bodies_through_the_route_keep_the_mode_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        for (mode, guests) in [
            (None, None),
            (Some(VoiceE2eeMode::EncryptedOnly), None),
            (Some(VoiceE2eeMode::Open), Some(true)),
        ] {
            for (voice, max_users, disabled) in [
                (json!({}), None, false),
                (json!({ "disabled": true }), None, true),
                (json!({ "max_users": 5 }), Some(5), false),
            ] {
                let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
                seed_voice(&harness, channel.id(), settings(Some(9), true, mode, guests)).await;

                let (status, reply) =
                    patched(&harness, &session, channel.id(), json!({ "voice": voice })).await;
                assert_eq!(status, Status::Ok, "{voice} over {mode:?}: {reply}");

                let want = settings(max_users, disabled, mode, guests);
                assert_eq!(
                    stored_voice(&harness, channel.id()).await,
                    Some(want.clone()),
                    "{voice} over {mode:?}"
                );
                assert_eq!(
                    reply["voice"],
                    serde_json::to_value(&want).expect("voice settings"),
                    "{voice} over {mode:?}"
                );
                if mode.is_none() {
                    assert_no_mode_stored(&harness, channel.id()).await;
                    assert!(reply["voice"].get("e2ee_mode").is_none(), "{}", reply);
                    assert!(reply["voice"].get("allow_guests").is_none(), "{}", reply);
                }
            }
        }
    }

    #[test]
    fn a_body_with_a_new_key_keeps_the_limit_and_the_switch() {
        crate::util::test::rt()
            .block_on(a_body_with_a_new_key_keeps_the_limit_and_the_switch_case())
    }

    /// A body that names the mode or the guest setting is merged: the limit
    /// and the switch it leaves out stay, where the same edit without the
    /// new key would wipe the limit and turn calling on. Control: every
    /// body treated as a whole replace.
    async fn a_body_with_a_new_key_keeps_the_limit_and_the_switch_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let locked = settings(Some(9), true, Some(VoiceE2eeMode::EncryptedOnly), None);

        for (voice, want) in [
            (json!({ "allow_guests": false }), locked.clone()),
            (
                json!({ "allow_guests": false, "max_users": 3 }),
                settings(Some(3), true, Some(VoiceE2eeMode::EncryptedOnly), None),
            ),
            (
                json!({ "e2ee_mode": "EncryptedOnly", "disabled": false }),
                settings(Some(9), false, Some(VoiceE2eeMode::EncryptedOnly), None),
            ),
            (
                json!({ "e2ee_mode": "Automatic" }),
                settings(Some(9), true, None, None),
            ),
        ] {
            let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
            seed_voice(&harness, channel.id(), locked.clone()).await;

            let (status, reply) =
                patched(&harness, &session, channel.id(), json!({ "voice": voice })).await;
            assert_eq!(status, Status::Ok, "{voice}: {reply}");
            assert_eq!(
                stored_voice(&harness, channel.id()).await,
                Some(want.clone()),
                "{voice}"
            );
            assert_eq!(
                reply["voice"],
                serde_json::to_value(&want).expect("voice settings"),
                "{voice}"
            );
        }
    }

    #[test]
    fn the_user_limit_is_cleared_through_remove() {
        crate::util::test::rt().block_on(the_user_limit_is_cleared_through_remove_case())
    }

    /// `remove: ["VoiceMaxUsers"]` clears the limit and keeps the switch,
    /// the mode and the rest. The update announces the whole `voice` and
    /// its `clear` list does not carry the new name, so a build from before
    /// it reads the event. Refused: beside a body `max_users`, beside a
    /// removed `Voice`, on a channel with no voice settings, on a forum,
    /// and on a thread sent by its creator, who has no ManageChannel.
    /// Controls: the filter on the model's `remove` dropped (the edit
    /// answers `InvalidOperation`); the type refusal dropped (the thread
    /// and forum rows go through).
    async fn the_user_limit_is_cleared_through_remove_case() {
        let fx = forum_fixture().await;
        let mut harness = fx.harness;
        let session = fx.owner_session;
        let server_id = fx.server.id.clone();
        let locked = settings(Some(9), true, Some(VoiceE2eeMode::EncryptedOnly), None);

        let channel = new_listed_voice_channel(&harness, &server_id, "Lounge").await;
        seed_voice(&harness, channel.id(), locked.clone()).await;

        for body in [
            json!({ "remove": ["VoiceMaxUsers"], "voice": { "max_users": 4 } }),
            json!({ "remove": ["Voice", "VoiceMaxUsers"] }),
        ] {
            let response = patch(&harness, &session, channel.id(), body.clone()).await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;
            assert_eq!(
                stored_voice(&harness, channel.id()).await,
                Some(locked.clone()),
                "{body} must write nothing"
            );
        }

        let plain = harness.new_channel(&fx.server).await;
        for (id, session) in [
            (plain.id(), &session),
            (fx.forum.id(), &session),
            (fx.post.id(), &session),
            (fx.post.id(), &fx.creator_session),
        ] {
            let clear_limit = json!({ "remove": ["VoiceMaxUsers"] });
            let response = patch(&harness, session, id, clear_limit).await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;
        }
        assert_eq!(stored_voice(&harness, plain.id()).await, None);

        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "remove": ["VoiceMaxUsers"] }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        let want = settings(None, true, Some(VoiceE2eeMode::EncryptedOnly), None);
        assert_eq!(stored_voice(&harness, channel.id()).await, Some(want.clone()));
        assert_eq!(
            reply["voice"],
            serde_json::to_value(&want).expect("voice settings")
        );
        if let Some(raw) = raw_voice(&harness, channel.id()).await {
            assert!(!raw.contains_key("max_users"), "{:?}", raw);
            assert_eq!(raw.get_str("e2ee_mode").ok(), Some("EncryptedOnly"), "{:?}", raw);
        }

        let channel_id = channel.id().to_string();
        let event = harness
            .wait_for_event(&server_id, |event| {
                matches!(
                    event,
                    EventV1::ChannelUpdate { id, data, .. }
                        if id == &channel_id && data.voice.is_some()
                )
            })
            .await;
        let EventV1::ChannelUpdate { data, clear, .. } = &event else {
            unreachable!()
        };
        assert!(clear.is_empty(), "{:?}", clear);
        assert_eq!(
            data.voice.clone().map(VoiceInformation::from),
            Some(want),
            "the update carries the whole `voice`"
        );

        let wire = serde_json::to_string(&event).expect("encoded");
        assert!(!wire.contains("VoiceMaxUsers"), "{}", wire);
        let EventBefore::ChannelUpdate { id, data, clear } =
            serde_json::from_str(&wire).expect("an older build reads the real event");
        assert_eq!(id, channel_id);
        assert_eq!(
            data.voice,
            Some(VoiceBefore {
                max_users: None,
                disabled: true,
            })
        );
        assert_eq!(clear, vec![]);
    }

    #[test]
    fn guests_need_open_and_leave_with_it() {
        crate::util::test::rt().block_on(guests_need_open_and_leave_with_it_case())
    }

    /// `allow_guests: true` on a channel whose mode is not Open is refused
    /// and writes nothing. Leaving Open drops the guest setting, and the
    /// server's guest voice channel is cleared when it is that channel.
    /// Sending the same edit again clears a pointer that is (again) set:
    /// the follow-up goes by what was asked and what is stored, not by what
    /// changed. Controls: the guest setting kept across the mode; the
    /// follow-up run only when the mode changed (the second send leaves the
    /// pointer).
    async fn guests_need_open_and_leave_with_it_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        for stored in [
            settings(None, false, None, None),
            settings(None, false, Some(VoiceE2eeMode::EncryptedOnly), None),
        ] {
            let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
            seed_voice(&harness, channel.id(), stored.clone()).await;
            let response = patch(
                &harness,
                &session,
                channel.id(),
                json!({ "voice": { "allow_guests": true } }),
            )
            .await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;
            assert_eq!(stored_voice(&harness, channel.id()).await, Some(stored));
        }

        let lobby = new_listed_voice_channel(&harness, &server.id, "Lobby").await;
        seed_voice(
            &harness,
            lobby.id(),
            settings(Some(9), false, Some(VoiceE2eeMode::Open), Some(true)),
        )
        .await;
        point_guests_at(&harness, &server.id, lobby.id()).await;

        // An edit that keeps the channel open to guests keeps the pointer.
        let (status, reply) = patched(
            &harness,
            &session,
            lobby.id(),
            json!({ "voice": { "allow_guests": true, "max_users": 12 } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            guest_voice_channel(&harness, &server.id).await.as_deref(),
            Some(lobby.id())
        );

        let leave = json!({ "voice": { "e2ee_mode": "Automatic" } });
        for attempt in ["first", "again"] {
            let (status, reply) = patched(&harness, &session, lobby.id(), leave.clone()).await;
            assert_eq!(status, Status::Ok, "{attempt}: {reply}");
            assert_eq!(
                stored_voice(&harness, lobby.id()).await,
                Some(settings(Some(12), false, None, None)),
                "{attempt}"
            );
            assert_no_mode_stored(&harness, lobby.id()).await;
            assert_eq!(
                guest_voice_channel(&harness, &server.id).await,
                None,
                "{attempt}: the guest voice channel is cleared"
            );

            // As a failed first run would have left it.
            point_guests_at(&harness, &server.id, lobby.id()).await;
        }

        // Guests turned off while the mode stays Open clears it too.
        let hall = new_listed_voice_channel(&harness, &server.id, "Hall").await;
        seed_voice(
            &harness,
            hall.id(),
            settings(None, false, Some(VoiceE2eeMode::Open), Some(true)),
        )
        .await;
        point_guests_at(&harness, &server.id, hall.id()).await;
        let (status, reply) = patched(
            &harness,
            &session,
            hall.id(),
            json!({ "voice": { "allow_guests": false } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            stored_voice(&harness, hall.id()).await,
            Some(settings(None, false, Some(VoiceE2eeMode::Open), None))
        );
        assert_eq!(guest_voice_channel(&harness, &server.id).await, None);
    }

    #[test]
    fn the_new_voice_keys_still_need_manage_channel() {
        crate::util::test::rt().block_on(the_new_voice_keys_still_need_manage_channel_case())
    }

    /// A member without ManageChannel is refused every new key with the
    /// same `MissingPermission` as any other edit, before any voice rule
    /// answers, and nothing is written or ended. Control: the voice check
    /// moved above the permission check (the refusals turn into the voice
    /// rules' own answers).
    async fn the_new_voice_keys_still_need_manage_channel_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &member).await;

        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        let locked = settings(Some(9), false, Some(VoiceE2eeMode::EncryptedOnly), None);
        seed_voice(&harness, channel.id(), locked.clone()).await;
        open_call_group(&harness, channel.id(), &owner.id).await;

        for body in [
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
            json!({ "voice": { "e2ee_mode": "Automatic" }, "end_call": true }),
            json!({ "voice": { "e2ee_mode": "Open" } }),
            json!({ "voice": { "allow_guests": true } }),
            json!({ "voice": { "allow_guests": false } }),
            json!({ "remove": ["VoiceMaxUsers"] }),
            json!({ "remove": ["Voice"], "end_call": true }),
        ] {
            let response = patch(&harness, &member_session, channel.id(), body.clone()).await;
            assert_eq!(response.status(), Status::Forbidden, "{body}");
            let text = response.into_string().await.unwrap_or_default();
            assert!(text.contains("MissingPermission"), "{}: {}", body, text);
            assert_eq!(
                stored_voice(&harness, channel.id()).await,
                Some(locked.clone()),
                "{body} must write nothing"
            );
            assert!(
                call_group_is_open(&harness, channel.id()).await,
                "{} must end nothing",
                body
            );
        }
    }

    /// The edit is refused because the mode feature is off.
    async fn assert_refused_while_off(
        harness: &TestHarness,
        session: &revolt_database::Session,
        channel_id: &str,
        body: serde_json::Value,
    ) {
        let (status, reply) = patched(harness, session, channel_id, body.clone()).await;
        assert_eq!(status, Status::BadRequest, "{body}: {reply}");
        assert_eq!(reply["type"], "FeatureDisabled", "{body}: {reply}");
        assert_eq!(reply["feature"], "voice_e2ee_mode", "{body}: {reply}");
    }

    #[test]
    fn with_the_feature_off_a_mode_can_only_be_cleared() {
        crate::util::test::rt().block_on(with_the_feature_off_a_mode_can_only_be_cleared_case())
    }

    /// The feature off, as shipped, and a channel that stores EncryptedOnly:
    /// Open is refused with `FeatureDisabled` and writes nothing; clearing
    /// the mode (`e2ee_mode: "Automatic"`) goes through, and then the
    /// database holds no `e2ee_mode` key and the reply and the update carry
    /// `voice` without one. After that, Open and EncryptedOnly are refused
    /// again. Controls: the feature check dropped; Automatic stored or
    /// announced as a word.
    async fn with_the_feature_off_a_mode_can_only_be_cleared_case() {
        let mut harness = TestHarness::new().await;
        assert!(
            !revolt_config::config().await.features.voice_e2ee_mode.enabled,
            "this test is about the feature being off"
        );
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        let locked = settings(Some(9), false, Some(VoiceE2eeMode::EncryptedOnly), None);
        seed_voice(&harness, channel.id(), locked.clone()).await;

        for body in [
            json!({ "voice": { "e2ee_mode": "Open" } }),
            json!({ "voice": { "e2ee_mode": "Open", "allow_guests": true } }),
        ] {
            assert_refused_while_off(&harness, &session, channel.id(), body).await;
        }
        assert_eq!(
            stored_voice(&harness, channel.id()).await,
            Some(locked.clone())
        );

        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            stored_voice(&harness, channel.id()).await,
            Some(settings(Some(9), false, None, None))
        );
        assert_no_mode_stored(&harness, channel.id()).await;
        assert_eq!(reply["voice"], json!({ "max_users": 9 }), "{reply}");

        for body in [
            json!({ "voice": { "e2ee_mode": "Open" } }),
            json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
        ] {
            assert_refused_while_off(&harness, &session, channel.id(), body).await;
        }
        assert_no_mode_stored(&harness, channel.id()).await;

        let channel_id = channel.id().to_string();
        let event = harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ChannelUpdate { id, data, .. }
                        if id == &channel_id && data.voice.is_some()
                )
            })
            .await;
        let wire = serde_json::to_value(&event).expect("encoded");
        assert_eq!(wire["data"]["voice"], json!({ "max_users": 9 }), "{wire}");
        assert_eq!(wire["clear"], json!([]), "{wire}");
        harness.assert_no_buffered_event(&server.id, |event| {
            matches!(
                event,
                EventV1::ChannelUpdate { id, data, .. }
                    if id == &channel_id
                        && data.voice.as_ref().is_some_and(|voice| voice.e2ee_mode.is_some())
            )
        });
    }

    /// `e2ee_mode: "Automatic"` on a channel that stores no mode changes
    /// nothing and is not refused, even with a call live: no `end_call` is
    /// asked for, the call is left alone, the stored settings are the same,
    /// no key is added and nothing is recorded. Nothing is written or
    /// announced either: alone it publishes no update of the channel, and
    /// beside a description only the description is stored and announced
    /// (m2). Control: the voice settings written back as they are (an
    /// update carrying `voice` is buffered).
    async fn automatic_over_no_mode_changes_nothing(harness: &mut TestHarness) {
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(harness, &server.id, "Lounge").await;
        let stored = settings(Some(5), false, None, None);
        seed_voice(harness, channel.id(), stored.clone()).await;
        open_call_group(harness, channel.id(), &owner.id).await;

        let (status, reply) = patched(
            harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(reply["voice"], json!({ "max_users": 5 }), "{reply}");
        assert_eq!(stored_voice(harness, channel.id()).await, Some(stored.clone()));
        assert_no_mode_stored(harness, channel.id()).await;
        assert!(
            call_group_is_open(harness, channel.id()).await,
            "the call is left alone"
        );
        assert_eq!(
            channel_updates(harness, &server.id, channel.id()).await,
            vec![]
        );

        // Beside a description. Its update is the marker: every event
        // published before it is buffered once it is seen.
        let (status, reply) = patched(
            harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "Automatic" }, "description": "about" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(stored_voice(harness, channel.id()).await, Some(stored));
        assert!(
            call_group_is_open(harness, channel.id()).await,
            "the call is left alone"
        );

        let channel_id = channel.id().to_string();
        let marker = harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ChannelUpdate { id, data, .. }
                        if id == &channel_id && data.description.as_deref() == Some("about")
                )
            })
            .await;
        let EventV1::ChannelUpdate { data, clear, .. } = &marker else {
            unreachable!()
        };
        assert!(data.voice.is_none(), "{:?}", marker);
        assert!(clear.is_empty(), "{:?}", marker);
        harness.assert_no_buffered_event(&server.id, |event| {
            matches!(
                event,
                EventV1::ChannelUpdate { id, data, .. }
                    if id == &channel_id && data.description.as_deref() != Some("about")
            )
        });
    }

    #[test]
    fn automatic_over_no_mode_changes_nothing_with_the_feature_off() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            assert!(!revolt_config::config().await.features.voice_e2ee_mode.enabled);
            automatic_over_no_mode_changes_nothing(&mut harness).await;
        })
    }

    /// The config is overwritten: for nextest.
    #[test]
    fn automatic_over_no_mode_changes_nothing_with_the_feature_on() {
        crate::util::test::rt().block_on(async {
            crate::util::test::voice_mode_on().await;
            let mut harness = TestHarness::new().await;
            assert!(revolt_config::config().await.features.voice_e2ee_mode.enabled);
            automatic_over_no_mode_changes_nothing(&mut harness).await;
        })
    }

    #[test]
    fn a_shipped_app_voice_edit_asks_nothing_of_the_call() {
        crate::util::test::rt().block_on(a_shipped_app_voice_edit_asks_nothing_of_the_call_case())
    }

    /// R1/R2-M1. The feature off, as shipped, and an ordinary voice channel
    /// (no mode, no guests) whose call is pinned to a media server node the
    /// test config does not have, so any question to the media server fails
    /// (`UnknownNode`; the node name `remote_control.rs` uses). The bodies
    /// shipped apps send that keep calling on answer 200 and are stored:
    /// the edit asks nothing of the call. Control: the guest step run after
    /// every `voice` body (the rule before this fix); the listing then
    /// fails and the edit answers `UnknownNode` after it was stored.
    async fn a_shipped_app_voice_edit_asks_nothing_of_the_call_case() {
        use revolt_database::voice::{delete_channel_node, set_channel_node};

        let harness = TestHarness::new().await;
        assert!(!revolt_config::config().await.features.voice_e2ee_mode.enabled);
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        set_channel_node(channel.id(), "test-node-with-no-sfu")
            .await
            .expect("the node key");

        let mut answers = Vec::new();
        for (voice, want) in [
            (json!({ "max_users": 5 }), settings(Some(5), false, None, None)),
            (json!({}), settings(None, false, None, None)),
            (
                json!({ "max_users": 3, "disabled": false }),
                settings(Some(3), false, None, None),
            ),
        ] {
            let (status, reply) =
                patched(&harness, &session, channel.id(), json!({ "voice": voice })).await;
            let stored = stored_voice(&harness, channel.id()).await;
            answers.push((voice, status, reply, stored, want));
        }
        delete_channel_node(channel.id()).await.expect("cleanup");

        for (voice, status, reply, stored, want) in answers {
            assert_eq!(status, Status::Ok, "{voice}: {reply}");
            assert_eq!(stored, Some(want), "{voice}");
        }
    }

    /// F17 with the call pinned to a media server node the test config does
    /// not have, so the guest step this body still runs (F1) fails there.
    /// `voice: { e2ee_mode: "Automatic" }` on voice settings with no mode
    /// answers 200 all the same, stores nothing and publishes nothing; a
    /// later description is the marker. Control: the guest step's failure
    /// answered for this body too (400 `UnknownNode`).
    async fn automatic_over_no_mode_never_fails_on_the_call(harness: &mut TestHarness) {
        use revolt_database::voice::{delete_channel_node, set_channel_node};

        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(harness, &server.id, "Lounge").await;
        let stored = settings(Some(5), false, None, None);
        seed_voice(harness, channel.id(), stored.clone()).await;
        set_channel_node(channel.id(), "test-node-with-no-sfu")
            .await
            .expect("the node key");

        let (status, reply) = patched(
            harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
        )
        .await;
        let (marker, marker_reply) =
            patched(harness, &session, channel.id(), json!({ "description": "about" })).await;
        delete_channel_node(channel.id()).await.expect("cleanup");

        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(reply["voice"], json!({ "max_users": 5 }), "{reply}");
        assert_eq!(stored_voice(harness, channel.id()).await, Some(stored));
        assert_no_mode_stored(harness, channel.id()).await;
        assert_eq!(marker, Status::Ok, "{marker_reply}");

        let channel_id = channel.id().to_string();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ChannelUpdate { id, data, .. }
                        if id == &channel_id && data.description.as_deref() == Some("about")
                )
            })
            .await;
        harness.assert_no_buffered_event(&server.id, |event| {
            matches!(
                event,
                EventV1::ChannelUpdate { id, data, .. }
                    if id == &channel_id && data.description.as_deref() != Some("about")
            )
        });
    }

    #[test]
    fn automatic_over_no_mode_never_fails_on_the_call_with_the_feature_off() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            assert!(!revolt_config::config().await.features.voice_e2ee_mode.enabled);
            automatic_over_no_mode_never_fails_on_the_call(&mut harness).await;
        })
    }

    /// The config is overwritten: for nextest.
    #[test]
    fn automatic_over_no_mode_never_fails_on_the_call_with_the_feature_on() {
        crate::util::test::rt().block_on(async {
            crate::util::test::voice_mode_on().await;
            let mut harness = TestHarness::new().await;
            assert!(revolt_config::config().await.features.voice_e2ee_mode.enabled);
            automatic_over_no_mode_never_fails_on_the_call(&mut harness).await;
        })
    }

    /// R1/R2-M2. A channel that takes guest calls (Open, guests on) is the
    /// server's guest voice channel, with its owner seated in the call and,
    /// when `seat_a_guest`, a guest too. A rename keeps all of it, and
    /// another such channel going mature leaves the pointer alone. This one
    /// going mature (`nsfw: true`, no `voice` in the request) clears the
    /// pointer and removes the guest from the call; the owner keeps the
    /// seat. Control: the guest step run only for a request with a `voice`
    /// body (the rule before this fix: the pointer and the guest stay).
    async fn going_mature_takes_the_channel_from_guests(harness: &TestHarness, seat_a_guest: bool) {
        use revolt_database::voice::{
            create_voice_state, delete_channel_voice_state, get_voice_channel_members,
            UserVoiceChannel,
        };

        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let lobby = harness.new_guest_voice_channel(&server).await;
        let hall = harness.new_guest_voice_channel(&server).await;
        point_guests_at(harness, &server.id, lobby.id()).await;

        let call = UserVoiceChannel::from_channel(&lobby);
        let mut seated = vec![owner.id.clone()];
        if seat_a_guest {
            let (guest, _) = crate::util::test::new_guest(&harness.db, &server).await;
            seated.push(guest.id);
        }
        for id in &seated {
            create_voice_state(&call, id, iso8601_timestamp::Timestamp::now_utc())
                .await
                .expect("a seat");
        }

        let mut kept = Vec::new();
        for (id, body) in [
            (lobby.id(), json!({ "name": "Lobby" })),
            (hall.id(), json!({ "nsfw": true })),
        ] {
            let (status, reply) = patched(harness, &session, id, body.clone()).await;
            let pointer = guest_voice_channel(harness, &server.id).await;
            kept.push((body, status, reply, pointer));
        }
        let (status, reply) = patched(harness, &session, lobby.id(), json!({ "nsfw": true })).await;
        let pointer = guest_voice_channel(harness, &server.id).await;
        let roster = get_voice_channel_members(&call).await.expect("the roster");
        delete_channel_voice_state(&call, &seated)
            .await
            .expect("cleanup");

        for (body, status, reply, pointer) in kept {
            assert_eq!(status, Status::Ok, "{body}: {reply}");
            assert_eq!(pointer.as_deref(), Some(lobby.id()), "{body}");
        }
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(pointer, None, "a mature channel is no guest voice channel");
        assert_eq!(
            roster,
            Some(vec![owner.id.clone()]),
            "the owner keeps the seat and the guest is out"
        );
    }

    #[test]
    fn a_guest_channel_gone_mature_is_no_guest_voice_channel() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            going_mature_takes_the_channel_from_guests(&harness, false).await;
        })
    }

    /// The config is overwritten: for nextest.
    #[test]
    fn a_guest_channel_gone_mature_removes_its_seated_guests() {
        crate::util::test::rt().block_on(async {
            crate::util::test::guests_and_voice_mode_on().await;
            let harness = TestHarness::new().await;
            going_mature_takes_the_channel_from_guests(&harness, true).await;
        })
    }

    #[test]
    fn a_thread_creator_cannot_set_a_call_mode() {
        crate::util::test::rt().block_on(a_thread_creator_cannot_set_a_call_mode_case())
    }

    /// A forum post's creator reaches this route without ManageChannel. A
    /// call mode, a guest setting, or `end_call` beside a `voice` body, on
    /// the post is refused with `InvalidOperation` before anything is
    /// written: a name in the same body is not stored, and no update of the
    /// post is announced. The server owner gets the same refusal. Control:
    /// the type refusal in `plan_voice_edit` dropped (the thread arm
    /// ignores `voice`, so the edit answers 200 and the name lands).
    async fn a_thread_creator_cannot_set_a_call_mode_case() {
        let fx = forum_fixture().await;
        let mut harness = fx.harness;
        let server_id = fx.server.id.clone();
        let post_id = fx.post.id().to_string();
        let before = stored_channel_name(&harness, &post_id).await;

        for session in [&fx.creator_session, &fx.owner_session] {
            for body in [
                json!({ "voice": { "e2ee_mode": "Open" } }),
                json!({ "voice": { "e2ee_mode": "Open" }, "name": "renamed" }),
                json!({ "voice": { "e2ee_mode": "Automatic" }, "name": "renamed" }),
                json!({ "voice": { "allow_guests": true }, "name": "renamed" }),
                json!({ "voice": {}, "end_call": true, "name": "renamed" }),
            ] {
                let response = patch(&harness, session, &post_id, body.clone()).await;
                assert_error(response, Status::BadRequest, "InvalidOperation").await;
                assert_eq!(
                    stored_channel_name(&harness, &post_id).await,
                    before,
                    "{body} must write nothing"
                );
            }
        }

        // The creator's own rename is the marker: every event published
        // before it is buffered once it is seen.
        let response = patch(
            &harness,
            &fx.creator_session,
            &post_id,
            json!({ "name": "marker" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);
        harness
            .wait_for_event(&server_id, |event| {
                matches!(
                    event,
                    EventV1::ChannelUpdate { id, data, .. }
                        if id == &post_id && data.name.as_deref() == Some("marker")
                )
            })
            .await;
        harness.assert_no_buffered_event(&server_id, |event| {
            matches!(
                event,
                EventV1::ChannelUpdate { id, data, .. }
                    if id == &post_id && data.name.as_deref() != Some("marker")
            )
        });
    }

    #[test]
    fn a_mode_change_during_a_call_needs_end_call() {
        crate::util::test::rt().block_on(a_mode_change_during_a_call_needs_end_call_case())
    }

    /// A call is live (an open call group) in a channel that stores
    /// EncryptedOnly. Changing the mode, or removing `voice` and the mode
    /// with it, answers `VoiceCallActive` and writes nothing; `end_call`
    /// beside an edit that changes no mode ends nothing. With `end_call`
    /// the change is stored and the call is ended. The same body again,
    /// with a call live once more, ends that one too although the mode no
    /// longer changes: a run that stored the edit and failed to end the
    /// call is repaired by sending it again. Controls: the live check
    /// dropped; the call ended only when the mode changed.
    async fn a_mode_change_during_a_call_needs_end_call_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        let locked = settings(Some(9), false, Some(VoiceE2eeMode::EncryptedOnly), None);
        seed_voice(&harness, channel.id(), locked.clone()).await;
        open_call_group(&harness, channel.id(), &owner.id).await;

        for body in [
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
            json!({ "voice": { "e2ee_mode": "Automatic" }, "end_call": false }),
            json!({ "remove": ["Voice"] }),
        ] {
            let (status, reply) = patched(&harness, &session, channel.id(), body.clone()).await;
            assert_eq!(status, Status::BadRequest, "{body}: {reply}");
            assert_eq!(reply, json!({ "type": "VoiceCallActive" }), "{body}");
            assert_eq!(
                stored_voice(&harness, channel.id()).await,
                Some(locked.clone()),
                "{body} must write nothing"
            );
            assert!(call_group_is_open(&harness, channel.id()).await, "{}", body);
        }

        // No mode change: nothing is refused and nothing is ended.
        for body in [
            json!({ "name": "Hall", "end_call": true }),
            json!({ "voice": { "max_users": 4 }, "end_call": true }),
        ] {
            let (status, reply) = patched(&harness, &session, channel.id(), body.clone()).await;
            assert_eq!(status, Status::Ok, "{body}: {reply}");
            assert!(call_group_is_open(&harness, channel.id()).await, "{}", body);
        }

        let clear = json!({ "voice": { "e2ee_mode": "Automatic" }, "end_call": true });
        for attempt in ["first", "again"] {
            let (status, reply) = patched(&harness, &session, channel.id(), clear.clone()).await;
            assert_eq!(status, Status::Ok, "{attempt}: {reply}");
            assert_eq!(
                stored_voice(&harness, channel.id()).await,
                Some(settings(Some(4), false, None, None)),
                "{attempt}"
            );
            assert!(
                !call_group_is_open(&harness, channel.id()).await,
                "{}: the call is ended",
                attempt
            );

            // As a first run that failed to end the call would have left it.
            open_call_group(&harness, channel.id(), &owner.id).await;
        }

        // `voice` removed with `end_call`: stored, and the call ended.
        let other = new_listed_voice_channel(&harness, &server.id, "Other").await;
        seed_voice(&harness, other.id(), locked).await;
        open_call_group(&harness, other.id(), &owner.id).await;
        let (status, reply) = patched(
            &harness,
            &session,
            other.id(),
            json!({ "remove": ["Voice"], "end_call": true }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(stored_voice(&harness, other.id()).await, None);
        assert!(!call_group_is_open(&harness, other.id()).await);
    }

    #[test]
    fn a_call_that_went_live_before_the_write_is_ended_after_it() {
        crate::util::test::rt()
            .block_on(a_call_that_went_live_before_the_write_is_ended_after_it_case())
    }

    /// FA-M1 (c), staged at the follow-up, which runs once the edit is
    /// stored: a call went live after the check before the write (an open
    /// call group and a seat in the roster, written straight to the
    /// database and Redis, so no media server is asked). A mode change
    /// that did not ask for the end (a mode set, or `voice` removed with
    /// its mode) ends that call: the group is closed, the seat is gone, and
    /// the follow-up answers Ok. An edit that changes no mode leaves the call
    /// alone (a shipped-app limit body; a guests key that lets no guest in),
    /// except the stored mode named again: no media server node is recorded,
    /// so its connections cannot be listed, and a recorded roster then ends
    /// the call (`voice_call_runs_another_mode` fails closed).
    /// Controls: the recheck deleted (the first two rows keep the call);
    /// keyed on `names_guest_or_mode` (the guests row ends it); the
    /// no-node answer `false` (the third row keeps it).
    async fn a_call_that_went_live_before_the_write_is_ended_after_it_case() {
        use revolt_database::voice::{
            create_voice_state, delete_channel_voice_state, get_voice_channel_members,
            UserVoiceChannel, VoiceClient,
        };

        let harness = TestHarness::new().await;
        let voice_client = harness
            .client
            .rocket()
            .state::<VoiceClient>()
            .expect("`VoiceClient`");
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let locked = settings(None, false, Some(VoiceE2eeMode::EncryptedOnly), None);

        // (stored, body, the mode changes, the call is ended)
        for (stored, body, changes, ends) in [
            (
                None,
                json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
                true,
                true,
            ),
            (
                Some(locked.clone()),
                json!({ "remove": ["Voice"] }),
                true,
                true,
            ),
            (
                Some(locked.clone()),
                json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
                false,
                true,
            ),
            (
                Some(locked.clone()),
                json!({ "voice": { "max_users": 4 } }),
                false,
                false,
            ),
            (
                Some(locked.clone()),
                json!({ "voice": { "allow_guests": false } }),
                false,
                false,
            ),
        ] {
            let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
            if let Some(stored) = &stored {
                seed_voice(&harness, channel.id(), stored.clone()).await;
            }
            let before = harness
                .db
                .fetch_channel(channel.id())
                .await
                .expect("before");
            let edit = planned(&before, body.clone(), true).expect("the plan");
            assert!(!edit.ends_call, "{}", body);
            assert_eq!(edit.mode_changes, changes, "{}", body);

            // The channel as the route holds it after the write.
            let mut after = before.clone();
            if let revolt_database::Channel::TextChannel { voice, .. } = &mut after {
                if body.get("remove").is_some() {
                    *voice = None;
                } else if let Some(written) = &edit.write {
                    *voice = Some(written.clone());
                }
            }

            // The call that went live between the check and the write.
            let call = UserVoiceChannel::from_channel(&before);
            open_call_group(&harness, channel.id(), &owner.id).await;
            create_voice_state(&call, &owner.id, iso8601_timestamp::Timestamp::now_utc())
                .await
                .expect("a seat");

            let outcome = super::follow_up_voice_edit(
                &harness.db,
                voice_client,
                &harness.amqp,
                &owner,
                &before,
                &after,
                &edit,
            )
            .await;
            let group_open = call_group_is_open(&harness, channel.id()).await;
            let seated = get_voice_channel_members(&call)
                .await
                .expect("the roster")
                .unwrap_or_default()
                .contains(&owner.id);
            delete_channel_voice_state(&call, &[owner.id.clone()])
                .await
                .expect("cleanup");

            assert!(outcome.is_ok(), "{}: {:?}", body, outcome);
            assert_eq!(group_open, !ends, "{}: the call group", body);
            assert_eq!(seated, !ends, "{}: the seat", body);
        }
    }

    #[test]
    fn a_mode_change_with_no_call_live_is_stored() {
        crate::util::test::rt().block_on(a_mode_change_with_no_call_live_is_stored_case())
    }

    /// FA-M1 (c) through the route, the feature off as shipped. Nobody is
    /// seated, no call group is open and no media server node is recorded
    /// for the channel, so the check after the write finds no call without
    /// asking a media server. Clearing EncryptedOnly, and removing `voice`
    /// with its mode, without `end_call`, answer 200 and are stored. (A
    /// node key naming a node the config lacks cannot stand in for the
    /// media server here: the check before the write reads a media server
    /// that does not answer as a live call and refuses with
    /// `VoiceCallActive`.) Control: the recheck answering an error when it
    /// finds no call (both rows answer that error after the write).
    async fn a_mode_change_with_no_call_live_is_stored_case() {
        let harness = TestHarness::new().await;
        assert!(
            !revolt_config::config()
                .await
                .features
                .voice_e2ee_mode
                .enabled
        );
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let locked = settings(Some(9), false, Some(VoiceE2eeMode::EncryptedOnly), None);

        for (body, want) in [
            (
                json!({ "voice": { "e2ee_mode": "Automatic" } }),
                Some(settings(Some(9), false, None, None)),
            ),
            (json!({ "remove": ["Voice"] }), None),
        ] {
            let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
            seed_voice(&harness, channel.id(), locked.clone()).await;
            let (status, reply) = patched(&harness, &session, channel.id(), body.clone()).await;
            assert_eq!(status, Status::Ok, "{body}: {reply}");
            assert_eq!(stored_voice(&harness, channel.id()).await, want, "{}", body);
            assert!(
                !call_group_is_open(&harness, channel.id()).await,
                "{}",
                body
            );
        }
    }

    #[test]
    fn a_failed_guest_repair_does_not_fail_the_edit() {
        crate::util::test::rt().block_on(a_failed_guest_repair_does_not_fail_the_edit_case())
    }

    /// MINOR-1, the feature off as shipped. Both calls are pinned to a
    /// media server node the test config does not have, so the guest
    /// step's listing fails (`UnknownNode`), and nobody is in either
    /// roster. On a channel that took no guest calls, `remove: ["Voice"]`
    /// answers 200 and is stored, as before the guest step existed: the
    /// step is a repair and its failure is logged. On a channel that took
    /// guest calls (Open, guests on), turning guests off answers the
    /// failure with the edit stored; the same edit again answers 200, as
    /// the channel no longer took guest calls. Control: the failure
    /// answered whatever the channel took before (the first row answers
    /// 400 `UnknownNode`).
    async fn a_failed_guest_repair_does_not_fail_the_edit_case() {
        use revolt_database::voice::{delete_channel_node, set_channel_node};

        let harness = TestHarness::new().await;
        assert!(
            !revolt_config::config()
                .await
                .features
                .voice_e2ee_mode
                .enabled
        );
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let plain = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        let lobby = new_listed_voice_channel(&harness, &server.id, "Lobby").await;
        seed_voice(
            &harness,
            lobby.id(),
            settings(None, false, Some(VoiceE2eeMode::Open), Some(true)),
        )
        .await;
        for channel in [&plain, &lobby] {
            set_channel_node(channel.id(), "test-node-with-no-sfu")
                .await
                .expect("the node key");
        }

        let removed = patched(
            &harness,
            &session,
            plain.id(),
            json!({ "remove": ["Voice"] }),
        )
        .await;
        let guests_off = json!({ "voice": { "allow_guests": false } });
        let first = patched(&harness, &session, lobby.id(), guests_off.clone()).await;
        let stored_after_first = stored_voice(&harness, lobby.id()).await;
        let again = patched(&harness, &session, lobby.id(), guests_off).await;
        for channel in [&plain, &lobby] {
            delete_channel_node(channel.id()).await.expect("cleanup");
        }

        let (status, reply) = removed;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(stored_voice(&harness, plain.id()).await, None);

        let turned_off = Some(settings(None, false, Some(VoiceE2eeMode::Open), None));
        let (status, reply) = first;
        assert_eq!(status, Status::BadRequest, "{reply}");
        assert_eq!(reply, json!({ "type": "UnknownNode" }));
        assert_eq!(stored_after_first, turned_off, "the edit is stored");

        let (status, reply) = again;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(stored_voice(&harness, lobby.id()).await, turned_off);
    }

    /// Whether a voice edit that names no mode is refused on a channel
    /// whose stored mode this build does not know. One switch for the rows
    /// that follow from that rule.
    const A_MODELESS_EDIT_OVER_AN_UNKNOWN_MODE_IS_REFUSED: bool = true;

    /// Give the channel's stored voice settings a mode this build does not
    /// know. On MongoDB the word a newer build would have written goes into
    /// the raw document; the reference driver keeps values, so there it is
    /// `Unknown` from the start.
    async fn store_an_unknown_mode(harness: &TestHarness, id: &str) {
        match &harness.db {
            revolt_database::Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(id) {
                    Some(revolt_database::Channel::TextChannel {
                        voice: Some(voice), ..
                    }) => voice.e2ee_mode = Some(VoiceE2eeMode::Unknown),
                    other => panic!("expected a voice channel, got {:?}", other),
                }
            }
            revolt_database::Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": id },
                        doc! { "$set": { "voice.e2ee_mode": "SomethingNew" } },
                    )
                    .await
                    .expect("the raw write");
                assert_eq!(result.matched_count, 1);
            }
        }
    }

    /// The unknown mode is still stored as it was: `Unknown` when read, and
    /// on MongoDB the very word in the raw document.
    async fn assert_unknown_mode_untouched(harness: &TestHarness, id: &str, max_users: usize) {
        assert_eq!(
            stored_voice(harness, id).await,
            Some(settings(
                Some(max_users),
                false,
                Some(VoiceE2eeMode::Unknown),
                None
            ))
        );
        if let Some(raw) = raw_voice(harness, id).await {
            assert_eq!(raw.get_str("e2ee_mode").ok(), Some("SomethingNew"), "{:?}", raw);
        }
    }

    #[test]
    fn a_channel_with_a_mode_this_build_does_not_know() {
        crate::util::test::rt().block_on(a_channel_with_a_mode_this_build_does_not_know_case())
    }

    /// A channel whose stored voice settings carry a mode a newer build
    /// wrote. A rename and a description go through and never write
    /// `voice`: on MongoDB the raw document still holds the word, on the
    /// reference driver the stored value is unchanged, and the update
    /// announces no `voice`. Open and EncryptedOnly over it, the limit
    /// cleared, and (while the switch above says so) a shipped-app
    /// `voice: { max_users }` are refused with `FailedValidation` and its
    /// text, never a 500, and write nothing. Clearing the mode goes
    /// through with the feature off, and the key is gone. Controls: the
    /// route writing the loaded `voice` back on every edit (MongoDB then
    /// holds "Unknown"); the refusal mapped to `InvalidOperation`.
    async fn a_channel_with_a_mode_this_build_does_not_know_case() {
        let mut harness = TestHarness::new().await;
        assert!(!revolt_config::config().await.features.voice_e2ee_mode.enabled);
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        seed_voice(&harness, channel.id(), settings(Some(9), false, None, None)).await;
        store_an_unknown_mode(&harness, channel.id()).await;
        assert_unknown_mode_untouched(&harness, channel.id(), 9).await;

        for body in [
            json!({ "name": "Hall" }),
            json!({ "description": "about" }),
        ] {
            let (status, reply) = patched(&harness, &session, channel.id(), body.clone()).await;
            assert_eq!(status, Status::Ok, "{body}: {reply}");
            assert_unknown_mode_untouched(&harness, channel.id(), 9).await;
        }
        assert_eq!(stored_channel_name(&harness, channel.id()).await, "Hall");

        let channel_id = channel.id().to_string();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ChannelUpdate { id, data, .. }
                        if id == &channel_id && data.description.as_deref() == Some("about")
                )
            })
            .await;
        harness.assert_no_buffered_event(&server.id, |event| {
            matches!(
                event,
                EventV1::ChannelUpdate { id, data, .. }
                    if id == &channel_id && data.voice.is_some()
            )
        });

        let mut refused = vec![
            json!({ "voice": { "e2ee_mode": "Open" } }),
            json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
            json!({ "remove": ["VoiceMaxUsers"] }),
        ];
        let modeless = json!({ "voice": { "max_users": 5 } });
        if A_MODELESS_EDIT_OVER_AN_UNKNOWN_MODE_IS_REFUSED {
            refused.push(modeless.clone());
        }
        for body in refused {
            let (status, reply) = patched(&harness, &session, channel.id(), body.clone()).await;
            assert_eq!(status, Status::BadRequest, "{body}: {reply}");
            assert_eq!(reply["type"], "FailedValidation", "{body}: {reply}");
            assert_eq!(reply["error"], CLEAR_FIRST, "{body}: {reply}");
            assert_unknown_mode_untouched(&harness, channel.id(), 9).await;
        }
        if !A_MODELESS_EDIT_OVER_AN_UNKNOWN_MODE_IS_REFUSED {
            let (status, reply) = patched(&harness, &session, channel.id(), modeless).await;
            assert_eq!(status, Status::Ok, "{reply}");
            assert_unknown_mode_untouched(&harness, channel.id(), 5).await;
        }

        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_no_mode_stored(&harness, channel.id()).await;
        assert!(reply["voice"].get("e2ee_mode").is_none(), "{}", reply);
        assert_eq!(
            stored_voice(&harness, channel.id())
                .await
                .and_then(|voice| voice.max_users),
            Some(9),
            "clearing the mode keeps the rest"
        );
    }

    async fn stored_group_voice(harness: &TestHarness, id: &str) -> Option<VoiceInformation> {
        match harness.db.fetch_channel(id).await.expect("group") {
            revolt_database::Channel::Group { voice, .. } => voice,
            other => panic!("expected a group, got {:?}", other),
        }
    }

    #[test]
    fn a_group_takes_no_mode_and_keeps_its_voice_edit() {
        crate::util::test::rt().block_on(a_group_takes_no_mode_and_keeps_its_voice_edit_case())
    }

    /// A group refuses the mode, the guest setting and `VoiceMaxUsers`, and
    /// still takes the old whole-settings body. Control: the type refusal
    /// dropped (a group stores a mode).
    async fn a_group_takes_no_mode_and_keeps_its_voice_edit_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let group = revolt_database::Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "group".to_string(),
                ..Default::default()
            },
            owner.id.clone(),
        )
        .await
        .expect("group");
        let before = stored_group_voice(&harness, group.id()).await;

        for body in [
            json!({ "voice": { "e2ee_mode": "Open" } }),
            json!({ "voice": { "e2ee_mode": "Automatic" } }),
            json!({ "voice": { "allow_guests": false } }),
            json!({ "remove": ["VoiceMaxUsers"] }),
            json!({ "voice": { "max_users": 4 }, "end_call": true }),
        ] {
            let response = patch(&harness, &session, group.id(), body.clone()).await;
            assert_error(response, Status::BadRequest, "InvalidOperation").await;
            assert_eq!(
                stored_group_voice(&harness, group.id()).await,
                before,
                "{body} must write nothing"
            );
        }

        let (status, reply) = patched(
            &harness,
            &session,
            group.id(),
            json!({ "voice": { "max_users": 4, "disabled": true } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            stored_group_voice(&harness, group.id()).await,
            Some(settings(Some(4), true, None, None))
        );

        let (status, reply) = patched(&harness, &session, group.id(), json!({ "voice": {} })).await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            stored_group_voice(&harness, group.id()).await,
            Some(VoiceInformation::default())
        );
    }

    /// The config is overwritten: for nextest.
    #[test]
    fn with_the_feature_on_a_mode_is_set_recorded_and_announced() {
        crate::util::test::rt()
            .block_on(with_the_feature_on_a_mode_is_set_recorded_and_announced_case())
    }

    /// The feature on. EncryptedOnly is stored, answered and recorded with
    /// its own audit row, and posts no notice. The server's AFK channel
    /// refuses it, owner included. Open with guests is stored, recorded,
    /// and a notice is posted in the channel. With a call live, a mode
    /// change answers `VoiceCallActive`. Controls: the AFK check dropped;
    /// the notice posted on every mode change.
    async fn with_the_feature_on_a_mode_is_set_recorded_and_announced_case() {
        use revolt_database::{AuditLogChange, AuditValue};

        crate::util::test::voice_mode_on().await;
        let mut harness = TestHarness::new().await;
        assert!(revolt_config::config().await.features.voice_e2ee_mode.enabled);
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _) = harness.new_server(&owner).await;

        let channel = new_listed_voice_channel(&harness, &server.id, "Lounge").await;
        seed_voice(&harness, channel.id(), settings(Some(9), true, None, None)).await;
        let mode_row = |old: &str, new: &str| {
            AuditLogChange::new(
                "voice.e2ee_mode",
                Some(AuditValue::String(old.to_string())),
                Some(AuditValue::String(new.to_string())),
            )
        };
        let marker = || AuditLogChange::new("voice", None, Some(AuditValue::Bool(true)));

        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            reply["voice"],
            json!({ "max_users": 9, "disabled": true, "e2ee_mode": "EncryptedOnly" }),
            "{reply}"
        );
        assert_eq!(
            stored_voice(&harness, channel.id()).await,
            Some(settings(Some(9), true, Some(VoiceE2eeMode::EncryptedOnly), None))
        );
        let entries = channel_updates(&harness, &server.id, channel.id()).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        assert_eq!(
            entries[0].changes,
            vec![marker(), mode_row("Automatic", "EncryptedOnly")]
        );

        // Guests need Open, feature or not.
        let response = patch(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "allow_guests": true } }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;

        // The AFK channel never requires a device.
        let server_id = server.id.clone();
        let afk = new_listed_voice_channel(&harness, &server_id, "AFK").await;
        designate(&harness, &mut server, afk.id()).await;
        let response = patch(
            &harness,
            &session,
            afk.id(),
            json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
        )
        .await;
        assert_error(response, Status::BadRequest, "InvalidOperation").await;
        assert_eq!(
            stored_voice(&harness, afk.id()).await,
            Some(VoiceInformation::default())
        );
        assert_eq!(
            designated(&harness, &server_id).await.as_deref(),
            Some(afk.id())
        );

        // Open with guests: stored, recorded, and told to the channel.
        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "Open", "allow_guests": true } }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert_eq!(
            stored_voice(&harness, channel.id()).await,
            Some(settings(
                Some(9),
                true,
                Some(VoiceE2eeMode::Open),
                Some(true)
            ))
        );
        let entries = channel_updates(&harness, &server_id, channel.id()).await;
        assert_eq!(entries.len(), 2, "{:?}", entries);
        assert!(
            entries.iter().any(|entry| entry.changes
                == vec![
                    marker(),
                    mode_row("EncryptedOnly", "Open"),
                    AuditLogChange::new(
                        "voice.allow_guests",
                        Some(AuditValue::Bool(false)),
                        Some(AuditValue::Bool(true)),
                    ),
                ]),
            "{:?}",
            entries
        );

        let channel_id = channel.id().to_string();
        let is_notice = |event: &EventV1, text: &str| {
            matches!(
                event,
                EventV1::Message(message)
                    if message.channel == channel_id
                        && matches!(
                            &message.system,
                            Some(v0::SystemMessage::Text { content }) if content.contains(text)
                        )
            )
        };
        harness
            .wait_for_event(&channel_id, |event| {
                is_notice(event, "no longer end-to-end encrypted")
                    && is_notice(event, "Guests can now join")
            })
            .await;
        // Everything before that notice is buffered: the edit to
        // EncryptedOnly posted none.
        harness.assert_no_buffered_event(&channel_id, |event| is_notice(event, ""));

        // A call is live: the mode does not change under it.
        open_call_group(&harness, channel.id(), &owner.id).await;
        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "EncryptedOnly" } }),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{reply}");
        assert_eq!(reply, json!({ "type": "VoiceCallActive" }));
        let (status, reply) = patched(
            &harness,
            &session,
            channel.id(),
            json!({ "voice": { "e2ee_mode": "EncryptedOnly" }, "end_call": true }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{reply}");
        assert!(!call_group_is_open(&harness, channel.id()).await);
        assert_eq!(
            stored_voice(&harness, channel.id()).await,
            Some(settings(Some(9), true, Some(VoiceE2eeMode::EncryptedOnly), None)),
            "leaving Open drops the guest setting"
        );
    }
}
