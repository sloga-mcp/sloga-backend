use revolt_database::{
    client_gate_is_set,
    util::{
        audit_reason::AuditLogReason, permissions::DatabasePermissionQuery,
        protected_access::reconcile_channel, reference::Reference,
    },
    voice::{delete_voice_channel, UserVoiceChannel, VoiceClient},
    AuditLogAction, AuditLogChange, AuditLogDraft, AuditLogEntry, AuditValue, Channel, Database,
    File, PartialChannel, Server, SystemMessage, User, AMQP,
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
    // taken straight after the load.
    let channel_before_edit = channel.clone();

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

            if let Some(new_voice) = data.voice {
                *voice = Some(new_voice.clone().into());
                partial.voice = Some(new_voice.into());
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

            if let Some(new_voice) = data.voice {
                *voice = Some(new_voice.clone().into());
                partial.voice = Some(new_voice.into());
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

    // A group's voice reset was written as a default configuration above, so
    // it must not also be cleared.
    let is_group = matches!(channel, Channel::Group { .. });
    channel
        .update(
            db,
            partial,
            data.remove
                .into_iter()
                .filter(|field| !(is_group && matches!(field, v0::FieldsChannel::Voice)))
                .map(|f| f.into())
                .collect(),
        )
        .await?;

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

    reconciled?;

    Ok(Json(channel.into()))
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
fn voice_after_edit(channel: &Channel, data: &v0::DataEditChannel) -> bool {
    let Channel::TextChannel { voice, .. } = channel else {
        return false;
    };

    match &data.voice {
        Some(voice) => !voice.disabled,
        None if data.remove.contains(&v0::FieldsChannel::Voice) => false,
        None => voice.as_ref().is_some_and(|voice| !voice.disabled),
    }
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
    /// Control: the record call moved above `channel .update(`.
    #[test]
    fn the_route_audits_from_a_snapshot_taken_before_any_write() {
        let body = route_body();

        assert_eq!(
            body.matches(
                "let mut channel = target.as_channel(db).await?; \
                 let channel_before_edit = channel.clone();"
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
            "channel .update(",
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
            "channel .update(",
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
            "channel .update(",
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
        let update = body.find("channel .update(").expect("the write");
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
            "channel .update(",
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
}
