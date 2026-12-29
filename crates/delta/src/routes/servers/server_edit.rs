use std::collections::HashSet;

use revolt_database::{
    util::{
        audit_reason::AuditLogReason, guest_teardown::remove_server_guests,
        noemail_guard::is_welcome_server, permissions::DatabasePermissionQuery,
        protected_access::staff_shortcut, reference::Reference,
    },
    voice::{sync_afk_designation_change, VoiceClient},
    AuditLogAction, AuditLogChange, AuditLogDraft, AuditLogEntry, AuditValue, Database, File,
    PartialServer, Server, User, ValidatedTicket,
};
use revolt_models::v0;
use revolt_permissions::{calculate_server_permissions, ChannelPermission};
use revolt_result::{create_error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use validator::Validate;

/// # Edit Server
///
/// Edit a server by its id.
#[openapi(tag = "Server Information")]
#[patch("/<target>", data = "<data>")]
pub async fn edit(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    user: User,
    target: Reference<'_>,
    data: Json<v0::DataEditServer>,
    validated_ticket: Option<ValidatedTicket>,
    reason: AuditLogReason,
) -> Result<Json<v0::Server>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // Validated before anything is read or written, so an over-long reason
    // refuses the whole edit instead of failing after the edit has landed.
    let reason = reason.validated()?;

    let mut server = target.as_server(db).await?;
    // Audit M2: the audit log's "before" values, taken straight after the
    // load. Further down, the icon, banner and owner are written into
    // `server` in place ahead of the update, and `update` then applies the
    // whole partial to it, so a snapshot taken any later would record the new
    // values as the old ones.
    let server_before_edit = server.clone();
    let mut query = DatabasePermissionQuery::new(db, &user).server(&server);
    let permissions = calculate_server_permissions(&mut query).await;

    // Check permissions. The decision is `edit_authorization`, by value; this
    // route has no membership precondition, so this match is the only thing
    // standing between an arbitrary account and every ManageServer field.
    match edit_authorization(&data) {
        EditAuthorization::NothingToEdit => return Ok(Json(server.into())),
        EditAuthorization::ManageServer => {
            permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageServer)?;
        }
        EditAuthorization::FieldGatesOnly => {}
    }

    // What a Protected server does not have, for the settings `ManageServer`
    // covers: refused right after the permission check, before anything about
    // the request is looked up
    refuse_manager_settings_if_protected(&server, &data)?;

    // A voice region must name a configured LiveKit node; "Auto" is expressed
    // by removing the field, never by a sentinel value.
    if let Some(voice_region) = &data.voice_region {
        if !revolt_config::config()
            .await
            .api
            .livekit
            .nodes
            .contains_key(voice_region)
        {
            return Err(create_error!(UnknownNode));
        }
    }

    // Shape rules for the AFK pair that need no database round-trip: the
    // set-and-remove collision, and "a timeout is meaningless without a
    // channel". Runs BEFORE the resolving validation below so a request that
    // is self-contradictory is refused on its own terms rather than on
    // whichever half happened to be looked up first.
    validate_afk_edit(server.afk_channel_id.as_deref(), &data)?;

    // The AFK designation must resolve to a voice channel in THIS server.
    // Validated here, before the destructure, mirroring the voice_region check
    // directly above. The resolved channel is kept so the A5 re-sync at the end
    // of this route does not have to fetch it a second time.
    let incoming_afk_channel = if let Some(afk_channel_id) = &data.afk_channel_id {
        Some(Server::validate_afk_channel(db, &server.id, afk_channel_id).await?)
    } else {
        None
    };

    // Idle timeout is a closed preset set, in SECONDS. Never clamped, so a
    // rejected value can never land as a silently different one.
    if let Some(afk_timeout) = data.afk_timeout {
        Server::validate_afk_timeout(afk_timeout)?;
    }

    // Captured BEFORE the update mutates `server`, so the A5 re-sync below can
    // still reach the OUTGOING channel. Note clearing never travels in the
    // partial: `Server` derives OptionalStruct with opt_some_priority and these
    // fields are already Option<T>, so the generated assigner is a `replace()`
    // and writing `afk_channel_id: None` into the partial is a silent no-op.
    // A clear must arrive as FieldsServer::AfkChannel in `remove`.
    let previous_afk_channel_id = server.afk_channel_id.clone();

    // Check we are the server owner or privileged if changing sensitive fields
    if data.owner.is_some() {
        if user.id != server.owner && !staff_shortcut(&user, &server) {
            return Err(create_error!(NotOwner));
        }

        if validated_ticket.is_none() {
            return Err(create_error!(InvalidCredentials));
        }
    }

    // Check we are privileged if changing sensitive fields. Staff's own
    // switch, so it is not limited to servers where staff have the shortcut
    if data.flags.is_some() /*|| data.nsfw.is_some()*/ && !user.privileged {
        return Err(create_error!(NotPrivileged));
    }

    // Discovery gating, fail closed. server_edit has NO membership
    // precondition, so every arm must reject explicitly:
    // - listing (`discoverable: true`) is admin approval — privileged only
    //   (staff's own switch, like `flags`; a Protected server refuses it below)
    // - delisting (`discoverable: false`) — owner or privileged, so an owner
    //   can withdraw public exposure without an admin round-trip
    // - `discovery_requested` (any value) — owner or privileged (privileged
    //   path is admin rejection); NOT ManageServer: publicly listing a
    //   community is an owner-level decision
    //
    // "Privileged" here is `staff_shortcut`: in a Protected server it is off,
    // and only the owner is left
    let is_owner_or_privileged = user.id == server.owner || staff_shortcut(&user, &server);
    match data.discoverable {
        Some(true) if !user.privileged => return Err(create_error!(NotPrivileged)),
        Some(false) if !is_owner_or_privileged => return Err(create_error!(NotPrivileged)),
        _ => {}
    }
    if data.discovery_requested.is_some() && !is_owner_or_privileged {
        return Err(create_error!(NotPrivileged));
    }

    // Guest access, fail closed like discovery above. `allow_guests` (any
    // value) is the owner's decision - owner or privileged, NOT ManageServer:
    // it lets people without an account into the community.
    if data.allow_guests.is_some() && !is_owner_or_privileged {
        return Err(create_error!(NotPrivileged));
    }

    // What a Protected server does not have, for the settings the gates above
    // decide on: refused once those have passed
    refuse_owner_settings_if_protected(&server, &data)?;

    // Turning it ON is refused for everyone, the owner and staff included, in
    // two cases: while guest access is switched off for the whole deployment
    // (so no server builds up an opt-in that would go live the moment the
    // switch is flipped), and on the Welcome server, which never takes
    // guests. Turning it OFF is always allowed, and so is sending `true` for
    // a server that already has it on: that changes nothing, and a client
    // that sends its whole form back must not be refused the other fields.
    if data.allow_guests == Some(true) && !server.allow_guests {
        let config = revolt_config::config().await;
        if !config.features.guests.enabled {
            return Err(create_error!(GuestsDisabled));
        }

        if is_welcome_server(&server.id, config.features.welcome_server.as_deref()) {
            return Err(create_error!(GuestNotAllowed));
        }
    }

    // The guest voice channel: the voice channel a guest of this server is
    // taken to when it arrives. It needs `ManageServer`, like the AFK
    // channel (see `edit_authorization`). It may be set while guest access
    // is switched off for the deployment, since nothing reads it then. It
    // is never set and removed in one edit, and a new one must be a voice
    // channel of this server that is not its AFK channel, judged against
    // the AFK channel as this edit leaves it. The Welcome server never
    // takes one. All of it before anything is written.
    validate_guest_voice_edit(&data)?;
    if let Some(guest_voice_channel) = &data.guest_voice_channel {
        let server_as_edited = Server {
            afk_channel_id: afk_channel_after_edit(server.afk_channel_id.as_deref(), &data),
            ..server.clone()
        };
        Server::validate_guest_voice_channel(db, &server_as_edited, guest_voice_channel).await?;
    }

    // Changing categories requires manage channel
    if data.categories.is_some() {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;
    }

    // Protected channels (W2 decision 14): the owner signs every seat list,
    // so ownership cannot move while any channel of this server is
    // protected. Runs after the owner check above, so a caller who may not
    // transfer learns nothing about the server's channels, and before any
    // attachment is deleted or claimed and before the update. A transfer to
    // the current owner changes nothing and is let through.
    if let Some(owner) = &data.owner {
        if owner != &server.owner {
            refuse_while_any_channel_is_protected(db, &server).await?;
            crate::util::prot_gate::refuse_owner_change_with_prot(db, &server.id).await?;
        }
    }

    let v0::DataEditServer {
        name,
        description,
        icon,
        banner,
        categories,
        system_messages,
        flags,
        // nsfw,
        discoverable,
        discovery_requested,
        allow_guests,
        analytics,
        voice_region,
        afk_channel_id,
        afk_timeout,
        guest_voice_channel,
        owner,
        mut remove,
    } = data;

    // One rule, five writers: `AfkTimeout` is meaningless without
    // `AfkChannel`. The five are this route, `channel_create`, the Discord
    // import worker, the revision-72 migration and
    // `Server::clear_afk_channel_if_pointing_at` (from `channel_edit`'s
    // de-voice block and `Channel::delete`). Only the two routes re-sync
    // grants; the helper needs none, because both of its callers tear the
    // room down (see `sync_afk_designation_change`).
    // `validate_afk_edit` enforces the "setting a timeout needs
    // a channel" half by rejection; this is the other half, which has to be an
    // action rather than a rejection because clearing the channel is a
    // perfectly valid request that simply must not leave an orphan timeout
    // behind. `Server::clear_afk_channel_if_pointing_at` clears both for the
    // same reason - see its doc comment, which states the rule once.
    if remove.contains(&v0::FieldsServer::AfkChannel)
        && !remove.contains(&v0::FieldsServer::AfkTimeout)
    {
        remove.push(v0::FieldsServer::AfkTimeout);
    }

    // The guest voice channel is never the AFK channel. An edit that names
    // one channel as both was refused above. An edit that makes the stored
    // guest voice channel the AFK channel clears the guest voice channel,
    // an action rather than a refusal for the reason given above: choosing
    // an AFK channel is a valid request that must not leave the pointer
    // behind.
    if afk_channel_id.is_some()
        && guest_voice_channel.is_none()
        && afk_channel_id == server.guest_voice_channel
        && !remove.contains(&v0::FieldsServer::GuestVoiceChannel)
    {
        remove.push(v0::FieldsServer::GuestVoiceChannel);
    }

    // Any explicit transition of `discoverable` clears the pending request:
    // approval consumes it, delisting withdraws it. Set server-side, never
    // trusting the client to couple the two.
    let discovery_requested = if discoverable.is_some() {
        Some(false)
    } else {
        discovery_requested
    };

    let mut partial = PartialServer {
        name,
        description,
        categories: categories.map(|v| v.into_iter().map(Into::into).collect()),
        system_messages: system_messages.map(Into::into),
        flags,
        // nsfw,
        discoverable,
        discovery_requested,
        allow_guests,
        analytics,
        voice_region,
        afk_channel_id,
        afk_timeout,
        guest_voice_channel,
        owner: owner.clone(),
        ..Default::default()
    };

    // 1. Remove fields from object
    if remove.contains(&v0::FieldsServer::Banner) {
        if let Some(banner) = &server.banner {
            db.mark_attachment_as_deleted(&banner.id).await?;
        }
    }

    if remove.contains(&v0::FieldsServer::Icon) {
        if let Some(icon) = &server.icon {
            db.mark_attachment_as_deleted(&icon.id).await?;
        }
    }

    // 2. Validate changes
    if let Some(system_messages) = &partial.system_messages {
        for id in system_messages.clone().into_channel_ids() {
            if !server.channels.contains(&id) {
                return Err(create_error!(NotFound));
            }
        }
    }

    if let Some(categories) = &mut partial.categories {
        let mut channel_ids = HashSet::new();
        for category in categories {
            for channel in &category.channels {
                if channel_ids.contains(channel) {
                    return Err(create_error!(InvalidOperation));
                }

                channel_ids.insert(channel.to_string());
            }

            category
                .channels
                .retain(|item| server.channels.contains(item));
        }
    }

    // 3. Apply new icon
    if let Some(icon) = icon {
        partial.icon = Some(File::use_server_icon(db, &icon, &server.id, &user.id).await?);
        server.icon = partial.icon.clone();
    }

    // 4. Apply new banner
    if let Some(banner) = banner {
        partial.banner = Some(File::use_server_banner(db, &banner, &server.id, &user.id).await?);
        server.banner = partial.banner.clone();
    }

    // 5. Transfer ownership
    if let Some(owner) = owner {
        let owner_reference = Reference::from_unchecked(&owner);
        // Check if member exists
        owner_reference.as_member(db, &server.id).await?;
        let owner_user = owner_reference.as_user(db).await?;

        if owner_user.bot.is_some() {
            return Err(create_error!(InvalidOperation));
        }

        // A guest never owns a server, whether its time has run out or not.
        // This holds with guest access switched off for the deployment too.
        if owner_user.is_guest() {
            return Err(create_error!(GuestNotAllowed));
        }

        // S1 amendment 2026-11 ("staff owner"): a different owner is never
        // the server's creator, so the creator flag is cleared for good in
        // this same write (a privileged new owner stays barred from
        // protected channels here). A write of the current owner changes
        // nothing and keeps it. `None` in a partial is a no-op and a
        // `FieldsServer` remove would reach members, so it is `Some(false)`.
        if owner != server.owner {
            // Final audit 1 (S1 amendment 2026-12): the first pass at the
            // old creator-owner's unused grants, before the owner write.
            // The next owner can protect only once that write lands (protect
            // claims the server filtered on its owner), so it never meets one
            // of them; a failure here refuses the edit with nothing written.
            // The pass after the write catches a grant racing this transfer.
            if server.owner_is_creator == Some(true) {
                end_unused_grants(db, &server.id, &server.owner).await?;
            }
            partial.owner_is_creator = Some(false);
            server.owner_is_creator = Some(false);
        }
        server.owner = owner;
        partial.owner = Some(server.owner.clone());
    }

    server
        .update(db, partial, remove.into_iter().map(Into::into).collect())
        .await?;

    // Written only once the edit is persisted, and before the voice re-sync
    // below: that sync can still return an error, which must not lose the
    // record of an edit that has already landed.
    record_audit_entries(db, &user, &server_before_edit, &server, reason).await;

    // S1 amendment 2026-12 ("staff owner", final audit 1): the grants a
    // creator-owner gave itself and never used stay behind (only a creator-
    // owner grants without a ticket). Without this, its one-click grant on a
    // channel it did not go on to protect would let the next owner protect
    // that channel for free. This second pass runs after the owner write
    // (the first ran before it, step 5): a ticketless grant racing this
    // transfer either wrote its row before this read (deleted here) or
    // re-reads the server after its own write and deletes the row itself.
    // The error is kept and answered after the re-sync, like the guest
    // removal below; it is logged as an AUDIT failure, since a retry of the
    // same edit no longer changes the owner and does not run this again.
    let grants_ended = if server_before_edit.owner != server.owner
        && server_before_edit.owner_is_creator == Some(true)
    {
        end_unused_grants(db, &server.id, &server_before_edit.owner).await
    } else {
        Ok(())
    };

    // Turning guest access off removes the guests already in the server:
    // every one of them stops being accepted at once, and their accounts
    // and what they wrote are deleted (the purge task takes over what is not
    // finished here). It runs once the edit is persisted and recorded, and
    // ahead of the voice re-sync below so that its `?` cannot skip it. It
    // runs for every edit that asks for off, also when the server had it
    // off already: a client that was answered an error here sends the same
    // edit again, and that edit must do the work the first one did not.
    // Only the write that stops the guests can fail it. That error is kept
    // and answered after the re-sync (500, with the edit already stored).
    let guests_removed = if allow_guests == Some(false) && !server.allow_guests {
        remove_server_guests(db, voice_client, &server, &user.id).await
    } else {
        Ok(())
    };

    // A5: re-sync voice permissions on BOTH sides of a designation change.
    // Without this, flagging an already-occupied channel is inert until some
    // unrelated role or permission edit happens to trigger a sync.
    //
    // Shared with `channel_create`, which writes the same server field and
    // used to do none of this. The two failure modes the helper keeps apart -
    // a swallowed resolve on the outgoing side, a propagating `?` on the sync
    // itself - are documented on it.
    //
    // `server` is passed POST-update on purpose: the gate reads
    // `afk_channel_id` off it.
    sync_afk_designation_change(
        db,
        voice_client,
        &server,
        previous_afk_channel_id.as_deref(),
        incoming_afk_channel.as_ref(),
    )
    .await?;

    grants_ended?;
    guests_removed?;

    Ok(Json(server.into()))
}

/// Write the audit log entries for an edit that has been persisted.
///
/// Two kinds, kept apart so that filtering on either one finds it:
/// - `server_update`, with one change per field the edit actually changed
///   (see `server_update_changes`). Skipped when there is none; the owner
///   does not count.
/// - `server_owner_transfer`, targeting the new owner, whenever the owner
///   changed. It is written even when the actor IS the new owner (a
///   privileged account taking a server over): that is a change of control
///   over the server, not a self-edit, and staff actions are logged under the
///   staff member's own name.
///
/// Fields only privileged accounts may edit (`flags`, `discoverable`) are
/// logged like any other.
async fn record_audit_entries(
    db: &Database,
    actor: &User,
    before: &Server,
    after: &Server,
    reason: Option<String>,
) {
    let changes = server_update_changes(before, after);
    if !changes.is_empty() {
        AuditLogEntry::record(
            db,
            AuditLogDraft {
                server: after.id.clone(),
                actor: Some(actor.id.clone()),
                action: AuditLogAction::ServerUpdate,
                changes,
                reason: reason.clone(),
                ..Default::default()
            },
        )
        .await;
    }

    if before.owner != after.owner {
        AuditLogEntry::record(
            db,
            AuditLogDraft {
                server: after.id.clone(),
                actor: Some(actor.id.clone()),
                action: AuditLogAction::ServerOwnerTransfer,
                target: Some(after.owner.clone()),
                changes: vec![AuditLogChange::new(
                    "owner",
                    Some(AuditValue::String(before.owner.clone())),
                    Some(AuditValue::String(after.owner.clone())),
                )],
                reason,
                ..Default::default()
            },
        )
        .await;
    }
}

/// The `server_update` changes between the server as loaded before an edit
/// and as persisted after it.
///
/// One change for each field `DataEditServer` can set or `FieldsServer` can
/// remove, and only when the stored value really differs, so saving an
/// unchanged settings form records nothing. `owner` is left out on purpose:
/// it gets its own `server_owner_transfer` entry. Value shapes:
/// - Scalars carry old and new with their natural type. A field that was
///   unset has no `old`; a removed field has no `new`.
/// - `icon` / `banner` carry only `new`: `Bool(true)` when one was set or
///   replaced, `Bool(false)` when it was removed. File ids are not recorded.
/// - `categories` / `system_messages` are structured, so they carry only
///   `new: Bool(true)`, which means "changed" (set, edited or removed alike).
///   Their contents are not copied into the log.
fn server_update_changes(before: &Server, after: &Server) -> Vec<AuditLogChange> {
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

    let text = |value: &Option<String>| value.clone().map(AuditValue::String);
    let file_id = |file: &Option<File>| file.as_ref().map(|file| file.id.clone());

    let mut changes = Vec::new();
    push_if_changed(
        &mut changes,
        "name",
        Some(AuditValue::String(before.name.clone())),
        Some(AuditValue::String(after.name.clone())),
    );
    push_if_changed(
        &mut changes,
        "description",
        text(&before.description),
        text(&after.description),
    );
    changed_marker(
        &mut changes,
        "icon",
        file_id(&before.icon) != file_id(&after.icon),
        after.icon.is_some(),
    );
    changed_marker(
        &mut changes,
        "banner",
        file_id(&before.banner) != file_id(&after.banner),
        after.banner.is_some(),
    );
    changed_marker(
        &mut changes,
        "categories",
        before.categories != after.categories,
        true,
    );
    changed_marker(
        &mut changes,
        "system_messages",
        before.system_messages != after.system_messages,
        true,
    );
    push_if_changed(
        &mut changes,
        "flags",
        before.flags.map(|flags| AuditValue::Int(flags.into())),
        after.flags.map(|flags| AuditValue::Int(flags.into())),
    );
    push_if_changed(
        &mut changes,
        "discoverable",
        Some(AuditValue::Bool(before.discoverable)),
        Some(AuditValue::Bool(after.discoverable)),
    );
    push_if_changed(
        &mut changes,
        "discovery_requested",
        Some(AuditValue::Bool(before.discovery_requested)),
        Some(AuditValue::Bool(after.discovery_requested)),
    );
    push_if_changed(
        &mut changes,
        "allow_guests",
        Some(AuditValue::Bool(before.allow_guests)),
        Some(AuditValue::Bool(after.allow_guests)),
    );
    push_if_changed(
        &mut changes,
        "analytics",
        Some(AuditValue::Bool(before.analytics)),
        Some(AuditValue::Bool(after.analytics)),
    );
    push_if_changed(
        &mut changes,
        "voice_region",
        text(&before.voice_region),
        text(&after.voice_region),
    );
    push_if_changed(
        &mut changes,
        "afk_channel_id",
        text(&before.afk_channel_id),
        text(&after.afk_channel_id),
    );
    push_if_changed(
        &mut changes,
        "afk_timeout",
        before
            .afk_timeout
            .map(|seconds| AuditValue::Int(seconds.into())),
        after
            .afk_timeout
            .map(|seconds| AuditValue::Int(seconds.into())),
    );
    push_if_changed(
        &mut changes,
        "guest_voice_channel",
        text(&before.guest_voice_channel),
        text(&after.guest_voice_channel),
    );

    changes
}

/// Delete `old_owner`'s unused `AdminGrant` entitlements of the server after
/// an ownership transfer (final audit 1), with an audit line naming the
/// channels; a failure is logged and returned
async fn end_unused_grants(db: &Database, server_id: &str, old_owner: &str) -> Result<()> {
    match db.delete_unused_admin_grants(server_id, old_owner).await {
        Ok(channels) => {
            if !channels.is_empty() {
                log::info!(
                    "AUDIT protected_entitlement_end: server={} granted_by={} channels={:?} cause=owner_change",
                    server_id,
                    old_owner,
                    channels
                );
            }
            Ok(())
        }
        Err(error) => {
            log::error!(
                "AUDIT protected_entitlement_end failed: server={} granted_by={} cause=owner_change: {:?}",
                server_id,
                old_owner,
                error
            );
            Err(error)
        }
    }
}

/// `ChannelProtected` if any channel of `server` is protected: every id
/// listed on `server`, and every channel of the server's entitlements (C4,
/// W2 audit), so a protected channel missing from `server.channels` still
/// blocks the transfer. Protect needs an entitlement, so the union covers
/// every channel protect can have flagged.
///
/// Fetched per id. An id with no channel behind it (a dangling entry in
/// `server.channels`, or an entitlement whose channel is gone) is skipped
/// rather than failing the edit; any other fetch error is returned, so an
/// unreadable channel never counts as unprotected. So is a failure to list
/// the entitlements.
///
/// The read is not atomic with the transfer's write. Protect claims the
/// `servers` document filtered on the owner, so a transfer that lands first
/// makes protect refuse; a protect that lands between this read and the
/// write is the documented R16 order, surfaced to clients as `OwnerChanged`.
async fn refuse_while_any_channel_is_protected(db: &Database, server: &Server) -> Result<()> {
    let mut channel_ids = server.channels.clone();
    for channel_id in db.fetch_entitled_channel_ids(&server.id).await? {
        if !channel_ids.contains(&channel_id) {
            channel_ids.push(channel_id);
        }
    }

    for channel_id in &channel_ids {
        match db.fetch_channel(channel_id).await {
            Ok(channel) if channel.is_protected() => {
                return Err(create_error!(ChannelProtected));
            }
            Ok(_) => {}
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

/// What `edit` demands of the caller before any field-specific gate runs.
#[derive(Debug, PartialEq, Eq)]
enum EditAuthorization {
    /// The request changes nothing. Answered with the current server and no
    /// permission check, as it always has been.
    NothingToEdit,
    /// At least one field in the request needs `ManageServer`.
    ManageServer,
    /// Only fields that carry their own gate further down the route: `flags`
    /// (privileged), `discoverable` / `discovery_requested` / `allow_guests`
    /// (privileged or owner), `owner` (owner plus a validated ticket) and
    /// `categories` (`ManageChannel`).
    FieldGatesOnly,
}

/// Which edits need `ManageServer` (AFK Stage 6 F-B1).
///
/// Extracted from the route unchanged, so it can be pinned by value.
/// `server_edit` has NO membership precondition: a field that should be on
/// the `ManageServer` arm but is not lands with no authorization at all, from
/// any account, on any server. `afk_channel_id` and `afk_timeout` are the
/// sharp case - designating an AFK channel hard-mutes everyone in it, the
/// owner included, and deleting either term used to leave every test green.
///
/// `data` is destructured with no `..`, so a field added to `DataEditServer`
/// does not compile here until it has been placed on one side or the other.
/// A field missing from the first arm would be silently discarded by the
/// early return; one missing from the second would skip `ManageServer`.
fn edit_authorization(data: &v0::DataEditServer) -> EditAuthorization {
    let v0::DataEditServer {
        name,
        description,
        icon,
        banner,
        categories,
        system_messages,
        flags,
        // nsfw,
        discoverable,
        discovery_requested,
        allow_guests,
        analytics,
        voice_region,
        afk_channel_id,
        afk_timeout,
        guest_voice_channel,
        owner,
        remove,
    } = data;

    if name.is_none()
        && description.is_none()
        && icon.is_none()
        && banner.is_none()
        && system_messages.is_none()
        && categories.is_none()
        // && nsfw.is_none()
        && flags.is_none()
        && analytics.is_none()
        && discoverable.is_none()
        && discovery_requested.is_none()
        && allow_guests.is_none()
        && voice_region.is_none()
        && afk_channel_id.is_none()
        && afk_timeout.is_none()
        && guest_voice_channel.is_none()
        && owner.is_none()
        && remove.is_empty()
    {
        EditAuthorization::NothingToEdit
    } else if name.is_some()
        || description.is_some()
        || icon.is_some()
        || banner.is_some()
        || system_messages.is_some()
        || analytics.is_some()
        || voice_region.is_some()
        || afk_channel_id.is_some()
        || afk_timeout.is_some()
        || guest_voice_channel.is_some()
        || !remove.is_empty()
    {
        EditAuthorization::ManageServer
    } else {
        EditAuthorization::FieldGatesOnly
    }
}

/// The AFK edit rules that need no database round-trip.
///
/// Two defects, one place:
///
/// 1. SET-AND-REMOVE COLLISION. `{"afk_channel_id":"X","remove":["AfkChannel"]}`
///    asks to set and clear one field in a single edit, and the two drivers
///    disagree about the result. `MongoDb` builds one
///    `{"$set":.., "$unset":..}` document with no de-duplication
///    (`drivers/mongodb.rs`) and Mongo rejects the conflicting path outright;
///    `Reference` applies `remove_field` first and then `apply_options`, so it
///    lands on `Some("X")`. Either way the `ServerUpdate` that fans out
///    carries the set AND the clear and contradicts itself. `member_edit`
///    refuses exactly this class - for `CanPublish`, `CanReceive` and
///    `VoiceChannel` - with `InvalidOperation`, and documents the reasoning;
///    this is the same refusal, for the same reason, on the same grounds.
///
/// 2. ORPHAN TIMEOUT. `afk_timeout` has meaning only relative to a
///    destination, so it is refused unless a channel is designated once this
///    edit lands: either one is arriving in this same request, or the server
///    already has one and this request is not removing it. `InvalidProperty`,
///    matching how `Server::validate_afk_timeout` rejects an out-of-set value.
///
/// The other half of rule 2 - clearing the channel clears the timeout - is an
/// action rather than a rejection and lives at the call site, because clearing
/// the channel is a perfectly valid request that simply must not leave an
/// orphan behind. `Server::clear_afk_channel_if_pointing_at` states the whole
/// rule once in its doc comment, and lists the five writers it binds; this is
/// one of them.
///
/// `voice_region` has the same collision gap today. That is a second instance
/// of the same bug, deliberately left out of scope here - not a reason to
/// think the gap is acceptable.
fn validate_afk_edit(
    current_afk_channel_id: Option<&str>,
    data: &v0::DataEditServer,
) -> Result<()> {
    if (data.afk_channel_id.is_some() && data.remove.contains(&v0::FieldsServer::AfkChannel))
        || (data.afk_timeout.is_some() && data.remove.contains(&v0::FieldsServer::AfkTimeout))
    {
        return Err(create_error!(InvalidOperation));
    }

    if data.afk_timeout.is_some() {
        let designated_after_this_edit = data.afk_channel_id.is_some()
            || (current_afk_channel_id.is_some()
                && !data.remove.contains(&v0::FieldsServer::AfkChannel));

        if !designated_after_this_edit {
            return Err(create_error!(InvalidProperty));
        }
    }

    Ok(())
}

/// The guest voice channel may not be set and removed in one edit.
///
/// The collision `validate_afk_edit` refuses for the AFK channel, for the
/// same reason: the two drivers disagree about what such an edit stores, and
/// the `ServerUpdate` that fans out would carry both the set and the clear.
fn validate_guest_voice_edit(data: &v0::DataEditServer) -> Result<()> {
    if data.guest_voice_channel.is_some()
        && data.remove.contains(&v0::FieldsServer::GuestVoiceChannel)
    {
        return Err(create_error!(InvalidOperation));
    }

    Ok(())
}

/// Refuse the settings a Protected server does not have, of those
/// `ManageServer` covers (`InvalidOperation`): an AFK channel or timeout, a
/// guest voice channel, and join, leave, kick and ban notices, which are plain
/// text messages. Taking any of them away stays allowed, by `remove` or by
/// sending notices with no channel in them.
fn refuse_manager_settings_if_protected(server: &Server, data: &v0::DataEditServer) -> Result<()> {
    if !server.protected_mode {
        return Ok(());
    }

    let sets_notices = data.system_messages.as_ref().is_some_and(|notices| {
        let v0::SystemMessageChannels {
            user_joined,
            user_left,
            user_kicked,
            user_banned,
        } = notices;
        user_joined.is_some()
            || user_left.is_some()
            || user_kicked.is_some()
            || user_banned.is_some()
    });

    if data.afk_channel_id.is_some()
        || data.afk_timeout.is_some()
        || data.guest_voice_channel.is_some()
        || sets_notices
    {
        return Err(create_error!(InvalidOperation));
    }

    Ok(())
}

/// Refuse the settings a Protected server does not have, of those that are
/// the owner's or staff's to change: a new owner (`ChannelProtected`, as the
/// transfer already answers while a channel is protected), guests, and a
/// public listing or the request for one (`InvalidOperation`). Turning one of
/// the last three off stays allowed, and so does naming the current owner,
/// which changes nothing.
fn refuse_owner_settings_if_protected(server: &Server, data: &v0::DataEditServer) -> Result<()> {
    if !server.protected_mode {
        return Ok(());
    }

    if data
        .owner
        .as_ref()
        .is_some_and(|owner| owner != &server.owner)
    {
        return Err(create_error!(ChannelProtected));
    }

    if data.allow_guests == Some(true)
        || data.discoverable == Some(true)
        || data.discovery_requested == Some(true)
    {
        return Err(create_error!(InvalidOperation));
    }

    Ok(())
}

/// The AFK channel of a server that has `current` now, once `data` is
/// applied: the one arriving, none when it is being removed, else the one it
/// has. Setting and removing it in one edit is refused before this is asked.
fn afk_channel_after_edit(current: Option<&str>, data: &v0::DataEditServer) -> Option<String> {
    if let Some(incoming) = &data.afk_channel_id {
        Some(incoming.clone())
    } else if data.remove.contains(&v0::FieldsServer::AfkChannel) {
        None
    } else {
        current.map(str::to_string)
    }
}

#[cfg(test)]
mod test {
    use crate::routes::onboard::complete::welcome_fixtures::{new_welcome_id, store_server_as};
    use crate::util::test::TestHarness;
    use revolt_database::{
        events::client::EventV1, AuditLogAction, AuditLogChange, AuditLogEntry, AuditValue, File,
        GuestInfo, MFATicket, Member, Metadata, PartialServer, PartialUser, Server, Session, User,
    };
    use revolt_models::v0;
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Status};

    async fn edit(
        harness: &TestHarness,
        server_id: &str,
        session: &Session,
        body: serde_json::Value,
    ) -> Status {
        harness
            .client
            .patch(format!("/servers/{}", server_id))
            .header(ContentType::JSON)
            .body(body.to_string())
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await
            .status()
    }

    /// Audit MAJOR 5: server_edit has no membership precondition, so every
    /// discovery arm must fail closed on its own.
    #[test]
    fn discovery_gating_fail_closed() {
        crate::util::test::rt().block_on(discovery_gating_fail_closed_case())
    }

    async fn discovery_gating_fail_closed_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member_user) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let (_, admin_session, mut admin) = harness.new_user().await;

        admin
            .update(
                &harness.db,
                PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("privileged admin");

        let (server, _) = Server::create(
            &harness.db,
            v0::DataCreateServer {
                name: "Gated".to_string(),
                ..Default::default()
            },
            &owner,
            true,
        )
        .await
        .expect("`Server`");

        Member::create(&harness.db, &server, &member_user, None)
            .await
            .expect("`Member`");

        // Non-owner member: every discovery field is rejected.
        for body in [
            json!({ "discovery_requested": true }),
            json!({ "discovery_requested": false }),
            json!({ "discoverable": true }),
            json!({ "discoverable": false }),
        ] {
            assert_eq!(
                edit(&harness, &server.id, &member_session, body).await,
                Status::Forbidden
            );
        }

        // Non-member authenticated user: same, fail closed.
        for body in [
            json!({ "discovery_requested": true }),
            json!({ "discovery_requested": false }),
            json!({ "discoverable": true }),
            json!({ "discoverable": false }),
        ] {
            assert_eq!(
                edit(&harness, &server.id, &outsider_session, body).await,
                Status::Forbidden
            );
        }

        // Owner cannot list their own server (admin approval required)...
        assert_eq!(
            edit(
                &harness,
                &server.id,
                &owner_session,
                json!({ "discoverable": true })
            )
            .await,
            Status::Forbidden
        );

        // ...but can request a listing...
        assert_eq!(
            edit(
                &harness,
                &server.id,
                &owner_session,
                json!({ "discovery_requested": true })
            )
            .await,
            Status::Ok
        );
        let fetched = harness.db.fetch_server(&server.id).await.unwrap();
        assert!(fetched.discovery_requested);
        assert!(!fetched.discoverable);

        // ...and privileged approval flips discoverable AND consumes the
        // pending request server-side.
        assert_eq!(
            edit(
                &harness,
                &server.id,
                &admin_session,
                json!({ "discoverable": true })
            )
            .await,
            Status::Ok
        );
        let fetched = harness.db.fetch_server(&server.id).await.unwrap();
        assert!(fetched.discoverable);
        assert!(!fetched.discovery_requested);

        // Owner can instantly delist without an admin round-trip.
        assert_eq!(
            edit(
                &harness,
                &server.id,
                &owner_session,
                json!({ "discoverable": false })
            )
            .await,
            Status::Ok
        );
        let fetched = harness.db.fetch_server(&server.id).await.unwrap();
        assert!(!fetched.discoverable);
        assert!(!fetched.discovery_requested);
    }

    /// Wave-2 audit finding 2 (MEDIUM). Regression test.
    ///
    /// Setting and removing the same field in one edit diverged by driver:
    /// Mongo rejected the conflicting `$set`/`$unset` path pair, the reference
    /// driver landed on the set value, and the event carried both. Refused
    /// here the way `member_edit` refuses its three equivalents.
    #[test]
    fn afk_set_and_remove_in_one_edit_is_refused() {
        for body in [
            json!({ "afk_channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "remove": ["AfkChannel"] }),
            json!({ "afk_timeout": 300, "remove": ["AfkTimeout"] }),
            // Both pairs at once, plus an unrelated field, still refused.
            json!({
                "name": "Somewhere",
                "afk_channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "afk_timeout": 300,
                "remove": ["AfkChannel", "AfkTimeout"]
            }),
        ] {
            let data: v0::DataEditServer = serde_json::from_value(body).expect("`DataEditServer`");
            let error = super::validate_afk_edit(None, &data)
                .expect_err("set-and-remove of one field must be refused");

            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
        }
    }

    /// Wave-2 audit finding 4 (LOW). Regression test for one half of the rule:
    /// `AfkTimeout` is meaningless without `AfkChannel`, so a timeout is only
    /// accepted when a channel is designated once the edit lands.
    #[test]
    fn afk_timeout_requires_a_designated_channel() {
        // No channel on the server, none arriving.
        let data: v0::DataEditServer =
            serde_json::from_value(json!({ "afk_timeout": 300 })).expect("`DataEditServer`");
        let error = super::validate_afk_edit(None, &data)
            .expect_err("a timeout with no destination is meaningless");
        assert!(matches!(error.error_type, ErrorType::InvalidProperty));

        // A channel is being cleared in the same edit, so none remains.
        let data: v0::DataEditServer =
            serde_json::from_value(json!({ "afk_timeout": 300, "remove": ["AfkChannel"] }))
                .expect("`DataEditServer`");
        let error = super::validate_afk_edit(Some("01ARZ3NDEKTSV4RRFFQ69G5FAV"), &data)
            .expect_err("clearing the channel leaves the timeout orphaned");
        assert!(matches!(error.error_type, ErrorType::InvalidProperty));

        // Channel arriving in the same request: accepted.
        let data: v0::DataEditServer = serde_json::from_value(
            json!({ "afk_channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "afk_timeout": 300 }),
        )
        .expect("`DataEditServer`");
        assert!(super::validate_afk_edit(None, &data).is_ok());

        // Channel already designated and not being removed: accepted.
        let data: v0::DataEditServer =
            serde_json::from_value(json!({ "afk_timeout": 300 })).expect("`DataEditServer`");
        assert!(super::validate_afk_edit(Some("01ARZ3NDEKTSV4RRFFQ69G5FAV"), &data).is_ok());
    }

    /// Guard against the two rules above turning into a blanket refusal:
    /// edits that say nothing about AFK must pass through untouched, and so
    /// must a plain designation or a plain clear.
    #[test]
    fn afk_rules_leave_unrelated_edits_alone() {
        for (current, body) in [
            (None, json!({})),
            (None, json!({ "name": "Somewhere" })),
            (None, json!({ "remove": ["Banner", "Icon"] })),
            (
                None,
                json!({ "afk_channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            ),
            (
                Some("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                json!({ "remove": ["AfkChannel"] }),
            ),
            (
                Some("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                json!({ "remove": ["AfkTimeout"] }),
            ),
        ] {
            let data: v0::DataEditServer = serde_json::from_value(body).expect("`DataEditServer`");
            assert!(super::validate_afk_edit(current, &data).is_ok());
        }
    }

    // ---- which edits need ManageServer (AFK Stage 6 F-B1) ----------------

    fn authorization(body: serde_json::Value) -> super::EditAuthorization {
        let data: v0::DataEditServer =
            serde_json::from_value(body.clone()).expect("`DataEditServer`");
        super::edit_authorization(&data)
    }

    /// The AFK pair, each on its own. This route has no membership check, so
    /// without these an arbitrary account could designate another server's
    /// AFK channel - hard-muting everyone in it, the owner too.
    #[test]
    fn the_afk_fields_each_need_manage_server_on_their_own() {
        for body in [
            json!({ "afk_channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            json!({ "afk_timeout": 300 }),
            json!({ "remove": ["AfkChannel"] }),
            json!({ "remove": ["AfkTimeout"] }),
        ] {
            assert_eq!(
                authorization(body.clone()),
                super::EditAuthorization::ManageServer,
                "{body} must need ManageServer"
            );
        }
    }

    /// Every other field that needed ManageServer before the extraction still
    /// does, one at a time, and so does every `remove` entry.
    #[test]
    fn every_other_manage_server_field_still_needs_it() {
        for body in [
            json!({ "name": "Somewhere" }),
            json!({ "description": "About" }),
            json!({ "icon": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            json!({ "banner": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            json!({ "system_messages": {} }),
            json!({ "analytics": true }),
            json!({ "voice_region": "worldwide" }),
            json!({ "remove": ["Description"] }),
            json!({ "remove": ["Categories"] }),
            json!({ "remove": ["SystemMessages"] }),
            json!({ "remove": ["Icon"] }),
            json!({ "remove": ["Banner"] }),
            json!({ "remove": ["VoiceRegion"] }),
            // A field with its own gate never waives ManageServer for a
            // ManageServer field in the same request.
            json!({ "flags": 1, "afk_channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            json!({ "owner": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "afk_timeout": 300 }),
            json!({ "allow_guests": true, "analytics": true }),
        ] {
            assert_eq!(
                authorization(body.clone()),
                super::EditAuthorization::ManageServer,
                "{body} must need ManageServer"
            );
        }
    }

    /// The fields that never needed ManageServer keep that answer: each is
    /// gated further down the route on its own terms (privileged, owner, or
    /// ManageChannel). Pinned so the extraction changed nothing.
    #[test]
    fn fields_with_their_own_gate_do_not_need_manage_server() {
        for body in [
            json!({ "categories": [] }),
            json!({ "flags": 1 }),
            json!({ "discoverable": true }),
            json!({ "discoverable": false }),
            json!({ "discovery_requested": true }),
            json!({ "discovery_requested": false }),
            // Either value is an edit (so never the no-op), and neither is a
            // ManageServer one: the route gates it on the owner.
            json!({ "allow_guests": true }),
            json!({ "allow_guests": false }),
            json!({ "owner": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
        ] {
            assert_eq!(
                authorization(body.clone()),
                super::EditAuthorization::FieldGatesOnly,
                "{body} is gated elsewhere in the route"
            );
        }
    }

    /// The empty edit is the early return, unchecked, as before.
    #[test]
    fn the_empty_edit_changes_nothing() {
        for body in [json!({}), json!({ "remove": [] })] {
            assert_eq!(
                authorization(body.clone()),
                super::EditAuthorization::NothingToEdit,
                "{body} is the no-op"
            );
        }
    }

    /// `edit`'s body, comment lines dropped and whitespace collapsed.
    fn route_body() -> String {
        const SOURCE: &str = include_str!("server_edit.rs");
        let at = SOURCE
            .find("pub async fn edit(")
            .expect("the route is defined");
        let open = at + SOURCE[at..].find('\u{7b}').expect("a body");
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        SOURCE[open..=close.expect("a closed body")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The value tests above only matter if the route acts on the answer: it
    /// calls `edit_authorization` once, returns on `NothingToEdit`, demands
    /// `ManageServer` on `ManageServer`, and does so before it validates,
    /// writes or syncs anything.
    #[test]
    fn the_route_demands_manage_server_from_the_decision() {
        let body = route_body();
        const GATE: &str = "match edit_authorization(&data) \u{7b} \
             EditAuthorization::NothingToEdit => return Ok(Json(server.into())), \
             EditAuthorization::ManageServer => \u{7b} \
             permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageServer)?; \
             \u{7d} EditAuthorization::FieldGatesOnly => \u{7b}\u{7d} \u{7d}";

        assert_eq!(
            body.matches(GATE).count(),
            1,
            "the route must gate on `edit_authorization` exactly once: {body}"
        );
        assert_eq!(body.matches("edit_authorization(").count(), 1, "{body}");
        let gate = body.find(GATE).expect("counted above");
        for later in [
            "validate_afk_edit(",
            "Server::validate_afk_channel(",
            "db.mark_attachment_as_deleted(",
            ".update(db, partial,",
            "sync_afk_designation_change(",
        ] {
            let at = body
                .find(later)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", later, body));
            assert!(gate < at, "the gate must precede `{}`: {}", later, body);
        }
    }

    // ---- audit log (moderation slice 1) -----------------------------------

    /// Where the audit trail sits in the route:
    /// - the reason is validated before the server is even loaded, so an
    ///   over-long reason refuses the edit instead of failing after it;
    /// - the "before" snapshot is the very next statement after the load,
    ///   ahead of the in-place icon / banner / owner writes (audit M2);
    /// - the entries are written after the update and before the voice
    ///   re-sync, whose `?` must not lose the record of a landed edit.
    #[test]
    fn the_route_audits_from_a_snapshot_taken_before_any_write() {
        let body = route_body();

        assert_eq!(
            body.matches(
                "let mut server = target.as_server(db).await?; \
                 let server_before_edit = server.clone();"
            )
            .count(),
            1,
            "the snapshot must directly follow the load: {body}"
        );

        let mut previous = 0;
        for step in [
            "let reason = reason.validated()?;",
            "let mut server = target.as_server(db).await?;",
            "match edit_authorization(&data)",
            "db.mark_attachment_as_deleted(",
            "server.icon = partial.icon.clone();",
            "server.banner = partial.banner.clone();",
            "server.owner = owner;",
            ".update(db, partial,",
            "record_audit_entries(db, &user, &server_before_edit, &server, reason).await;",
            "sync_afk_designation_change(",
        ] {
            let at = body
                .find(step)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", step, body));
            assert!(previous <= at, "`{}` is out of order: {}", step, body);
            previous = at;
        }
        assert_eq!(body.matches("record_audit_entries(").count(), 1, "{body}");
    }

    /// PATCH the server with the optional `X-Audit-Log-Reason` and
    /// `X-MFA-Ticket` headers. Returns the status and the response body.
    async fn edit_with_headers(
        harness: &TestHarness,
        server_id: &str,
        session: &Session,
        body: serde_json::Value,
        reason: Option<&str>,
        mfa_ticket: Option<&str>,
    ) -> (Status, String) {
        let mut request = harness
            .client
            .patch(format!("/servers/{}", server_id))
            .header(ContentType::JSON)
            .body(body.to_string())
            .header(Header::new("x-session-token", session.token.to_string()));
        if let Some(reason) = reason {
            request = request.header(Header::new("X-Audit-Log-Reason", reason.to_string()));
        }
        if let Some(ticket) = mfa_ticket {
            request = request.header(Header::new("X-MFA-Ticket", ticket.to_string()));
        }

        let response = request.dispatch().await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    async fn audit_entries(harness: &TestHarness, server_id: &str) -> Vec<AuditLogEntry> {
        harness
            .db
            .fetch_audit_log(server_id, None, 50, None, None)
            .await
            .expect("audit log")
    }

    /// A validated MFA ticket for `account_id`, as the ownership transfer
    /// demands.
    async fn mfa_ticket(harness: &TestHarness, account_id: &str) -> String {
        let ticket = MFATicket::new(account_id.to_string(), true);
        ticket.save(&harness.db).await.expect("`MFATicket`");
        ticket.token
    }

    /// Seed an unclaimed file in the `icons` bucket, as Autumn leaves one
    /// after an upload, so the route can claim it as the server icon.
    async fn upload_icon(harness: &TestHarness, uploader: &User) -> String {
        use iso8601_timestamp::Timestamp;
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_attachment(&File {
                id: id.clone(),
                tag: "icons".to_string(),
                filename: "icon.png".to_string(),
                hash: None,
                uploaded_at: Some(Timestamp::now_utc()),
                uploader_id: Some(uploader.id.clone()),
                used_for: None,
                deleted: None,
                reported: None,
                metadata: Metadata::File,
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

    /// A rename: exactly one `server_update` entry carrying the old and new
    /// name, the newly set description, the owner as actor, and the
    /// percent-encoded reason header decoded. Saving the same values again
    /// changes nothing and records nothing.
    #[test]
    fn a_rename_records_one_server_update_with_its_reason() {
        crate::util::test::rt().block_on(a_rename_records_one_server_update_with_its_reason_case())
    }

    async fn a_rename_records_one_server_update_with_its_reason_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        let edit_body = json!({ "name": "Renamed", "description": "About" });
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            edit_body.clone(),
            Some("rename%20reason"),
            None,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        let entry = &entries[0];
        assert_eq!(entry.server, server.id);
        assert_eq!(entry.action, AuditLogAction::ServerUpdate);
        assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(entry.target, None);
        assert_eq!(entry.channel, None);
        assert_eq!(entry.count, None);
        assert_eq!(entry.reason.as_deref(), Some("rename reason"));
        assert_eq!(
            entry.changes,
            vec![
                AuditLogChange::new(
                    "name",
                    Some(AuditValue::String("Test Server".to_string())),
                    Some(AuditValue::String("Renamed".to_string())),
                ),
                AuditLogChange::new(
                    "description",
                    None,
                    Some(AuditValue::String("About".to_string())),
                ),
            ]
        );

        let (status, body) =
            edit_with_headers(&harness, &server.id, &owner_session, edit_body, None, None).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(audit_entries(&harness, &server.id).await.len(), 1);
    }

    /// Setting an icon records `icon: Bool(true)`, removing it records
    /// `icon: Bool(false)`, and removing an icon that is no longer there
    /// records nothing.
    #[test]
    fn icon_set_and_removal_are_recorded_as_bools() {
        crate::util::test::rt().block_on(icon_set_and_removal_are_recorded_as_bools_case())
    }

    async fn icon_set_and_removal_are_recorded_as_bools_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let icon = upload_icon(&harness, &owner).await;

        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "icon": icon }),
            None,
            None,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(
            entries[0].changes,
            vec![AuditLogChange::new(
                "icon",
                None,
                Some(AuditValue::Bool(true))
            )]
        );

        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "remove": ["Icon"] }),
            None,
            None,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert!(harness
            .db
            .fetch_server(&server.id)
            .await
            .unwrap()
            .icon
            .is_none());

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 2, "{entries:?}");
        let removal = vec![AuditLogChange::new(
            "icon",
            None,
            Some(AuditValue::Bool(false)),
        )];
        let entry = entries
            .iter()
            .find(|entry| entry.changes == removal)
            .unwrap_or_else(|| panic!("no icon removal entry: {entries:?}"));
        assert_eq!(entry.action, AuditLogAction::ServerUpdate);
        assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(entry.reason, None);

        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "remove": ["Icon"] }),
            None,
            None,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(audit_entries(&harness, &server.id).await.len(), 2);
    }

    /// The `NothingToEdit` early return writes no entry, reason or not.
    #[test]
    fn nothing_to_edit_records_nothing() {
        crate::util::test::rt().block_on(nothing_to_edit_records_nothing_case())
    }

    async fn nothing_to_edit_records_nothing_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        for body in [json!({}), json!({ "remove": [] })] {
            let (status, body) = edit_with_headers(
                &harness,
                &server.id,
                &owner_session,
                body,
                Some("nothing%20at%20all"),
                None,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
        }

        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);
    }

    /// Refused edits write no entry: a member without ManageServer, an
    /// account that is not a member at all, and an ownership transfer with
    /// no MFA ticket.
    #[test]
    fn refused_edits_record_nothing() {
        crate::util::test::rt().block_on(refused_edits_record_nothing_case())
    }

    async fn refused_edits_record_nothing_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member_user) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &member_user, None)
            .await
            .expect("`Member`");

        for session in [&member_session, &outsider_session] {
            let (status, body) = edit_with_headers(
                &harness,
                &server.id,
                session,
                json!({ "name": "Taken" }),
                Some("hostile"),
                None,
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
        }

        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "owner": member_user.id }),
            None,
            None,
        )
        .await;
        assert_eq!(status, Status::Unauthorized, "{body}");
        assert!(body.contains("InvalidCredentials"), "{body}");

        let fetched = harness.db.fetch_server(&server.id).await.unwrap();
        assert_eq!(fetched.name, "Test Server");
        assert_eq!(fetched.owner, owner.id);
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);
    }

    /// A 513-char reason is refused with `AuditLogReasonTooLong` and the
    /// edit does not happen. 512 chars is accepted and stored whole.
    #[test]
    fn an_overlong_reason_refuses_the_edit() {
        crate::util::test::rt().block_on(an_overlong_reason_refuses_the_edit_case())
    }

    async fn an_overlong_reason_refuses_the_edit_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        let too_long = "a".repeat(513);
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "name": "Renamed" }),
            Some(too_long.as_str()),
            None,
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert!(body.contains("AuditLogReasonTooLong"), "{body}");
        assert_eq!(
            harness.db.fetch_server(&server.id).await.unwrap().name,
            "Test Server"
        );
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);

        let longest = "a".repeat(512);
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "name": "Renamed" }),
            Some(longest.as_str()),
            None,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].reason.as_deref(), Some(longest.as_str()));
    }

    /// Audit M2 regression test. The owner is written into `server` in place
    /// before the update, so a snapshot taken late would record the NEW
    /// owner as the old one. The transfer gets its own entry targeting the
    /// new owner, and the rename in the same request gets a `server_update`
    /// that does not mention the owner.
    #[test]
    fn an_ownership_transfer_records_the_old_owner() {
        crate::util::test::rt().block_on(an_ownership_transfer_records_the_old_owner_case())
    }

    async fn an_ownership_transfer_records_the_old_owner_case() {
        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (_, _, heir) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &heir, None)
            .await
            .expect("`Member`");
        let ticket = mfa_ticket(&harness, &owner_account.id).await;

        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "owner": heir.id, "name": "Handed over" }),
            Some("stepping%20down"),
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(
            harness.db.fetch_server(&server.id).await.unwrap().owner,
            heir.id
        );

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 2, "{entries:?}");

        let transfer = entries
            .iter()
            .find(|entry| entry.action == AuditLogAction::ServerOwnerTransfer)
            .unwrap_or_else(|| panic!("no transfer entry: {entries:?}"));
        assert_eq!(transfer.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(transfer.target.as_deref(), Some(heir.id.as_str()));
        assert_eq!(transfer.channel, None);
        assert_eq!(transfer.reason.as_deref(), Some("stepping down"));
        assert_eq!(
            transfer.changes,
            vec![AuditLogChange::new(
                "owner",
                Some(AuditValue::String(owner.id.clone())),
                Some(AuditValue::String(heir.id.clone())),
            )]
        );

        let update = entries
            .iter()
            .find(|entry| entry.action == AuditLogAction::ServerUpdate)
            .unwrap_or_else(|| panic!("no server_update entry: {entries:?}"));
        assert_eq!(update.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(update.target, None);
        assert_eq!(update.reason.as_deref(), Some("stepping down"));
        assert_eq!(
            update.changes,
            vec![AuditLogChange::new(
                "name",
                Some(AuditValue::String("Test Server".to_string())),
                Some(AuditValue::String("Handed over".to_string())),
            )]
        );
    }

    /// A privileged account taking a server over is the actor AND the new
    /// owner. That is a change of control, not a self-edit, so it is
    /// recorded, under the staff member's own name.
    #[test]
    fn a_staff_takeover_is_recorded() {
        crate::util::test::rt().block_on(a_staff_takeover_is_recorded_case())
    }

    async fn a_staff_takeover_is_recorded_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (admin_account, admin_session, mut admin) = harness.new_user().await;
        admin
            .update(
                &harness.db,
                PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("privileged admin");
        let (server, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &admin, None)
            .await
            .expect("`Member`");
        let ticket = mfa_ticket(&harness, &admin_account.id).await;

        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &admin_session,
            json!({ "owner": admin.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].action, AuditLogAction::ServerOwnerTransfer);
        assert_eq!(entries[0].actor.as_deref(), Some(admin.id.as_str()));
        assert_eq!(entries[0].target.as_deref(), Some(admin.id.as_str()));
        assert_eq!(
            entries[0].changes,
            vec![AuditLogChange::new(
                "owner",
                Some(AuditValue::String(owner.id.clone())),
                Some(AuditValue::String(admin.id.clone())),
            )]
        );
    }

    async fn creator_flag(harness: &TestHarness, server_id: &str) -> Option<bool> {
        harness
            .db
            .fetch_server(server_id)
            .await
            .expect("the server")
            .owner_is_creator
    }

    /// An Active `AdminGrant` row on `channel` of `server_id`, granted by
    /// `granted_by`
    async fn grant_by(
        harness: &TestHarness,
        channel: &revolt_database::Channel,
        server_id: &str,
        granted_by: &str,
    ) {
        let now = iso8601_timestamp::Timestamp::now_utc();
        harness
            .db
            .upsert_channel_entitlement(
                &revolt_database::ChannelEntitlement {
                    id: ulid::Ulid::new().to_string(),
                    channel_id: channel.id().to_string(),
                    server_id: server_id.to_string(),
                    source: revolt_database::ChannelEntitlementSource::AdminGrant,
                    slot_cap: 10,
                    device_cap: None,
                    state: revolt_database::ChannelEntitlementState::Active,
                    granted_by: granted_by.to_string(),
                    created_at: now,
                    server_scope: false,
                },
                now,
            )
            .await
            .expect("`ChannelEntitlement`");
    }

    /// Who granted `channel`'s entitlement, `None` without one
    async fn granted_by(
        harness: &TestHarness,
        channel: &revolt_database::Channel,
    ) -> Option<String> {
        harness
            .db
            .fetch_channel_entitlement(channel.id())
            .await
            .expect("the entitlement read")
            .map(|row| row.granted_by)
    }

    /// Final audit 1 (S1 amendment 2026-12, "staff owner"): when the server
    /// changes owner, the grants its creator-owner gave itself and never
    /// used are deleted, so the next owner cannot protect those channels for
    /// free. Another account's grant on the same server stays, and naming
    /// the current owner again deletes nothing. Controls: both passes
    /// dropped from `edit` (the creator's grant survives the handover); the
    /// driver's granter filter dropped (the support grant goes too).
    #[test]
    fn a_transfer_deletes_the_old_owners_unused_grants() {
        crate::util::test::rt().block_on(a_transfer_deletes_the_old_owners_unused_grants_case())
    }

    async fn a_transfer_deletes_the_old_owners_unused_grants_case() {
        const SUPPORT: &str = "01HZXSUPPORTSUPPORTSUPPORT";
        let harness = TestHarness::new().await;
        let (staff_account, staff_session, mut staff) = harness.new_user().await;
        staff
            .update(
                &harness.db,
                PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("staff");
        let (_, _, heir) = harness.new_user().await;
        let (server, _) = harness.new_server(&staff).await;
        assert_eq!(server.owner_is_creator, Some(true));
        for user in [&staff, &heir] {
            Member::create(&harness.db, &server, user, None)
                .await
                .expect("`Member`");
        }
        let own = harness.new_channel(&server).await;
        let support = harness.new_channel(&server).await;
        grant_by(&harness, &own, &server.id, &staff.id).await;
        grant_by(&harness, &support, &server.id, SUPPORT).await;

        // The owner names itself: nothing is deleted
        let ticket = mfa_ticket(&harness, &staff_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &staff_session,
            json!({ "owner": staff.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(
            granted_by(&harness, &own).await,
            Some(staff.id.clone()),
            "same owner"
        );
        assert_eq!(
            granted_by(&harness, &support).await,
            Some(SUPPORT.to_string())
        );

        // The handover deletes the creator's own unused grant only
        let ticket = mfa_ticket(&harness, &staff_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &staff_session,
            json!({ "owner": heir.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(
            harness.db.fetch_server(&server.id).await.unwrap().owner,
            heir.id
        );
        assert_eq!(
            granted_by(&harness, &own).await,
            None,
            "the old owner's grant"
        );
        assert_eq!(
            granted_by(&harness, &support).await,
            Some(SUPPORT.to_string()),
            "another account's grant"
        );
    }

    /// S1 amendment 2026-11 ("staff owner"): a server starts with
    /// `owner_is_creator: Some(true)`, and every change to a different
    /// owner stores `Some(false)` in the same write, whoever makes it: the
    /// owner handing over, a staff takeover, or staff naming another staff
    /// account. A write of the current owner keeps it. Controls: the clear
    /// dropped (the handover arm keeps `Some(true)`); the clear made
    /// unconditional (the same-owner arm loses it).
    #[test]
    fn every_change_of_owner_clears_the_creator_flag() {
        crate::util::test::rt().block_on(every_change_of_owner_clears_the_creator_flag_case())
    }

    async fn every_change_of_owner_clears_the_creator_flag_case() {
        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (staff_a_account, staff_a_session, mut staff_a) = harness.new_user().await;
        let (_, _, mut staff_b) = harness.new_user().await;
        for staff in [&mut staff_a, &mut staff_b] {
            staff
                .update(
                    &harness.db,
                    PartialUser {
                        privileged: Some(true),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("staff");
        }

        // The owner names itself: nothing changes, the flag stays
        let (server, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &owner, None)
            .await
            .expect("`Member`");
        assert_eq!(server.owner_is_creator, Some(true), "Server::create");
        assert_eq!(creator_flag(&harness, &server.id).await, Some(true));
        let ticket = mfa_ticket(&harness, &owner_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "owner": owner.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(
            creator_flag(&harness, &server.id).await,
            Some(true),
            "same owner"
        );

        // The owner hands the server to a staff member
        Member::create(&harness.db, &server, &staff_a, None)
            .await
            .expect("`Member`");
        let ticket = mfa_ticket(&harness, &owner_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &owner_session,
            json!({ "owner": staff_a.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let stored = harness.db.fetch_server(&server.id).await.unwrap();
        assert_eq!(stored.owner, staff_a.id);
        assert_eq!(stored.owner_is_creator, Some(false), "owner handover");

        // ... and the new owner naming itself again keeps it cleared
        let ticket = mfa_ticket(&harness, &staff_a_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &server.id,
            &staff_a_session,
            json!({ "owner": staff_a.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(creator_flag(&harness, &server.id).await, Some(false));

        // A staff takeover of another owner's server
        let (taken, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &taken, &staff_a, None)
            .await
            .expect("`Member`");
        let ticket = mfa_ticket(&harness, &staff_a_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &taken.id,
            &staff_a_session,
            json!({ "owner": staff_a.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(
            creator_flag(&harness, &taken.id).await,
            Some(false),
            "takeover"
        );

        // Staff A names staff B the owner of a server neither created
        let (handed, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &handed, &staff_b, None)
            .await
            .expect("`Member`");
        let ticket = mfa_ticket(&harness, &staff_a_account.id).await;
        let (status, body) = edit_with_headers(
            &harness,
            &handed.id,
            &staff_a_session,
            json!({ "owner": staff_b.id }),
            None,
            Some(ticket.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let stored = harness.db.fetch_server(&handed.id).await.unwrap();
        assert_eq!(stored.owner, staff_b.id);
        assert_eq!(stored.owner_is_creator, Some(false), "staff A to staff B");
    }

    // ---- ownership transfer with a protected channel (W2 decision 14) ----

    /// PATCH `body` as `session`, carrying a fresh validated MFA ticket for
    /// `account_id` (the owner gate demands one). Returns the status and the
    /// raw body.
    async fn edit_with_ticket(
        harness: &TestHarness,
        server_id: &str,
        session: &Session,
        account_id: &str,
        body: serde_json::Value,
    ) -> (Status, String) {
        let ticket = MFATicket::new(account_id.to_string(), true);
        ticket.save(&harness.db).await.expect("`MFATicket`");

        let response = harness
            .client
            .patch(format!("/servers/{}", server_id))
            .header(ContentType::JSON)
            .body(body.to_string())
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(Header::new("x-mfa-ticket", ticket.token))
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// The owner cannot hand the server to a member while one of its channels
    /// is protected: 400 `ChannelProtected`, the owner and every other field
    /// in the request unchanged, and no `ServerUpdate` naming the new owner.
    /// A "transfer" to the current owner changes nothing and still succeeds;
    /// its `ServerUpdate` is the marker that proves the negative.
    #[test]
    fn owner_transfer_is_refused_while_a_channel_is_protected() {
        crate::util::test::rt()
            .block_on(owner_transfer_is_refused_while_a_channel_is_protected_case())
    }

    async fn owner_transfer_is_refused_while_a_channel_is_protected_case() {
        let mut harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let server = protected.server;
        assert!(protected.channel.is_protected());
        assert!(server
            .channels
            .contains(&protected.channel.id().to_string()));
        harness.join_server(&server, &member).await;

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": member.id, "name": "Renamed" }),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        let error: serde_json::Value = serde_json::from_str(&body).expect("an error body");
        assert_eq!(error["type"], "ChannelProtected", "{body}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, owner.id, "ownership must not move");
        assert_eq!(stored.name, server.name, "nothing in the request may land");

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": owner.id }),
        )
        .await;
        assert_eq!(
            status,
            Status::Ok,
            "a same-owner transfer is allowed: {body}"
        );

        let owner_id = owner.id.clone();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ServerUpdate { data, .. }
                        if data.owner.as_deref() == Some(owner_id.as_str())
                )
            })
            .await;
        let member_id = member.id.clone();
        harness.assert_no_buffered_event(&server.id, |event| {
            matches!(
                event,
                EventV1::ServerUpdate { data, .. }
                    if data.owner.as_deref() == Some(member_id.as_str())
                        || data.name.as_deref() == Some("Renamed")
            )
        });
    }

    /// C4 (W2 audit): a protected channel missing from `server.channels`
    /// (a plain array any server edit rewrites) still blocks the transfer:
    /// the refusal also walks the channels of the server's entitlements.
    /// Control: the loop over `server.channels` only (the transfer lands).
    #[test]
    fn owner_transfer_is_refused_while_an_unlisted_channel_is_protected() {
        crate::util::test::rt()
            .block_on(owner_transfer_is_refused_while_an_unlisted_channel_is_protected_case())
    }

    async fn owner_transfer_is_refused_while_an_unlisted_channel_is_protected_case() {
        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let protected_id = protected.channel.id().to_string();
        let server = protected.server;
        harness.join_server(&server, &member).await;

        let listed: Vec<String> = server
            .channels
            .iter()
            .filter(|id| **id != protected_id)
            .cloned()
            .collect();
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    channels: Some(listed),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the protected channel drops out of the list");
        let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(!server.channels.contains(&protected_id));
        assert!(harness
            .db
            .fetch_channel(&protected_id)
            .await
            .expect("the channel")
            .is_protected());

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": member.id }),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        let error: serde_json::Value = serde_json::from_str(&body).expect("an error body");
        assert_eq!(error["type"], "ChannelProtected", "{body}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, owner.id, "ownership must not move");
    }

    /// Positive control: the same transfer on a server with only unprotected
    /// channels lands.
    #[test]
    fn owner_transfer_is_allowed_with_no_protected_channel() {
        crate::util::test::rt().block_on(owner_transfer_is_allowed_with_no_protected_channel_case())
    }

    async fn owner_transfer_is_allowed_with_no_protected_channel_case() {
        let mut harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        assert!(!channel.is_protected());
        harness.join_server(&server, &member).await;

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": member.id }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, member.id);

        let member_id = member.id.clone();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ServerUpdate { data, .. }
                        if data.owner.as_deref() == Some(member_id.as_str())
                )
            })
            .await;
    }

    /// A channel id on the server with no channel behind it is skipped, not
    /// an error: the transfer lands.
    #[test]
    fn owner_transfer_is_allowed_with_a_dangling_channel_id() {
        crate::util::test::rt()
            .block_on(owner_transfer_is_allowed_with_a_dangling_channel_id_case())
    }

    async fn owner_transfer_is_allowed_with_a_dangling_channel_id_case() {
        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (server, _) = harness.new_protectable_channel(&owner).await;
        harness.join_server(&server, &member).await;

        let dangling = TestHarness::rand_string();
        let mut channels = server.channels.clone();
        channels.push(dangling.clone());
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    channels: Some(channels),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the dangling channel id is appended");
        let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(server.channels.contains(&dangling));
        assert!(harness.db.fetch_channel(&dangling).await.is_err());

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": member.id }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, member.id);
    }

    /// A member who is not the owner gets the pre-W2 `NotOwner`, the full
    /// body byte-identical whether or not the server has a protected
    /// channel: the refusal must not tell them which it is.
    #[test]
    fn a_non_owner_transfer_answers_the_same_with_or_without_a_protected_channel() {
        crate::util::test::rt().block_on(
            a_non_owner_transfer_answers_the_same_with_or_without_a_protected_channel_case(),
        )
    }

    async fn a_non_owner_transfer_answers_the_same_with_or_without_a_protected_channel_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (member_account, member_session, member) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        assert!(protected.channel.is_protected());
        let (plain_server, plain_channel) = harness.new_protectable_channel(&owner).await;
        assert!(!plain_channel.is_protected());
        harness.join_server(&plain_server, &member).await;

        let mut answers = vec![];
        for server_id in [&protected.server.id, &plain_server.id] {
            let (status, body) = edit_with_ticket(
                &harness,
                server_id,
                &member_session,
                &member_account.id,
                json!({ "owner": member.id }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            let error: serde_json::Value = serde_json::from_str(&body).expect("an error body");
            assert_eq!(error["type"], "NotOwner", "{body}");

            let stored = harness.db.fetch_server(server_id).await.expect("`Server`");
            assert_eq!(stored.owner, owner.id);
            answers.push(body);
        }

        assert_eq!(
            answers[0], answers[1],
            "protected and unprotected must answer byte-identically"
        );
    }

    /// The refusal's position, which the route tests above cannot see: after
    /// the owner check, before any attachment delete or claim and before the
    /// update.
    #[test]
    fn the_transfer_refusal_runs_after_the_owner_check_and_before_any_write() {
        let body = route_body();
        let refusal = "refuse_while_any_channel_is_protected(db, &server).await?;";
        assert_eq!(body.matches(refusal).count(), 1, "{body}");
        let at = body.find(refusal).expect("counted above");

        let owner_check = body
            .find("return Err(create_error!(NotOwner));")
            .unwrap_or_else(|| panic!("the route lost its owner check: {}", body));
        assert!(
            owner_check < at,
            "the owner check must come first: {}",
            body
        );

        for later in [
            "db.mark_attachment_as_deleted(",
            "File::use_server_icon(",
            "File::use_server_banner(",
            ".update(db, partial,",
        ] {
            let write = body
                .find(later)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", later, body));
            assert!(at < write, "the refusal must precede `{}`: {}", later, body);
        }
    }

    /// S5b 6.9: an OPEN Prot goal blocks the transfer the way a protected
    /// channel does (400 `ChannelProtected`, ownership unchanged), with no
    /// channel protected yet; a non-owner still gets `NotOwner`. Once the
    /// goal is closed the same transfer lands. Control: drop the
    /// `refuse_owner_change_with_prot` call (the first transfer lands).
    #[test]
    fn owner_transfer_refused_with_an_open_goal() {
        crate::util::test::rt().block_on(owner_transfer_refused_with_an_open_goal_case())
    }

    async fn owner_transfer_refused_with_an_open_goal_case() {
        use revolt_database::ProtGoal;
        use std::time::{SystemTime, UNIX_EPOCH};
        use ulid::Ulid;

        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (member_account, member_session, member) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        assert!(!channel.is_protected());
        harness.join_server(&server, &member).await;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_millis() as i64;
        let goal = harness
            .db
            .create_prot_goal(&ProtGoal {
                id: Ulid::new().to_string(),
                kind: v0::ProtGoalKind::Launch,
                server_id: server.id.clone(),
                channel_id: None,
                tank_id: None,
                created_by: owner.id.clone(),
                create_nonce: Ulid::new().to_string(),
                slots: 10,
                days: Some(30),
                daily_cost: 40,
                base_daily_cost: None,
                target_prot: 1_200,
                pledged_total: 0,
                state: v0::ProtGoalState::Funding,
                deadline_at: now + 30 * 86_400_000,
                funded_at: None,
                launch_deadline_at: None,
                launched_at: None,
                closed_at: None,
                refund7_done: false,
                open_key: Some(format!("launch:{}", server.id)),
                version: 0,
                created_at: now,
                updated_at: now,
                plan: v0::ProtPlan::Channel,
            })
            .await
            .expect("an open launch goal");

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &member_session,
            &member_account.id,
            json!({ "owner": member.id }),
        )
        .await;
        assert_eq!(status, Status::Forbidden, "{body}");
        let error: serde_json::Value = serde_json::from_str(&body).expect("an error body");
        assert_eq!(error["type"], "NotOwner", "{body}");

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": member.id, "name": "Renamed" }),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        let error: serde_json::Value = serde_json::from_str(&body).expect("an error body");
        assert_eq!(error["type"], "ChannelProtected", "{body}");
        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, owner.id, "ownership must not move");
        assert_eq!(stored.name, server.name, "nothing in the request may land");

        harness
            .db
            .close_prot_goal(&goal.id, v0::ProtGoalState::Cancelled, now)
            .await
            .expect("the goal closes");
        assert!(harness
            .db
            .fetch_open_prot_goals_by_server(&server.id)
            .await
            .expect("the open goals")
            .is_empty());

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": member.id }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, member.id);
    }

    // ---- guest access: the server's own switch ----------------------------

    /// Where the `allow_guests` gates sit in the route. The value tests say
    /// the field is an edit that skips `ManageServer`; this pins what it gets
    /// instead:
    /// - the owner-or-privileged refusal, word for word the one
    ///   `discovery_requested` gets, off the same `is_owner_or_privileged`,
    ///   in which staff count only where they have the staff shortcut;
    /// - then the two refusals that bind the owner and staff too (the
    ///   deployment switch, then the Welcome server), for `Some(true)` only;
    /// - all of it before anything is deleted, claimed or written;
    /// - and the value travels from the request into the partial.
    #[test]
    fn the_route_gates_allow_guests_on_the_owner_before_any_write() {
        let body = route_body();

        assert_eq!(
            body.matches(
                "let is_owner_or_privileged = \
                 user.id == server.owner || staff_shortcut(&user, &server);"
            )
            .count(),
            1,
            "{body}"
        );
        assert_eq!(body.matches("let is_owner_or_privileged").count(), 1, "{body}");

        let owner_gate_for = |field: &str| {
            let gate = [
                "if data.",
                field,
                ".is_some() && !is_owner_or_privileged \u{7b} \
                 return Err(create_error!(NotPrivileged)); \u{7d}",
            ]
            .concat();
            assert_eq!(
                body.matches(gate.as_str()).count(),
                1,
                "`{}` must be refused to anyone but the owner or staff: {}",
                field,
                body
            );
            body.find(gate.as_str()).expect("counted above")
        };
        owner_gate_for("discovery_requested");
        let owner_gate = owner_gate_for("allow_guests");

        const SWITCH: &str = "if data.allow_guests == Some(true) && !server.allow_guests \u{7b} \
             let config = revolt_config::config().await; \
             if !config.features.guests.enabled \u{7b} \
             return Err(create_error!(GuestsDisabled)); \u{7d} \
             if is_welcome_server(&server.id, config.features.welcome_server.as_deref()) \u{7b} \
             return Err(create_error!(GuestNotAllowed)); \u{7d} \u{7d}";
        assert_eq!(body.matches(SWITCH).count(), 1, "{body}");
        let switch = body.find(SWITCH).expect("counted above");
        assert!(owner_gate < switch, "the owner gate must come first: {}", body);
        // The two gates above are the only places the route reads the
        // request's value; everything else goes through the destructure.
        assert_eq!(body.matches("data.allow_guests").count(), 2, "{body}");

        for later in [
            "db.mark_attachment_as_deleted(",
            "File::use_server_icon(",
            "File::use_server_banner(",
            ".update(db, partial,",
        ] {
            let write = body
                .find(later)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", later, body));
            assert!(switch < write, "the guest gates must precede `{}`: {}", later, body);
        }

        // Once in the destructure of the request, once in the partial.
        assert_eq!(
            body.matches("discovery_requested, allow_guests, analytics,").count(),
            2,
            "{body}"
        );
    }

    /// PATCH `body` and return the status and the parsed answer (`Null` when
    /// empty or not JSON)
    async fn edit_answer(
        harness: &TestHarness,
        server_id: &str,
        session: &Session,
        body: serde_json::Value,
    ) -> (Status, serde_json::Value) {
        let (mut status, mut text) =
            edit_with_headers(harness, server_id, session, body.clone(), None, None).await;
        // Five edits of one server are allowed in ten seconds; a test that
        // makes more waits for its turn
        let mut waits = 0;
        while status == Status::TooManyRequests {
            waits += 1;
            assert!(waits <= 5, "still rate limited after five waits");
            let wait = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|answer| answer["retry_after"].as_u64())
                .unwrap_or(1000);
            rocket::tokio::time::sleep(std::time::Duration::from_millis(wait + 50)).await;
            (status, text) =
                edit_with_headers(harness, server_id, session, body.clone(), None, None).await;
        }
        (status, serde_json::from_str(&text).unwrap_or_default())
    }

    async fn stored_allow_guests(harness: &TestHarness, server_id: &str) -> bool {
        harness
            .db
            .fetch_server(server_id)
            .await
            .expect("`Server`")
            .allow_guests
    }

    /// The session of a fresh privileged (staff) account
    async fn new_privileged_session(harness: &TestHarness) -> Session {
        let (_, session, mut admin) = harness.new_user().await;
        admin
            .update(
                &harness.db,
                PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("privileged admin");
        session
    }

    /// With guest access switched on for the deployment (nextest only: the
    /// override is per process), the owner turns the server's switch on and
    /// off again.
    ///
    /// Fails if: an edit naming only `allow_guests` is answered as the no-op,
    /// the value is not stored or not returned, or the change is missing
    /// from the audit log (old and new value, the owner as actor); or saving
    /// the value the server already has records an entry.
    #[test]
    fn the_owner_turns_guest_access_on_and_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.guests.enabled = true;
            })
            .await;
            the_owner_turns_guest_access_on_and_off_case().await
        })
    }

    async fn the_owner_turns_guest_access_on_and_off_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        assert!(!server.allow_guests, "a new server is closed to guests");

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": true }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert_eq!(answer["allow_guests"], true, "{answer}");
        assert!(stored_allow_guests(&harness, &server.id).await);

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert_ne!(answer["allow_guests"], true, "{answer}");
        assert!(!stored_allow_guests(&harness, &server.id).await);

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 2, "{entries:?}");
        for (old, new) in [(false, true), (true, false)] {
            let change = vec![AuditLogChange::new(
                "allow_guests",
                Some(AuditValue::Bool(old)),
                Some(AuditValue::Bool(new)),
            )];
            let entry = entries
                .iter()
                .find(|entry| entry.changes == change)
                .unwrap_or_else(|| panic!("no entry for {old} -> {new}: {entries:?}"));
            assert_eq!(entry.action, AuditLogAction::ServerUpdate);
            assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
            assert_eq!(entry.target, None);
        }

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert_eq!(audit_entries(&harness, &server.id).await.len(), 2);
    }

    /// With guest access switched on for the deployment (nextest only), so
    /// that the refusals below can only come from the owner gate.
    ///
    /// Fails if: a member who really holds `ManageServer` (the rename is the
    /// control), or an account that is not a member at all, sets
    /// `allow_guests` to either value, is refused with anything but the
    /// `NotPrivileged` that `discovery_requested` gives, or carries it in
    /// beside a `ManageServer` field; or a privileged account, which may set
    /// `discovery_requested`, is refused `allow_guests`.
    #[test]
    fn allow_guests_is_the_owners_call_not_manage_server() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.guests.enabled = true;
            })
            .await;
            allow_guests_is_the_owners_call_not_manage_server_case().await
        })
    }

    async fn allow_guests_is_the_owners_call_not_manage_server_case() {
        use revolt_permissions::ChannelPermission;

        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, moderator_session, moderator) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let admin_session = new_privileged_session(&harness).await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &moderator).await;

        // Hand @everyone ManageServer directly, so the member holds it.
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    default_permissions: Some(
                        server.default_permissions | ChannelPermission::ManageServer as i64,
                    ),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the default is updated");

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &moderator_session,
            json!({ "name": "Moderated" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "the member must hold ManageServer: {answer}");

        for session in [&moderator_session, &outsider_session] {
            for body in [
                json!({ "allow_guests": true }),
                json!({ "allow_guests": false }),
                json!({ "discovery_requested": true }),
            ] {
                let (status, answer) =
                    edit_answer(&harness, &server.id, session, body.clone()).await;
                assert_eq!(status, Status::Forbidden, "{body}: {answer}");
                assert_eq!(answer["type"], "NotPrivileged", "{body}: {answer}");
            }
        }

        // A ManageServer field in the same request carries nothing in.
        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &moderator_session,
            json!({ "name": "Carried", "allow_guests": true }),
        )
        .await;
        assert_eq!(status, Status::Forbidden, "{answer}");
        assert_eq!(answer["type"], "NotPrivileged", "{answer}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(!stored.allow_guests);
        assert_eq!(stored.name, "Moderated", "nothing in the request may land");

        // Staff follow the rule `discovery_requested` follows: allowed.
        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &admin_session,
            json!({ "allow_guests": true }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(stored_allow_guests(&harness, &server.id).await);
    }

    /// With `welcome_id` as the Welcome server and guest access switched on
    /// for the deployment (nextest only).
    ///
    /// Fails if: the owner or a privileged account turns `allow_guests` on
    /// for the Welcome server, or is refused with anything but
    /// `GuestNotAllowed`, or the refusal leaves an audit entry; or turning
    /// it off there is refused; or the owner's other server is refused.
    #[test]
    fn allow_guests_is_refused_on_the_welcome_server() {
        crate::util::test::rt().block_on(async {
            let welcome_id = new_welcome_id();
            let configured = welcome_id.clone();
            revolt_config::overwrite_config(move |settings| {
                settings.features.guests.enabled = true;
                settings.features.welcome_server = Some(configured);
            })
            .await;
            allow_guests_is_refused_on_the_welcome_server_case(welcome_id).await
        })
    }

    async fn allow_guests_is_refused_on_the_welcome_server_case(welcome_id: String) {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let admin_session = new_privileged_session(&harness).await;
        let welcome = store_server_as(&harness, &owner, &welcome_id, false).await;
        let (other, _) = harness.new_server(&owner).await;

        for session in [&owner_session, &admin_session] {
            let (status, answer) = edit_answer(
                &harness,
                &welcome.id,
                session,
                json!({ "allow_guests": true, "name": "Open house" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{answer}");
            assert_eq!(answer["type"], "GuestNotAllowed", "{answer}");
        }
        let stored = harness.db.fetch_server(&welcome.id).await.expect("`Server`");
        assert!(!stored.allow_guests);
        assert_eq!(stored.name, welcome.name, "nothing in the request may land");
        assert_eq!(audit_entries(&harness, &welcome.id).await, vec![]);

        // Off is harmless there, also for a row that somehow has it on.
        let (status, answer) = edit_answer(
            &harness,
            &welcome.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");

        harness
            .db
            .update_server(
                &welcome.id,
                &PartialServer {
                    allow_guests: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the switch is forced on in the database");
        assert!(stored_allow_guests(&harness, &welcome.id).await);
        let (status, answer) = edit_answer(
            &harness,
            &welcome.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(!stored_allow_guests(&harness, &welcome.id).await);

        // Control: the same owner, any other server.
        let (status, answer) = edit_answer(
            &harness,
            &other.id,
            &owner_session,
            json!({ "allow_guests": true }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(stored_allow_guests(&harness, &other.id).await);
    }

    /// With guest access switched off for the deployment, which is how it
    /// ships (set explicitly, so a local override file cannot skew it;
    /// nextest only).
    ///
    /// Fails if: the owner or a privileged account turns `allow_guests` on,
    /// or is refused with anything but `GuestsDisabled`, or anything else in
    /// that request lands, or the refusal leaves an audit entry; or turning
    /// it off is refused, for a server that has it off or one that has it on.
    #[test]
    fn allow_guests_cannot_be_turned_on_while_guest_access_is_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.guests.enabled = false;
            })
            .await;
            allow_guests_cannot_be_turned_on_while_guest_access_is_off_case().await
        })
    }

    async fn allow_guests_cannot_be_turned_on_while_guest_access_is_off_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let admin_session = new_privileged_session(&harness).await;
        let (server, _) = harness.new_server(&owner).await;

        for session in [&owner_session, &admin_session] {
            let (status, answer) = edit_answer(
                &harness,
                &server.id,
                session,
                json!({ "allow_guests": true, "name": "Open house" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{answer}");
            assert_eq!(answer["type"], "GuestsDisabled", "{answer}");
        }
        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(!stored.allow_guests);
        assert_eq!(stored.name, "Test Server", "nothing in the request may land");
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);

        // Off is always allowed. Here it changes nothing, so records nothing.
        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(!stored_allow_guests(&harness, &server.id).await);
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);

        // A server that opted in before the switch went off can still opt out.
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    allow_guests: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the switch is forced on in the database");
        assert!(stored_allow_guests(&harness, &server.id).await);

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(!stored_allow_guests(&harness, &server.id).await);

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(
            entries[0].changes,
            vec![AuditLogChange::new(
                "allow_guests",
                Some(AuditValue::Bool(true)),
                Some(AuditValue::Bool(false)),
            )]
        );
    }

    // ---- guest access: a guest never owns a server -------------------------

    /// The whole transfer block, word for word: the target must be a member,
    /// then not a bot, then not a guest, and only then is the creator flag
    /// cleared (a different owner only) and the owner written into `server`
    /// and the partial. That one in-place owner write is the only one in
    /// the route, the creator flag is only ever cleared, and the block sits
    /// ahead of the update.
    #[test]
    fn the_transfer_refuses_a_guest_right_after_the_bot_check() {
        let body = route_body();
        const TRANSFER: &str = "if let Some(owner) = owner \u{7b} \
             let owner_reference = Reference::from_unchecked(&owner); \
             owner_reference.as_member(db, &server.id).await?; \
             let owner_user = owner_reference.as_user(db).await?; \
             if owner_user.bot.is_some() \u{7b} \
             return Err(create_error!(InvalidOperation)); \u{7d} \
             if owner_user.is_guest() \u{7b} \
             return Err(create_error!(GuestNotAllowed)); \u{7d} \
             if owner != server.owner \u{7b} \
             if server.owner_is_creator == Some(true) \u{7b} \
             end_unused_grants(db, &server.id, &server.owner).await?; \u{7d} \
             partial.owner_is_creator = Some(false); \
             server.owner_is_creator = Some(false); \u{7d} \
             server.owner = owner; \
             partial.owner = Some(server.owner.clone()); \u{7d}";

        assert_eq!(
            body.matches(TRANSFER).count(),
            1,
            "the guest refusal must directly follow the bot refusal: {body}"
        );
        assert_eq!(body.matches("server.owner = ").count(), 1, "{body}");
        assert_eq!(body.matches("owner_user.is_guest()").count(), 1, "{body}");
        // Two writes of the flag, and the two checks that the old owner
        // created the server (before and after the owner write).
        assert_eq!(body.matches("owner_is_creator").count(), 4, "{body}");
        assert_eq!(
            body.matches("owner_is_creator = Some(true)").count(),
            0,
            "{body}"
        );

        let transfer = body.find(TRANSFER).expect("counted above");
        let update = body
            .find(".update(db, partial,")
            .unwrap_or_else(|| panic!("the route lost its update: {}", body));
        assert!(transfer < update, "the transfer must precede the update: {}", body);
    }

    /// A new member of `server` whose account is then marked as a guest of
    /// it, running out at `expires_at`. Returns the user as stored.
    ///
    /// The account joins while it is still an ordinary one: `Member::create`
    /// refuses a guest while guest access is switched off, and nothing
    /// creates a guest yet.
    async fn new_guest_member(
        harness: &TestHarness,
        server: &Server,
        expires_at: iso8601_timestamp::Timestamp,
    ) -> User {
        let (_, _, mut user) = harness.new_user().await;
        harness.join_server(server, &user).await;

        user.update(
            &harness.db,
            PartialUser {
                guest: Some(GuestInfo {
                    expires_at,
                    server: server.id.clone(),
                    upgrading: None,
                }),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the guest mark on the user");

        // Read back, so a mark the driver dropped fails here and not as a
        // transfer that went through
        let stored = harness.db.fetch_user(&user.id).await.expect("`User`");
        assert!(stored.is_guest(), "the guest mark must be stored");
        stored
    }

    /// Whatever the deployment's guest switch says (the refusal does not
    /// read it).
    ///
    /// Fails if: the owner, holding a valid MFA ticket, hands the server to
    /// a member whose account is a guest, live or run out; or the refusal is
    /// anything but 403 `GuestNotAllowed`; or the owner moves, anything else
    /// in that request lands, or the refusal leaves an audit entry. Control:
    /// the same request naming an ordinary member lands and is recorded.
    #[test]
    fn ownership_cannot_be_transferred_to_a_guest() {
        crate::util::test::rt().block_on(ownership_cannot_be_transferred_to_a_guest_case())
    }

    async fn ownership_cannot_be_transferred_to_a_guest_case() {
        use iso8601_timestamp::{Duration, Timestamp};

        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let (_, _, heir) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &heir).await;

        let in_an_hour = Timestamp::now_utc()
            .checked_add(Duration::hours(1))
            .unwrap();
        let live = new_guest_member(&harness, &server, in_an_hour).await;
        let lapsed = new_guest_member(&harness, &server, Timestamp::UNIX_EPOCH).await;
        assert!(!live.guest_expired());
        assert!(lapsed.guest_expired());

        for guest in [&live, &lapsed] {
            let (status, body) = edit_with_ticket(
                &harness,
                &server.id,
                &owner_session,
                &owner_account.id,
                json!({ "owner": guest.id, "name": "Handed over" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            let error: serde_json::Value = serde_json::from_str(&body).expect("an error body");
            assert_eq!(error["type"], "GuestNotAllowed", "{body}");
        }

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, owner.id, "ownership must not move");
        assert_eq!(stored.name, "Test Server", "nothing in the request may land");
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);

        // Control: the same request, naming an ordinary member.
        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &owner_session,
            &owner_account.id,
            json!({ "owner": heir.id, "name": "Handed over" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.owner, heir.id);
        assert_eq!(stored.name, "Handed over");

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 2, "{entries:?}");
        let transfer = entries
            .iter()
            .find(|entry| entry.action == AuditLogAction::ServerOwnerTransfer)
            .unwrap_or_else(|| panic!("no transfer entry: {entries:?}"));
        assert_eq!(transfer.actor.as_deref(), Some(owner.id.as_str()));
        assert_eq!(transfer.target.as_deref(), Some(heir.id.as_str()));
    }

    // ---- guest access: re-sending the stored switch -------------------------

    /// With guest access switched off for the deployment (set explicitly;
    /// nextest only), a server that opted in while it was on.
    ///
    /// Fails if: an edit that sends `allow_guests: true` back for that
    /// server is refused, or loses the other field it carries, or records a
    /// change of the switch. Control: a server that has the switch off is
    /// still refused, with `GuestsDisabled`.
    #[test]
    fn resending_the_stored_switch_is_not_refused_while_guest_access_is_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.guests.enabled = false;
            })
            .await;
            resending_the_stored_switch_is_not_refused_while_guest_access_is_off_case().await
        })
    }

    async fn resending_the_stored_switch_is_not_refused_while_guest_access_is_off_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (closed, _) = harness.new_server(&owner).await;
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    allow_guests: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the switch is forced on in the database");

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": true, "name": "Kept open" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(stored.allow_guests);
        assert_eq!(stored.name, "Kept open", "the other field must land");

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(
            entries[0].changes,
            vec![AuditLogChange::new(
                "name",
                Some(AuditValue::String("Test Server".to_string())),
                Some(AuditValue::String("Kept open".to_string())),
            )]
        );

        // Control: turning it on is still refused.
        let (status, answer) = edit_answer(
            &harness,
            &closed.id,
            &owner_session,
            json!({ "allow_guests": true, "name": "Open house" }),
        )
        .await;
        assert_eq!(status, Status::Forbidden, "{answer}");
        assert_eq!(answer["type"], "GuestsDisabled", "{answer}");
        let stored = harness.db.fetch_server(&closed.id).await.expect("`Server`");
        assert!(!stored.allow_guests);
        assert_eq!(stored.name, "Test Server", "nothing in the request may land");
    }

    // ---- guest access: turning it off removes the guests --------------------

    /// Where the removal sits in the route, word for word: asked for by the
    /// request's own value (through the destructure, so the two pinned reads
    /// of `data.allow_guests` stay the only ones) and by the server as
    /// stored after the update; after the update and its audit record;
    /// ahead of the voice re-sync; its error kept and answered last.
    /// Controls: the removal moved above the update or below the re-sync;
    /// its error returned on the spot or dropped.
    #[test]
    fn the_route_removes_guests_once_the_edit_is_recorded() {
        const REMOVAL: &str = "let guests_removed = if allow_guests == Some(false) && \
             !server.allow_guests \u{7b} \
             remove_server_guests(db, voice_client, &server, &user.id).await \
             \u{7d} else \u{7b} Ok(()) \u{7d};";
        const TAIL: &str = "guests_removed?; Ok(Json(server.into())) \u{7d}";

        let body = route_body();
        assert_eq!(body.matches("remove_server_guests(").count(), 1, "{body}");
        assert_eq!(body.matches("guests_removed").count(), 2, "{body}");

        let mut previous = 0;
        for step in [
            ".update(db, partial,",
            "record_audit_entries(db, &user, &server_before_edit, &server, reason).await;",
            REMOVAL,
            "sync_afk_designation_change(",
            TAIL,
        ] {
            assert_eq!(body.matches(step).count(), 1, "`{step}` once: {body}");
            let at = body.find(step).expect("counted above");
            assert!(previous < at, "`{}` is out of order: {}", step, body);
            previous = at;
        }
        assert!(body.ends_with(TAIL), "the kept error is answered last: {}", body);
    }

    /// A message stored as it is, with no send path and no events. Returns
    /// its id.
    #[allow(clippy::disallowed_methods)] // a test fixture, stored directly
    async fn stored_message(harness: &TestHarness, channel: &str, author: &str) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_message(&revolt_database::Message {
                id: id.clone(),
                channel: channel.to_string(),
                author: author.to_string(),
                content: Some("guest check".to_string()),
                ..Default::default()
            })
            .await
            .expect("message");
        id
    }

    /// Whether nothing is left of a guest: user row, account, session,
    /// member row
    async fn guest_is_gone(harness: &TestHarness, server_id: &str, guest: &User) -> bool {
        harness.db.fetch_user(&guest.id).await.is_err()
            && harness.db.fetch_account(&guest.id).await.is_err()
            && harness
                .db
                .fetch_sessions(&guest.id)
                .await
                .expect("the sessions read")
                .is_empty()
            && harness
                .db
                .fetch_member(server_id, &guest.id)
                .await
                .is_err()
    }

    /// Every entry of `server_id` with this action
    async fn entries_of(
        harness: &TestHarness,
        server_id: &str,
        action: AuditLogAction,
    ) -> Vec<AuditLogEntry> {
        audit_entries(harness, server_id)
            .await
            .into_iter()
            .filter(|entry| entry.action == action)
            .collect()
    }

    /// With guest access switched on for the deployment (nextest only).
    ///
    /// Fails if: the owner turns `allow_guests` off and a guest of that
    /// server keeps its user row, account, session, member row or messages;
    /// or the switch is not stored off; or the two removals are not in the
    /// audit log in the owner's name with their message counts; or a guest
    /// of another server, or a member's message, is touched; or asking for
    /// off again, for a server that is off already, leaves a guest behind.
    #[test]
    fn turning_guest_access_off_removes_the_guests_of_that_server() {
        crate::util::test::rt().block_on(async {
            crate::util::test::guests_on().await;
            turning_guest_access_off_removes_the_guests_of_that_server_case().await
        })
    }

    async fn turning_guest_access_off_removes_the_guests_of_that_server_case() {
        use crate::util::test::new_guest;

        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (other, _) = harness.new_server(&owner).await;
        let channel = harness.new_channel(&server).await;
        harness.join_server(&server, &member).await;

        let (first, _) = new_guest(&harness.db, &server).await;
        let (second, _) = new_guest(&harness.db, &server).await;
        let (bystander, bystander_session) = new_guest(&harness.db, &other).await;
        assert!(
            stored_allow_guests(&harness, &server.id).await,
            "precondition: the server takes guests"
        );

        let first_messages = [
            stored_message(&harness, channel.id(), &first.id).await,
            stored_message(&harness, channel.id(), &first.id).await,
        ];
        let second_message = stored_message(&harness, channel.id(), &second.id).await;
        let member_message = stored_message(&harness, channel.id(), &member.id).await;

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(
            !stored_allow_guests(&harness, &server.id).await,
            "the server is saved with guest access off"
        );

        for guest in [&first, &second] {
            assert!(
                guest_is_gone(&harness, &server.id, guest).await,
                "nothing may be left of guest {}",
                guest.id
            );
        }
        for id in first_messages.iter().chain([&second_message]) {
            assert!(
                harness.db.fetch_message(id).await.is_err(),
                "a removed guest's message must be deleted"
            );
        }
        harness
            .db
            .fetch_message(&member_message)
            .await
            .expect("a member's message is not touched");

        // The other server and its guest are left alone.
        let kept = harness
            .db
            .fetch_user(&bystander.id)
            .await
            .expect("the guest of another server stays");
        assert!(kept.is_guest() && !kept.guest_expired(), "{:?}", kept.guest);
        harness
            .db
            .fetch_session(&bystander_session.id)
            .await
            .expect("the session of another server's guest stays");
        assert!(stored_allow_guests(&harness, &other.id).await);
        assert_eq!(
            entries_of(&harness, &other.id, AuditLogAction::GuestRemove).await,
            vec![]
        );

        // One entry per guest, in the owner's name, beside the edit's own.
        let removals = entries_of(&harness, &server.id, AuditLogAction::GuestRemove).await;
        assert_eq!(removals.len(), 2, "{removals:?}");
        for (guest, count) in [(&first, 2), (&second, 1)] {
            let removal = removals
                .iter()
                .find(|entry| entry.target.as_deref() == Some(guest.id.as_str()))
                .unwrap_or_else(|| panic!("no removal of {}: {:?}", guest.id, removals));
            assert_eq!(removal.actor.as_deref(), Some(owner.id.as_str()));
            assert_eq!(removal.count, Some(count), "{removal:?}");
            assert_eq!(
                removal.changes.first(),
                Some(&AuditLogChange::new(
                    "cause",
                    None,
                    Some(AuditValue::String("guests_turned_off".to_string()))
                )),
                "{removal:?}"
            );
        }
        let updates = entries_of(&harness, &server.id, AuditLogAction::ServerUpdate).await;
        assert_eq!(updates.len(), 1, "{updates:?}");
        assert_eq!(
            updates[0].changes,
            vec![AuditLogChange::new(
                "allow_guests",
                Some(AuditValue::Bool(true)),
                Some(AuditValue::Bool(false)),
            )]
        );

        // A guest still there although the server is stored as off (an
        // earlier edit whose removal did not get that far): asking for off
        // again removes it, and records no second change of the switch.
        let (late, _) = new_guest(&harness.db, &server).await;
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    allow_guests: Some(false),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the switch is put back off in the database");
        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "allow_guests": false }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert!(
            guest_is_gone(&harness, &server.id, &late).await,
            "asking for off again must remove a guest that was left behind"
        );
        assert_eq!(
            entries_of(&harness, &server.id, AuditLogAction::GuestRemove)
                .await
                .len(),
            3
        );
        assert_eq!(
            entries_of(&harness, &server.id, AuditLogAction::ServerUpdate)
                .await
                .len(),
            1
        );
    }

    // ---- guest access: the guest voice channel ------------------------------

    /// Setting the guest voice channel, or removing it, needs `ManageServer`
    /// on its own, like the AFK channel: this route has no membership check,
    /// so without it any account could repoint where another server's guests
    /// land. A field with its own gate beside it waives nothing.
    #[test]
    fn the_guest_voice_channel_needs_manage_server_on_its_own() {
        for body in [
            json!({ "guest_voice_channel": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            json!({ "remove": ["GuestVoiceChannel"] }),
            json!({ "allow_guests": true, "guest_voice_channel": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
        ] {
            assert_eq!(
                authorization(body.clone()),
                super::EditAuthorization::ManageServer,
                "{body} must need ManageServer"
            );
        }
    }

    /// Setting and removing the guest voice channel in one edit is refused,
    /// as it is for the AFK channel; either on its own is not.
    #[test]
    fn guest_voice_channel_set_and_remove_in_one_edit_is_refused() {
        let data: v0::DataEditServer = serde_json::from_value(json!({
            "name": "Somewhere",
            "guest_voice_channel": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "remove": ["GuestVoiceChannel"]
        }))
        .expect("`DataEditServer`");
        let error = super::validate_guest_voice_edit(&data)
            .expect_err("set-and-remove of one field must be refused");
        assert!(matches!(error.error_type, ErrorType::InvalidOperation));

        for body in [
            json!({}),
            json!({ "guest_voice_channel": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
            json!({ "remove": ["GuestVoiceChannel"] }),
            json!({
                "guest_voice_channel": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "remove": ["AfkChannel"]
            }),
        ] {
            let data: v0::DataEditServer =
                serde_json::from_value(body.clone()).expect("`DataEditServer`");
            assert!(super::validate_guest_voice_edit(&data).is_ok(), "{}", body);
        }
    }

    /// The AFK channel the guest voice channel is judged against is the one
    /// the edit leaves behind, not the one the server has now.
    #[test]
    fn the_afk_channel_as_an_edit_leaves_it() {
        const OLD: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        const NEW: &str = "01BX5ZZKBKACTAV9WEVGEMMVRZ";

        for (current, body, expected) in [
            (None, json!({}), None),
            (Some(OLD), json!({ "name": "Somewhere" }), Some(OLD)),
            (None, json!({ "afk_channel_id": NEW }), Some(NEW)),
            (Some(OLD), json!({ "afk_channel_id": NEW }), Some(NEW)),
            (Some(OLD), json!({ "remove": ["AfkChannel"] }), None),
            (Some(OLD), json!({ "remove": ["GuestVoiceChannel"] }), Some(OLD)),
        ] {
            let data: v0::DataEditServer =
                serde_json::from_value(body.clone()).expect("`DataEditServer`");
            assert_eq!(
                super::afk_channel_after_edit(current, &data).as_deref(),
                expected,
                "{body}"
            );
        }
    }

    /// Where the guest voice channel is checked in the route: after the
    /// `ManageServer` decision, before anything is deleted, claimed or
    /// written, against the server as the edit leaves it; and the value
    /// travels from the request into the partial.
    #[test]
    fn the_route_validates_the_guest_voice_channel_before_any_write() {
        const RESOLVE: &str = "Server::validate_guest_voice_channel(db, &server_as_edited, \
             guest_voice_channel).await?;";

        let body = route_body();
        let gate = body
            .find("match edit_authorization(&data)")
            .unwrap_or_else(|| panic!("the route lost its gate: {}", body));

        for check in ["validate_guest_voice_edit(&data)?;", RESOLVE] {
            assert_eq!(body.matches(check).count(), 1, "`{check}` once: {body}");
            let at = body.find(check).expect("counted above");
            assert!(gate < at, "the gate must precede `{}`: {}", check, body);
            for later in [
                "db.mark_attachment_as_deleted(",
                "File::use_server_icon(",
                "File::use_server_banner(",
                ".update(db, partial,",
            ] {
                let write = body
                    .find(later)
                    .unwrap_or_else(|| panic!("the route lost `{}`: {}", later, body));
                assert!(at < write, "`{}` must precede `{}`: {}", check, later, body);
            }
        }
        assert_eq!(
            body.matches("Server::validate_guest_voice_channel(").count(),
            1,
            "{body}"
        );

        // Once in the destructure of the request, once in the partial.
        assert_eq!(
            body.matches("afk_timeout, guest_voice_channel, owner").count(),
            2,
            "{body}"
        );
    }

    /// A new channel of the server, with or without voice, made from the
    /// stored server so its channel list is never written from a stale copy.
    ///
    /// The voice channel is one that can be the guest voice channel: its
    /// calls are not encrypted and it is open to guests.
    async fn new_server_channel(
        harness: &TestHarness,
        server_id: &str,
        voice: bool,
    ) -> revolt_database::Channel {
        new_channel_with_voice(
            harness,
            server_id,
            voice.then(|| v0::VoiceInformation {
                e2ee_mode: Some(v0::VoiceE2eeMode::Open),
                allow_guests: Some(true),
                ..Default::default()
            }),
        )
        .await
    }

    /// A new channel of the server with these voice settings, stored as
    /// they are given
    async fn new_channel_with_voice(
        harness: &TestHarness,
        server_id: &str,
        voice: Option<v0::VoiceInformation>,
    ) -> revolt_database::Channel {
        let mut server = harness.db.fetch_server(server_id).await.expect("`Server`");
        revolt_database::Channel::create_server_channel(
            &harness.db,
            &mut server,
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: if voice.is_some() { "Voice" } else { "Text" }.to_string(),
                voice,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("channel")
    }

    async fn stored_guest_voice_channel(harness: &TestHarness, server_id: &str) -> Option<String> {
        harness
            .db
            .fetch_server(server_id)
            .await
            .expect("`Server`")
            .guest_voice_channel
    }

    /// The guest voice channel as one audit change
    fn guest_voice_change(old: Option<&str>, new: Option<&str>) -> Vec<AuditLogChange> {
        let text = |value: Option<&str>| value.map(|id| AuditValue::String(id.to_string()));
        vec![AuditLogChange::new(
            "guest_voice_channel",
            text(old),
            text(new),
        )]
    }

    /// With guest access switched off for the deployment, as it ships: the
    /// guest voice channel can be set all the same, since nothing reads it.
    ///
    /// Fails if: a text channel, a voice channel guests cannot join calls in
    /// (the default settings, or unencrypted with guests left off), the AFK
    /// channel, a channel of another
    /// server, an id with no channel, one channel named as both AFK and
    /// guest voice channel, or a set-and-remove is accepted, stores
    /// anything or leaves an audit entry; or a member without `ManageServer`
    /// or an outsider sets or removes it; or the owner cannot set, replace
    /// and remove it, with the value stored, returned and recorded.
    #[test]
    fn the_guest_voice_channel_takes_only_a_voice_channel_of_the_server() {
        crate::util::test::rt()
            .block_on(the_guest_voice_channel_takes_only_a_voice_channel_of_the_server_case())
    }

    async fn the_guest_voice_channel_takes_only_a_voice_channel_of_the_server_case() {
        assert!(
            !revolt_config::config().await.features.guests.enabled,
            "run with guest access off, as it ships"
        );

        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (elsewhere, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &member).await;

        let lobby = new_server_channel(&harness, &server.id, true).await;
        let second = new_server_channel(&harness, &server.id, true).await;
        let afk = new_server_channel(&harness, &server.id, true).await;
        let text = new_server_channel(&harness, &server.id, false).await;
        let foreign = new_server_channel(&harness, &elsewhere.id, true).await;
        // Voice channels of this server that guests cannot join calls in.
        let plain =
            new_channel_with_voice(&harness, &server.id, Some(v0::VoiceInformation::default()))
                .await;
        let no_guests = new_channel_with_voice(
            &harness,
            &server.id,
            Some(v0::VoiceInformation {
                e2ee_mode: Some(v0::VoiceE2eeMode::Open),
                ..Default::default()
            }),
        )
        .await;
        // Stored directly: the AFK channel's own route rules are not what
        // is under test here.
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    afk_channel_id: Some(afk.id().to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the AFK channel is set in the database");

        for (body, kind) in [
            (json!({ "guest_voice_channel": text.id() }), "InvalidProperty"),
            (json!({ "guest_voice_channel": plain.id() }), "InvalidProperty"),
            (json!({ "guest_voice_channel": no_guests.id() }), "InvalidProperty"),
            (json!({ "guest_voice_channel": afk.id() }), "InvalidProperty"),
            (json!({ "guest_voice_channel": foreign.id() }), "UnknownChannel"),
            (
                json!({ "guest_voice_channel": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }),
                "UnknownChannel",
            ),
            (
                json!({ "guest_voice_channel": lobby.id(), "remove": ["GuestVoiceChannel"] }),
                "InvalidOperation",
            ),
            (
                json!({ "guest_voice_channel": second.id(), "afk_channel_id": second.id() }),
                "InvalidProperty",
            ),
        ] {
            let (status, answer) =
                edit_answer(&harness, &server.id, &owner_session, body.clone()).await;
            assert_ne!(status, Status::Ok, "{body}: {answer}");
            assert_eq!(answer["type"], kind, "{body}: {answer}");
        }

        for session in [&member_session, &outsider_session] {
            for body in [
                json!({ "guest_voice_channel": lobby.id() }),
                json!({ "remove": ["GuestVoiceChannel"] }),
            ] {
                let (status, answer) =
                    edit_answer(&harness, &server.id, session, body.clone()).await;
                assert_eq!(status, Status::Forbidden, "{body}: {answer}");
                assert_eq!(answer["type"], "MissingPermission", "{body}: {answer}");
            }
        }

        assert_eq!(stored_guest_voice_channel(&harness, &server.id).await, None);
        assert_eq!(audit_entries(&harness, &server.id).await, vec![]);

        // Set, replaced and removed by the owner.
        let mut expected = vec![];
        for (body, old, new) in [
            (
                json!({ "guest_voice_channel": lobby.id() }),
                None,
                Some(lobby.id()),
            ),
            (
                json!({ "guest_voice_channel": second.id() }),
                Some(lobby.id()),
                Some(second.id()),
            ),
            (
                json!({ "remove": ["GuestVoiceChannel"] }),
                Some(second.id()),
                None,
            ),
        ] {
            let (status, answer) =
                edit_answer(&harness, &server.id, &owner_session, body.clone()).await;
            assert_eq!(status, Status::Ok, "{body}: {answer}");
            assert_eq!(
                answer.get("guest_voice_channel").and_then(|id| id.as_str()),
                new,
                "{body}: {answer}"
            );
            assert_eq!(
                stored_guest_voice_channel(&harness, &server.id)
                    .await
                    .as_deref(),
                new,
                "{body}"
            );
            expected.push(guest_voice_change(old, new));
        }

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), expected.len(), "{entries:?}");
        for changes in expected {
            let entry = entries
                .iter()
                .find(|entry| entry.changes == changes)
                .unwrap_or_else(|| panic!("no entry for {:?}: {:?}", changes, entries));
            assert_eq!(entry.action, AuditLogAction::ServerUpdate);
            assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
        }
    }

    /// Fails if: making the stored guest voice channel the server's AFK
    /// channel is refused, or leaves it as the guest voice channel too, or
    /// the clear is missing from the answer or the audit entry.
    // Compile-only without RabbitMQ and Redis: the AFK re-sync reads the
    // voice state.
    #[test]
    fn making_the_guest_voice_channel_the_afk_channel_clears_it() {
        crate::util::test::rt()
            .block_on(making_the_guest_voice_channel_the_afk_channel_clears_it_case())
    }

    async fn making_the_guest_voice_channel_the_afk_channel_clears_it_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let lobby = new_server_channel(&harness, &server.id, true).await;
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    guest_voice_channel: Some(lobby.id().to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the guest voice channel is set in the database");

        let (status, answer) = edit_answer(
            &harness,
            &server.id,
            &owner_session,
            json!({ "afk_channel_id": lobby.id() }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert_eq!(answer["afk_channel_id"], lobby.id(), "{answer}");
        assert_eq!(answer.get("guest_voice_channel"), None, "{answer}");

        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.afk_channel_id.as_deref(), Some(lobby.id()));
        assert_eq!(stored.guest_voice_channel, None);

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(
            entries[0]
                .changes
                .contains(&guest_voice_change(Some(lobby.id()), None)[0]),
            "{:?}",
            entries
        );
    }

    /// With `welcome_id` as the Welcome server (nextest only).
    ///
    /// Fails if: the owner or a privileged account gives the Welcome server
    /// a guest voice channel, or is refused with anything but
    /// `GuestNotAllowed`, or anything else in that request lands, or the
    /// refusal leaves an audit entry; or removing one there is refused; or
    /// the owner's other server is refused.
    #[test]
    fn the_guest_voice_channel_is_refused_on_the_welcome_server() {
        crate::util::test::rt().block_on(async {
            let welcome_id = new_welcome_id();
            let configured = welcome_id.clone();
            revolt_config::overwrite_config(move |settings| {
                settings.features.welcome_server = Some(configured);
            })
            .await;
            the_guest_voice_channel_is_refused_on_the_welcome_server_case(welcome_id).await
        })
    }

    async fn the_guest_voice_channel_is_refused_on_the_welcome_server_case(welcome_id: String) {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let admin_session = new_privileged_session(&harness).await;
        let welcome = store_server_as(&harness, &owner, &welcome_id, false).await;
        let (other, _) = harness.new_server(&owner).await;
        let welcome_voice = new_server_channel(&harness, &welcome.id, true).await;
        let other_voice = new_server_channel(&harness, &other.id, true).await;

        for session in [&owner_session, &admin_session] {
            let (status, answer) = edit_answer(
                &harness,
                &welcome.id,
                session,
                json!({ "guest_voice_channel": welcome_voice.id(), "name": "Open house" }),
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{answer}");
            assert_eq!(answer["type"], "GuestNotAllowed", "{answer}");
        }
        let stored = harness.db.fetch_server(&welcome.id).await.expect("`Server`");
        assert_eq!(stored.guest_voice_channel, None);
        assert_eq!(stored.name, welcome.name, "nothing in the request may land");
        assert_eq!(audit_entries(&harness, &welcome.id).await, vec![]);

        // Removing is harmless there, for a row that somehow has one.
        harness
            .db
            .update_server(
                &welcome.id,
                &PartialServer {
                    guest_voice_channel: Some(welcome_voice.id().to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the guest voice channel is forced in the database");
        let (status, answer) = edit_answer(
            &harness,
            &welcome.id,
            &owner_session,
            json!({ "remove": ["GuestVoiceChannel"] }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert_eq!(stored_guest_voice_channel(&harness, &welcome.id).await, None);

        // Control: the same owner, any other server.
        let (status, answer) = edit_answer(
            &harness,
            &other.id,
            &owner_session,
            json!({ "guest_voice_channel": other_voice.id() }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{answer}");
        assert_eq!(
            stored_guest_voice_channel(&harness, &other.id)
                .await
                .as_deref(),
            Some(other_voice.id())
        );
    }

    // ---- a Protected server ------------------------------------------------

    use super::protected_server_fixture::new_protected_server;

    /// Every setting a Protected server does not have, one at a time and
    /// beside an allowed one, by which of the two questions refuses it. The
    /// same request is not refused by either for an ordinary server, and
    /// taking the setting away is not refused for a Protected one. Control:
    /// any one of the terms dropped, or either `protected_mode` test.
    #[test]
    fn a_protected_server_refuses_the_settings_it_does_not_have() {
        const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

        let ordinary: Server = serde_json::from_value(json!({
            "_id": "01ARZ3NDEKTSV4RRFFQ69G5FAS",
            "owner": "01ARZ3NDEKTSV4RRFFQ69G5FAO",
            "name": "S",
            "channels": [],
            "default_permissions": 0,
        }))
        .expect("`Server`");
        let protected = Server {
            protected_mode: true,
            ..ordinary.clone()
        };
        let answers = |server: &Server, body: &serde_json::Value| {
            let data: v0::DataEditServer =
                serde_json::from_value(body.clone()).expect("`DataEditServer`");
            (
                super::refuse_manager_settings_if_protected(server, &data)
                    .err()
                    .map(|error| error.error_type),
                super::refuse_owner_settings_if_protected(server, &data)
                    .err()
                    .map(|error| error.error_type),
            )
        };

        for body in [
            json!({ "afk_channel_id": ID }),
            json!({ "afk_timeout": 300 }),
            json!({ "afk_channel_id": ID, "afk_timeout": 300, "name": "Renamed" }),
            json!({ "guest_voice_channel": ID }),
            json!({ "system_messages": { "user_joined": ID } }),
            json!({ "system_messages": { "user_left": ID } }),
            json!({ "system_messages": { "user_kicked": ID } }),
            json!({ "system_messages": { "user_banned": ID } }),
        ] {
            assert!(
                matches!(
                    answers(&protected, &body),
                    (Some(ErrorType::InvalidOperation), None)
                ),
                "{body}"
            );
            assert!(matches!(answers(&ordinary, &body), (None, None)), "{body}");
        }

        for body in [
            json!({ "allow_guests": true }),
            json!({ "discoverable": true }),
            json!({ "discovery_requested": true }),
            json!({ "discovery_requested": true, "name": "Renamed" }),
        ] {
            assert!(
                matches!(
                    answers(&protected, &body),
                    (None, Some(ErrorType::InvalidOperation))
                ),
                "{body}"
            );
            assert!(matches!(answers(&ordinary, &body), (None, None)), "{body}");
        }

        let transfer = json!({ "owner": ID });
        assert!(matches!(
            answers(&protected, &transfer),
            (None, Some(ErrorType::ChannelProtected))
        ));
        assert!(matches!(answers(&ordinary, &transfer), (None, None)));

        for body in [
            json!({ "owner": protected.owner }),
            json!({ "allow_guests": false }),
            json!({ "discoverable": false }),
            json!({ "discovery_requested": false }),
            json!({ "system_messages": {} }),
            json!({
                "remove": ["AfkChannel", "AfkTimeout", "GuestVoiceChannel", "SystemMessages"]
            }),
            json!({ "name": "Renamed", "description": "About", "flags": 1, "analytics": true }),
        ] {
            for server in [&protected, &ordinary] {
                assert!(matches!(answers(server, &body), (None, None)), "{body}");
            }
        }
    }

    /// Where the route asks: the `ManageServer` settings right after the
    /// permission check, the owner's right after the last of their gates, each
    /// once and before anything is written. Control: either call dropped, or
    /// moved ahead of its gate.
    #[test]
    fn the_route_refuses_protected_server_settings_after_the_gates() {
        let body = route_body();
        const MANAGER: &str = "EditAuthorization::FieldGatesOnly => \u{7b}\u{7d} \u{7d} \
             refuse_manager_settings_if_protected(&server, &data)?;";
        const OWNER: &str = "if data.allow_guests.is_some() && !is_owner_or_privileged \u{7b} \
             return Err(create_error!(NotPrivileged)); \u{7d} \
             refuse_owner_settings_if_protected(&server, &data)?;";

        for (asked, name) in [
            (MANAGER, "refuse_manager_settings_if_protected("),
            (OWNER, "refuse_owner_settings_if_protected("),
        ] {
            assert_eq!(body.matches(asked).count(), 1, "{asked}: {body}");
            assert_eq!(body.matches(name).count(), 1, "{name}: {body}");
        }
        let owner = body.find(OWNER).expect("counted above");
        for gate in [
            "return Err(create_error!(NotOwner));",
            "match data.discoverable",
            "if data.discovery_requested.is_some()",
        ] {
            let at = body
                .find(gate)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", gate, body));
            assert!(at < owner, "`{}` must come first: {}", gate, body);
        }
        for later in [
            "end_unused_grants(",
            "db.mark_attachment_as_deleted(",
            "File::use_server_icon(",
            "File::use_server_banner(",
            ".update(db, partial,",
        ] {
            let write = body
                .find(later)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", later, body));
            assert!(
                owner < write,
                "the refusals must precede `{}`: {}",
                later,
                body
            );
        }
    }

    /// The owner of a Protected server, over HTTP: each setting is refused
    /// with the server unchanged, whatever else the request carries.
    /// Control: `refuse_manager_settings_if_protected` or
    /// `refuse_owner_settings_if_protected` answering `Ok` always.
    #[test]
    fn the_owner_of_a_protected_server_cannot_turn_them_on() {
        crate::util::test::rt().block_on(the_owner_of_a_protected_server_cannot_turn_them_on_case())
    }

    async fn the_owner_of_a_protected_server_cannot_turn_them_on_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        // Two servers, for the limit on edits of one server
        let (server, voice) = new_protected_server(&harness, &owner).await;
        let (other, other_voice) = new_protected_server(&harness, &owner).await;
        for (server, body) in [
            (
                &server,
                json!({ "afk_channel_id": voice.id(), "name": "Renamed" }),
            ),
            (&server, json!({ "guest_voice_channel": voice.id() })),
            (
                &server,
                json!({ "system_messages": { "user_joined": voice.id() } }),
            ),
            (
                &other,
                json!({ "afk_channel_id": other_voice.id(), "afk_timeout": 300 }),
            ),
            (&other, json!({ "allow_guests": true, "name": "Renamed" })),
            (&other, json!({ "discovery_requested": true })),
        ] {
            let (status, answer) = edit_answer(&harness, &server.id, &session, body.clone()).await;
            assert_eq!(status, Status::BadRequest, "{body}: {answer}");
            assert_eq!(answer["type"], "InvalidOperation", "{body}: {answer}");
            assert_eq!(
                &harness.db.fetch_server(&server.id).await.expect("`Server`"),
                server,
                "{body} must change nothing"
            );
        }
    }

    /// What the owner of a Protected server still can do: take each of the
    /// settings away and edit the ordinary ones. Control: the refusals made to
    /// look at whether the field is sent and not at what it asks for.
    #[test]
    fn the_owner_of_a_protected_server_can_turn_them_off() {
        crate::util::test::rt().block_on(the_owner_of_a_protected_server_can_turn_them_off_case())
    }

    async fn the_owner_of_a_protected_server_can_turn_them_off_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _) = new_protected_server(&harness, &owner).await;

        for body in [
            json!({ "allow_guests": false, "system_messages": {} }),
            json!({ "discoverable": false, "discovery_requested": false }),
            json!({
                "remove": ["AfkChannel", "AfkTimeout", "GuestVoiceChannel", "SystemMessages"]
            }),
            json!({ "name": "Renamed" }),
        ] {
            let (status, answer) = edit_answer(&harness, &server.id, &session, body.clone()).await;
            assert_eq!(status, Status::Ok, "{body}: {answer}");
        }
        let stored = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert_eq!(stored.name, "Renamed");
        assert!(stored.protected_mode);
    }

    /// Ownership of a Protected server does not move, whether or not it has
    /// a protected channel; naming the current owner changes nothing and is
    /// allowed, and a caller who may not transfer is told only that. Control:
    /// the owner term of `refuse_owner_settings_if_protected` dropped.
    #[test]
    fn a_protected_server_keeps_its_owner() {
        crate::util::test::rt().block_on(a_protected_server_keeps_its_owner_case())
    }

    async fn a_protected_server_keeps_its_owner_case() {
        let harness = TestHarness::new().await;
        let (account, session, owner) = harness.new_user().await;
        let (member_account, member_session, member) = harness.new_user().await;
        let (server, _) = new_protected_server(&harness, &owner).await;
        harness.join_server(&server, &member).await;

        for (account, session, new_owner, status, error) in [
            (
                &account,
                &session,
                &member.id,
                Status::BadRequest,
                "ChannelProtected",
            ),
            (
                &member_account,
                &member_session,
                &member.id,
                Status::Forbidden,
                "NotOwner",
            ),
        ] {
            let (answered, body) = edit_with_ticket(
                &harness,
                &server.id,
                session,
                &account.id,
                json!({ "owner": new_owner }),
            )
            .await;
            assert_eq!(answered, status, "{body}");
            let answer: serde_json::Value = serde_json::from_str(&body).expect("an error body");
            assert_eq!(answer["type"], error, "{body}");
            assert_eq!(
                harness.db.fetch_server(&server.id).await.expect("`Server`"),
                server,
                "nothing may change"
            );
        }

        let (status, body) = edit_with_ticket(
            &harness,
            &server.id,
            &session,
            &account.id,
            json!({ "owner": owner.id }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }

    /// In a Protected server a staff account that does not own it is refused
    /// the owner's settings and the ownership like anyone else, member or
    /// not; staff's own two switches still pass their gate, and listing is
    /// then refused for the kind of server. In an ordinary server the same
    /// account keeps the owner's settings. Controls: `user.privileged` in
    /// place of `staff_shortcut` in the owner gate or in
    /// `is_owner_or_privileged`.
    #[test]
    fn staff_edit_a_protected_server_as_anyone_else() {
        crate::util::test::rt().block_on(staff_edit_a_protected_server_as_anyone_else_case())
    }

    async fn staff_edit_a_protected_server_as_anyone_else_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let staff_session = new_privileged_session(&harness).await;
        let staff = harness
            .db
            .fetch_user(&staff_session.user_id)
            .await
            .expect("`User`");
        assert!(staff.privileged);

        let (server, _) = new_protected_server(&harness, &owner).await;
        let (joined, _) = new_protected_server(&harness, &owner).await;
        harness.join_server(&joined, &staff).await;
        for server in [&server, &joined] {
            for (body, status, error) in [
                (
                    json!({ "allow_guests": false }),
                    Status::Forbidden,
                    "NotPrivileged",
                ),
                (
                    json!({ "discovery_requested": false }),
                    Status::Forbidden,
                    "NotPrivileged",
                ),
                (
                    json!({ "name": "Renamed" }),
                    Status::Forbidden,
                    "MissingPermission",
                ),
                (
                    json!({ "discoverable": true }),
                    Status::BadRequest,
                    "InvalidOperation",
                ),
            ] {
                let (answered, answer) =
                    edit_answer(&harness, &server.id, &staff_session, body.clone()).await;
                assert_eq!(answered, status, "{body}: {answer}");
                assert_eq!(answer["type"], error, "{body}: {answer}");
            }
            let (answered, body) = edit_with_ticket(
                &harness,
                &server.id,
                &staff_session,
                &staff.id,
                json!({ "owner": staff.id }),
            )
            .await;
            assert_eq!(answered, Status::Forbidden, "{body}");
            assert!(body.contains("NotOwner"), "{body}");
            assert_eq!(
                &harness.db.fetch_server(&server.id).await.expect("`Server`"),
                server,
                "nothing may change"
            );
        }

        let (status, answer) =
            edit_answer(&harness, &server.id, &staff_session, json!({ "flags": 1 })).await;
        assert_eq!(status, Status::Ok, "{answer}");

        // Control: an ordinary server of the same owner
        let (ordinary, _) = harness.new_server(&owner).await;
        for body in [
            json!({ "allow_guests": false }),
            json!({ "discovery_requested": false }),
            json!({ "name": "Renamed" }),
        ] {
            let (status, answer) =
                edit_answer(&harness, &ordinary.id, &staff_session, body.clone()).await;
            assert_eq!(status, Status::Ok, "{body}: {answer}");
        }
    }

    /// Send `body` (when there is one) as `session` and return the status
    /// and the parsed answer
    async fn ask(
        harness: &TestHarness,
        session: &Session,
        method: rocket::http::Method,
        path: &str,
        body: Option<serde_json::Value>,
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
        let text = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or_default())
    }

    /// In a Protected server a staff account can do through the permission
    /// checks only what anyone in its place can: it cannot make or list
    /// invites, edit a role or a channel's permissions, or fetch a channel,
    /// whether it is a member there without those permissions or no member at
    /// all, and as no member it cannot list the members. In an ordinary
    /// server none of the first five is forbidden to it without a membership,
    /// as before. Control: `are_we_privileged` answering `privileged` alone.
    #[test]
    fn staff_have_no_special_powers_in_a_protected_server() {
        crate::util::test::rt().block_on(staff_have_no_special_powers_in_a_protected_server_case())
    }

    async fn staff_have_no_special_powers_in_a_protected_server_case() {
        use rocket::http::Method;

        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let joined_session = new_privileged_session(&harness).await;
        let stranger_session = new_privileged_session(&harness).await;
        let joined = harness
            .db
            .fetch_user(&joined_session.user_id)
            .await
            .expect("`User`");

        // A member holds nothing here that a role does not give
        let (protected, voice) = new_protected_server(&harness, &owner).await;
        harness
            .db
            .update_server(
                &protected.id,
                &PartialServer {
                    default_permissions: Some(0),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the default permissions");
        harness.join_server(&protected, &joined).await;
        let protected_role = harness.new_role(&protected, 1, None).await;

        let (ordinary, channels) = harness.new_server(&owner).await;
        let ordinary_role = harness.new_role(&ordinary, 1, None).await;

        let requests = |server: &str, channel: &str, role: &str| {
            let overwrite = json!({ "permissions": { "allow": 0, "deny": 0 } });
            [
                (Method::Get, format!("/channels/{channel}"), None),
                (Method::Post, format!("/channels/{channel}/invites"), None),
                (Method::Get, format!("/servers/{server}/invites"), None),
                (
                    Method::Patch,
                    format!("/servers/{server}/roles/{role}"),
                    Some(json!({ "name": "Renamed" })),
                ),
                (
                    Method::Put,
                    format!("/channels/{channel}/permissions/{role}"),
                    Some(overwrite),
                ),
            ]
        };

        for (session, who) in [
            (&stranger_session, "not a member"),
            (&joined_session, "a member"),
        ] {
            for (method, path, body) in requests(&protected.id, voice.id(), &protected_role.id) {
                let (status, answer) = ask(&harness, session, method, &path, body).await;
                assert_eq!(
                    status,
                    Status::Forbidden,
                    "{who}, {method} {path}: {answer}"
                );
                assert_eq!(
                    answer["type"], "MissingPermission",
                    "{who}, {method} {path}: {answer}"
                );
            }
        }
        let (status, answer) = ask(
            &harness,
            &stranger_session,
            Method::Get,
            &format!("/servers/{}/members", protected.id),
            None,
        )
        .await;
        assert_eq!(status, Status::NotFound, "{answer}");
        assert!(harness
            .db
            .fetch_invites_for_server(&protected.id)
            .await
            .expect("the invites")
            .is_empty());

        // Control: an ordinary server, with no membership
        for (method, path, body) in requests(&ordinary.id, channels[0].id(), &ordinary_role.id) {
            let (status, answer) = ask(&harness, &stranger_session, method, &path, body).await;
            assert_ne!(status, Status::Forbidden, "{method} {path}: {answer}");
        }
    }
}

/// A Protected server for tests, stored directly: no route makes one yet
#[cfg(test)]
pub(super) mod protected_server_fixture {
    use crate::util::test::TestHarness;
    use revolt_database::{Channel, Server, User};
    use serde_json::json;

    /// A voice channel of `server_id`, Encrypted-only and without a text chat
    fn calls_channel(server_id: &str) -> Channel {
        serde_json::from_value(json!({
            "channel_type": "TextChannel",
            "_id": ulid::Ulid::new().to_string(),
            "server": server_id,
            "name": "calls",
            "voice": { "e2ee_mode": "EncryptedOnly" },
            "no_text": true,
        }))
        .expect("a voice channel")
    }

    /// Another such channel of a stored Protected server
    pub async fn new_calls_channel(harness: &TestHarness, server: &Server) -> Channel {
        let channel = calls_channel(&server.id);
        harness
            .db
            .insert_channel(&channel)
            .await
            .expect("`Channel`");
        channel
    }

    /// A Protected server that `owner` created, owns and is a member of, and
    /// its one voice channel, Encrypted-only and without a text chat
    pub async fn new_protected_server(harness: &TestHarness, owner: &User) -> (Server, Channel) {
        let (ordinary, _) = harness.new_server(owner).await;
        let server_id = ulid::Ulid::new().to_string();
        let voice = calls_channel(&server_id);

        let server = Server {
            id: server_id,
            channels: vec![voice.id().to_string()],
            system_messages: None,
            protected_mode: true,
            ..ordinary
        };
        harness.db.insert_server(&server).await.expect("`Server`");
        harness.db.insert_channel(&voice).await.expect("`Channel`");
        harness.join_server(&server, owner).await;

        (server, voice)
    }
}
