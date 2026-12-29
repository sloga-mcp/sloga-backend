use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::{
    client_gate_is_set,
    util::{audit_reason::AuditLogReason, reference::Reference},
    voice::{sync_afk_designation_change, VoiceClient},
    AuditLogAction, AuditLogChange, AuditLogDraft, AuditLogEntry, AuditValue, Channel, Database,
    FieldsServer, PartialServer, Server, User,
};
use revolt_models::v0;
use revolt_permissions::{calculate_server_permissions, ChannelPermission};
use revolt_result::{create_error, Result};

use rocket::serde::json::Json;
use rocket::State;
use validator::Validate;

use crate::routes::channels::protected_seat_validation::require_protected_server_growth;

/// # Create Channel
///
/// Create a new Text or Voice channel.
#[openapi(tag = "Server Information")]
#[post("/<server>/channels", data = "<data>")]
pub async fn create_server_channel(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    user: User,
    server: Reference<'_>,
    data: Json<v0::DataCreateServerChannel>,
    reason: AuditLogReason,
) -> Result<Json<v0::Channel>> {
    // Validated before anything else: a too-long reason must refuse the
    // create, never answer 400 with the channel already made and announced.
    let reason = reason.validated()?;

    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    let mut server = server.as_server(db).await?;
    let mut query = DatabasePermissionQuery::new(db, &user).server(&server);
    let permissions = calculate_server_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;

    // A Protected server takes voice channels only, and never as the AFK
    // channel, and none while such servers can't be made. Refused before
    // anything is written.
    let data = if server.protected_mode {
        let data = protected_server_request(data)?;
        require_protected_server_growth().await?;
        data
    } else {
        data
    };

    // Voice settings are checked and put in their stored form before
    // anything is created, and after the permission check: the rules bind
    // the server owner too. A body with no `voice` is not touched.
    let voice = new_voice_settings(data.voice.as_ref()).await?;
    let data = v0::DataCreateServerChannel { voice, ..data };

    // The AFK designation is a SERVER-level write (`Server.afk_channel_id`),
    // so it needs `ManageServer` on top of this route's `ManageChannel` - and
    // every check for it has to run BEFORE the channel is created.
    //
    // `Channel::create_server_channel` persists `server.channels` and fans
    // `ChannelCreate` out to every member of the server. A permission or shape
    // check placed after it would 403 the caller with the channel already
    // created and already announced to everybody, leaving an orphan behind.
    // Check first, create second.
    let designate_afk = data.afk == Some(true);
    // The timeout half of the designation, including "Never" (audit A7),
    // decided here so a malformed combination is refused before anything is
    // persisted. See `afk_create_timeout`.
    let (afk_timeout, clear_afk_timeout) =
        afk_create_timeout(designate_afk, data.afk_timeout, data.afk_timeout_never)?;

    if designate_afk {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageServer)?;

        // Same rule `Server::validate_afk_channel` applies to an existing
        // channel, evaluated against the request body because the channel does
        // not exist yet. See `validate_afk_creation_shape`.
        validate_afk_creation_shape(&data)?;

        // Closed preset set, in SECONDS, shared with `server_edit`. Never
        // clamped, so a rejected value can never land as a silently different
        // one.
        if let Some(afk_timeout) = afk_timeout {
            Server::validate_afk_timeout(afk_timeout)?;
        }
    }

    // Captured for the audit entry before `data` moves into the create.
    let audit_name = data.name.clone();
    let audit_type = audit_channel_type(&data.channel_type);

    let channel = Channel::create_server_channel(db, &mut server, data, true).await?;

    // Recorded as soon as the channel exists and BEFORE the AFK designation:
    // a failed designation answers an error, but the channel it follows was
    // still created and announced. The designation itself is a server-level
    // change and is not part of this entry.
    AuditLogEntry::record(
        db,
        AuditLogDraft {
            server: server.id.clone(),
            actor: Some(user.id.clone()),
            action: AuditLogAction::ChannelCreate,
            target: Some(channel.id().to_string()),
            changes: vec![
                AuditLogChange::new("name", None, Some(AuditValue::String(audit_name))),
                AuditLogChange::new(
                    "type",
                    None,
                    Some(AuditValue::String(audit_type.to_string())),
                ),
            ]
            .into_iter()
            .chain(audit_voice_changes(channel.stored_voice()))
            .collect(),
            reason,
            ..Default::default()
        },
    )
    .await;

    if designate_afk {
        // `Server::validate_afk_channel` is deliberately NOT called here, but
        // its rule IS enforced - up front, by `validate_afk_creation_shape`,
        // against the request body. Calling the resolving helper at this point
        // would give the same verdict one step too late: the channel is already
        // persisted and already announced, so a rejection here would leave the
        // orphan that checking up front exists to prevent (audit MEDIUM-9).
        //
        // Only the "is it in this server" half holds by construction. The
        // "is it a voice channel" half does not - see
        // `validate_afk_creation_shape` for why.
        //
        // This is a SECOND `ServerUpdate`: `create_server_channel` already
        // emitted one for `server.channels`. Folding the two into one would
        // mean passing `update_server: false` and duplicating both the
        // `server.channels` read-modify-write and the `ChannelCreate` fan-out
        // into this route. That trades one extra websocket frame, on an
        // infrequent action, for a strictly worse failure mode: a write that
        // failed midway would leave a channel that is in no server's channel
        // list and was never announced. Two events, deliberately.
        //
        // A clear cannot travel in a partial: `Server` derives OptionalStruct
        // with `opt_some_priority` and both fields are already `Option<T>`, so
        // the generated assigner is a `replace()` and writing `None` here
        // would be a silent no-op. "Never" therefore clears the server's
        // timeout through `FieldsServer::AfkTimeout` in this same update,
        // which `Server::update` publishes as the `clear` of its one
        // `ServerUpdate`, exactly as `server_edit`'s removal is. Every other
        // request keeps an empty remove list.

        // Captured BEFORE the update mutates `server`, so the re-sync below
        // can still reach the OUTGOING channel.
        let previous_afk_channel_id = server.afk_channel_id.clone();

        server
            .update(
                db,
                PartialServer {
                    afk_channel_id: Some(channel.id().to_string()),
                    afk_timeout,
                    ..Default::default()
                },
                if clear_afk_timeout {
                    vec![FieldsServer::AfkTimeout]
                } else {
                    vec![]
                },
            )
            .await?;

        // A5: the designation just moved, so re-sync BOTH sides. This route
        // writes the same server-level field `server_edit` does, and used to
        // stop at the write - which, once the enforcement gate landed, left
        // the occupants of the OUTGOING channel muted at the SFU with no
        // `UserVoiceStateUpdate` until some unrelated role edit happened to
        // trigger a sync. Over-restrictive rather than a leak, and invisible
        // to the people stuck in it.
        //
        // `server` is the POST-update document, which is what makes one pass
        // enough: the gate reads `afk_channel_id` off it, so the old channel's
        // occupants resolve to their ungated sources and the new channel's to
        // an empty set. The incoming channel was just created, so it has no
        // LiveKit node and `sync_voice_permissions` early-returns on it - the
        // work that matters here is the outgoing side. Passed anyway rather
        // than special-cased, so this route and `server_edit` call the helper
        // the same way.
        sync_afk_designation_change(
            db,
            voice_client,
            &server,
            previous_afk_channel_id.as_deref(),
            Some(&channel),
        )
        .await?;
    }

    Ok(Json(channel.into()))
}

/// The `type` a `channel_create` audit entry records: the channel type the
/// request asked this route to create, spelled exactly as its wire form in
/// `DataCreateServerChannel.type` (`"Text"`, `"Voice"`, `"Forum"`).
///
/// It is the request type, not something re-derived from the stored channel,
/// because there is no `VoiceChannel` type to read back: a voice channel is a
/// `TextChannel` carrying voice information. `create_server_channel` has
/// exactly one arm per request type, so this names the arm that ran. Two
/// edge bodies follow from that and are recorded as asked: a `Voice` body
/// with `voice.disabled: true` records `"Voice"`, and a `Text` body carrying
/// `voice` records `"Text"`.
///
/// The match is exhaustive with no wildcard, so a new request type fails to
/// compile here instead of being logged under a wrong name.
fn audit_channel_type(channel_type: &v0::LegacyServerChannelType) -> &'static str {
    match channel_type {
        v0::LegacyServerChannelType::Text => "Text",
        v0::LegacyServerChannelType::Voice => "Voice",
        v0::LegacyServerChannelType::Forum => "Forum",
    }
}

/// The voice settings of a new channel in the form they are stored in, or
/// the refusal.
///
/// - `e2ee_mode: "Automatic"` and `allow_guests: false` are what an absent
///   key means, so neither is stored.
/// - A mode this build does not know, and guests in a channel that is not
///   Open, are refused with `InvalidOperation`.
/// - While the `voice_e2ee_mode` feature is off, a mode other than Automatic
///   and guests turned on are refused with `FeatureDisabled`.
///
/// Keyed on `voice` being in the body, not on the channel type: a Text body
/// that carries `voice` makes a voice channel too. Settings with neither new
/// key come back as they were sent, whatever the feature switch says.
///
/// `Channel::create_server_channel` stores what it is handed unchecked, so
/// the route replaces the body's `voice` with this before it creates.
fn new_voice_settings_with(
    voice: Option<&v0::VoiceInformation>,
    mode_feature_enabled: bool,
) -> Result<Option<v0::VoiceInformation>> {
    let Some(voice) = voice else {
        return Ok(None);
    };

    let stored =
        revolt_database::normalize_new_voice(voice).map_err(|_| create_error!(InvalidOperation))?;

    if !mode_feature_enabled && revolt_database::voice_edit_needs_mode_feature(None, Some(&stored))
    {
        return Err(create_error!(FeatureDisabled {
            feature: "voice_e2ee_mode".to_string()
        }));
    }

    Ok(Some(stored.into()))
}

/// [`new_voice_settings_with`], with the feature switch as the config has it
async fn new_voice_settings(
    voice: Option<&v0::VoiceInformation>,
) -> Result<Option<v0::VoiceInformation>> {
    let config = revolt_config::config().await;

    new_voice_settings_with(voice, config.features.voice_e2ee_mode.enabled)
}

/// The request for a new channel in a Protected server, or the refusal
/// (`InvalidOperation`): only a voice channel is made here. See
/// `Channel::protected_server_voice`.
///
/// The mode is taken out: `Channel::create_server_channel` sets it to
/// Encrypted only there, whatever was sent, so the switch for choosing one
/// has no say.
fn protected_server_request(
    data: v0::DataCreateServerChannel,
) -> Result<v0::DataCreateServerChannel> {
    let voice = Channel::protected_server_voice(&data)?;
    Ok(v0::DataCreateServerChannel {
        voice: Some(v0::VoiceInformation {
            e2ee_mode: None,
            ..voice.into()
        }),
        ..data
    })
}

/// The rows a `channel_create` audit entry gains for voice settings that are
/// not the default: the call encryption mode, and guests let in. A channel
/// created with neither records nothing here, so its entry is what it was
/// before the settings existed. Same keys as the channel edit's rows.
///
/// Read from the channel as it was stored, not from the body: a Forum body
/// may carry `voice` and the channel it makes has none.
fn audit_voice_changes(voice: Option<&revolt_database::VoiceInformation>) -> Vec<AuditLogChange> {
    let mut changes = Vec::new();
    let Some(voice) = voice else {
        return changes;
    };

    let mode = voice.mode();
    if mode != revolt_database::VoiceE2eeMode::Automatic {
        changes.push(AuditLogChange::new(
            "voice.e2ee_mode",
            None,
            Some(AuditValue::String(format!("{:?}", mode))),
        ));
    }

    if voice.guests_allowed() {
        changes.push(AuditLogChange::new(
            "voice.allow_guests",
            None,
            Some(AuditValue::Bool(true)),
        ));
    }

    changes
}

/// Would the channel this request is about to create actually be a valid AFK
/// target?
///
/// `Server::validate_afk_channel` is the shared rule for an *existing*
/// channel: it must resolve, it must be in this server, and it must satisfy
/// `Channel::voice().is_some()`. Creation cannot call it - there is no channel
/// to resolve yet, and calling it after the create is exactly what audit
/// MEDIUM-9 forbids - so the same rule is evaluated against the request body
/// instead, before anything is persisted.
///
/// The "in this server" half genuinely does hold by construction:
/// `Channel::create_server_channel` only ever builds against the server this
/// route already resolved.
///
/// The "is a voice channel" half does NOT hold by construction, which an
/// earlier revision of this route asserted in a comment and skipped the check
/// on. There is no `VoiceChannel` type; a voice channel is a `TextChannel`
/// carrying `voice: Some(..)`, and `Channel::voice()` (channels/model.rs)
/// returns `None` when that `VoiceInformation` has `disabled: true`. The
/// `Voice` arm of `create_server_channel` reads
/// `voice: Some(data.voice.unwrap_or_default().into())` - it *preserves* a
/// client-supplied `disabled: true`. So a body of
/// `{"type":"Voice","afk":true,"voice":{"disabled":true}}` created a channel
/// the repo's own discriminator classifies as NOT a voice channel, and
/// designated it AFK anyway - while `server_edit` rejected the identical
/// designation with `InvalidProperty`. Two writers, two validity rules, the
/// weaker one on the create path. Nothing downstream rescues it either: the
/// pointer-integrity clear in `channel_edit` fires on a de-voicing edit, and
/// for a channel born disabled no such edit ever happens.
///
/// The gate half: `Server::validate_afk_channel` refuses a channel behind a
/// client gate (age, spoiler or password), so this refuses a body that would
/// create one. `create_server_channel` copies `nsfw`, `spoiler` and
/// `description` from the body unchanged (`unwrap_or(false)` on the flags),
/// so the body decides exactly what `Channel::has_client_gate` would say
/// about the channel it creates.
///
/// The mode half: `Server::validate_afk_channel` refuses a channel whose
/// calls require an encryption device, so this refuses a body that would
/// create one. Idle members are moved in whatever app they have open.
///
/// `InvalidProperty` on every arm, matching the sibling rejections inside
/// `Server::validate_afk_channel`. Rejected loudly rather than silently
/// dropped (which is how the `Voice` arm treats `announcement`): the caller
/// asked for this control explicitly, and a silent drop would leave them
/// believing the server has an AFK channel when it does not.
fn validate_afk_creation_shape(data: &v0::DataCreateServerChannel) -> Result<()> {
    if !matches!(data.channel_type, v0::LegacyServerChannelType::Voice) {
        return Err(create_error!(InvalidProperty));
    }

    if data.voice.as_ref().is_some_and(|voice| voice.disabled) {
        return Err(create_error!(InvalidProperty));
    }

    if data
        .voice
        .as_ref()
        .and_then(|voice| voice.e2ee_mode)
        .is_some_and(|mode| revolt_database::VoiceE2eeMode::from(mode).requires_device())
    {
        return Err(create_error!(InvalidProperty));
    }

    if client_gate_is_set(
        data.nsfw == Some(true),
        data.spoiler == Some(true),
        data.description.as_deref(),
    ) {
        return Err(create_error!(InvalidProperty));
    }

    Ok(())
}

/// The timeout half of a creation-time AFK designation (audit A7): the value
/// to write, and whether the server's existing timeout must be cleared in the
/// same update.
///
/// - `afk_timeout_never: true` ("Never") is only meaningful when the request
///   designates and names no timeout; it clears whatever timeout the server
///   already holds. Any other use of it is refused with `InvalidProperty`, the
///   variant this route already uses for AFK validation
///   (`validate_afk_creation_shape`, `Server::validate_afk_timeout`), rather
///   than guessed at.
/// - Otherwise `afk_timeout` is only read alongside `afk: true`, so one sent on
///   its own changes nothing for a request that does not designate, and
///   nothing is cleared: an `afk: true` with no timeout keeps the server's.
fn afk_create_timeout(
    designate_afk: bool,
    afk_timeout: Option<u32>,
    never: Option<bool>,
) -> Result<(Option<u32>, bool)> {
    if never == Some(true) {
        if !designate_afk {
            return Err(create_error!(InvalidProperty));
        }
        if afk_timeout.is_some() {
            return Err(create_error!(InvalidProperty));
        }
        return Ok((None, true));
    }

    Ok((afk_timeout.filter(|_| designate_afk), false))
}

#[cfg(test)]
mod tests {
    use super::{
        afk_create_timeout, audit_channel_type, audit_voice_changes, new_voice_settings_with,
        validate_afk_creation_shape,
    };
    use revolt_models::v0;
    use revolt_result::ErrorType;

    fn data(
        channel_type: v0::LegacyServerChannelType,
        voice: Option<v0::VoiceInformation>,
    ) -> v0::DataCreateServerChannel {
        v0::DataCreateServerChannel {
            channel_type,
            name: "AFK".to_string(),
            afk: Some(true),
            voice,
            ..Default::default()
        }
    }

    /// Wave-2 audit finding 1 (HIGH). Regression test.
    ///
    /// The `Voice` arm of `create_server_channel` preserves a client-supplied
    /// `voice.disabled`, and `Channel::voice()` returns `None` for a disabled
    /// one - so this body used to produce a channel that is not a voice
    /// channel and designate it AFK regardless. `server_edit` rejects the
    /// identical designation with `InvalidProperty`; so does this now.
    #[test]
    fn afk_rejects_a_disabled_voice_channel() {
        let error = validate_afk_creation_shape(&data(
            v0::LegacyServerChannelType::Voice,
            Some(v0::VoiceInformation {
                max_users: None,
                disabled: true,
                e2ee_mode: None,
                allow_guests: None,
            }),
        ))
        .expect_err("a disabled voice channel is not a voice channel");

        assert!(matches!(error.error_type, ErrorType::InvalidProperty));
    }

    /// The enabled and absent cases must still be accepted, or the rejection
    /// above would read as a pass while having broken the feature outright.
    #[test]
    fn afk_accepts_an_enabled_voice_channel() {
        assert!(validate_afk_creation_shape(&data(
            v0::LegacyServerChannelType::Voice,
            Some(v0::VoiceInformation {
                max_users: Some(5),
                disabled: false,
                e2ee_mode: None,
                allow_guests: None,
            }),
        ))
        .is_ok());

        assert!(
            validate_afk_creation_shape(&data(v0::LegacyServerChannelType::Voice, None)).is_ok()
        );
    }

    /// Behavior pin - this arm shipped in wave 2 and is unchanged here. Only
    /// the `Voice` arm of `create_server_channel` can produce a channel with
    /// voice information, so `afk: true` on a Text or Forum channel is
    /// rejected rather than silently dropped.
    #[test]
    fn afk_rejects_non_voice_channel_types() {
        for channel_type in [
            v0::LegacyServerChannelType::Text,
            v0::LegacyServerChannelType::Forum,
        ] {
            let error = validate_afk_creation_shape(&data(channel_type, None))
                .expect_err("only the Voice arm can produce a voice channel");

            assert!(matches!(error.error_type, ErrorType::InvalidProperty));
        }
    }

    /// A password line as the client writes it: the marker on the last line.
    fn password_description(before: &str) -> String {
        [
            before,
            revolt_database::CHANNEL_PASSWORD_PREFIX,
            "0123abcd",
            revolt_database::CHANNEL_PASSWORD_SUFFIX,
        ]
        .concat()
    }

    /// Wave BG: `Server::validate_afk_channel` refuses a channel behind a
    /// client gate, so creating one with `afk: true` is refused too, before
    /// anything exists. Each gate on its own. Control: the gate arm deleted.
    #[test]
    fn afk_rejects_a_gated_channel_on_create() {
        let bodies = [
            ("age", Some(true), None, None),
            ("spoiler", None, Some(true), None),
            (
                "password",
                None,
                None,
                Some(password_description("Welcome\n")),
            ),
        ];

        for (gate, nsfw, spoiler, description) in bodies {
            let body = v0::DataCreateServerChannel {
                nsfw,
                spoiler,
                description,
                ..data(v0::LegacyServerChannelType::Voice, None)
            };
            let error = validate_afk_creation_shape(&body)
                .expect_err("a gated channel is never the AFK channel");

            assert!(
                matches!(error.error_type, ErrorType::InvalidProperty),
                "{}",
                gate
            );
        }
    }

    /// The gate check reads the body exactly: explicit `false` flags are no
    /// gate, and a marker that is not on the last line is no password (the
    /// client reads only the last line). A refusal of every description, or
    /// of any flag that is merely present, would fail here.
    #[test]
    fn afk_accepts_an_ungated_description() {
        let body = v0::DataCreateServerChannel {
            nsfw: Some(false),
            spoiler: Some(false),
            description: Some(password_description("") + "\nWelcome"),
            ..data(v0::LegacyServerChannelType::Voice, None)
        };

        assert!(validate_afk_creation_shape(&body).is_ok());
    }

    // ---- "Never" on create (audit A7) ------------------------------------

    fn refused(designate: bool, timeout: Option<u32>, never: Option<bool>) -> bool {
        match afk_create_timeout(designate, timeout, never) {
            Err(error) => matches!(error.error_type, ErrorType::InvalidProperty),
            Ok(_) => false,
        }
    }

    fn decided(designate: bool, timeout: Option<u32>, never: Option<bool>) -> (Option<u32>, bool) {
        afk_create_timeout(designate, timeout, never).expect("accepted")
    }

    #[test]
    fn never_with_a_timeout_is_refused() {
        assert!(refused(true, Some(300), Some(true)));
    }

    #[test]
    fn never_without_the_designation_is_refused() {
        assert!(refused(false, None, Some(true)));
        assert!(refused(false, Some(300), Some(true)));
    }

    #[test]
    fn never_with_the_designation_clears_the_timeout() {
        assert_eq!(decided(true, None, Some(true)), (None, true));
    }

    /// Every other path keeps an empty remove list: a numeric timeout sets,
    /// no timeout keeps the server's, and a timeout without `afk: true` is
    /// ignored exactly as before.
    #[test]
    fn everything_else_clears_nothing() {
        assert_eq!(decided(true, Some(300), None), (Some(300), false));
        assert_eq!(decided(true, Some(300), Some(false)), (Some(300), false));
        assert_eq!(decided(true, None, None), (None, false));
        assert_eq!(decided(false, Some(300), None), (None, false));
        assert_eq!(decided(false, None, None), (None, false));
    }

    /// `create_server_channel`'s body, comment lines dropped and whitespace
    /// collapsed.
    fn route_body() -> String {
        const SOURCE: &str = include_str!("channel_create.rs");
        let at = SOURCE
            .find("pub async fn create_server_channel(")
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

    /// The route decides through `afk_create_timeout` before the channel
    /// exists, and hands its clear to the SAME update that sets the
    /// designation, so the one `ServerUpdate` carries both.
    #[test]
    fn the_route_uses_the_decision_in_the_designating_update() {
        let body = route_body();
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("the route lost `{}`: {}", needle, body))
        };

        let decide = at("let (afk_timeout, clear_afk_timeout) = \
             afk_create_timeout(designate_afk, data.afk_timeout, data.afk_timeout_never)?;");
        assert!(decide < at("Channel::create_server_channel("), "{}", body);
        assert!(
            !body.contains(".filter(|_| designate_afk)"),
            "the timeout must come from `afk_create_timeout` alone: {}",
            body
        );

        let update = at(
            "PartialServer \u{7b} afk_channel_id: Some(channel.id().to_string()), \
             afk_timeout, ..Default::default() \u{7d}, \
             if clear_afk_timeout \u{7b} vec![FieldsServer::AfkTimeout] \u{7d} \
             else \u{7b} vec![] \u{7d}, )",
        );
        assert!(decide < update, "{}", body);
        assert_eq!(
            body.matches(".update(").count(),
            1,
            "one server update, carrying both the designation and the clear: {}",
            body
        );
    }

    /// AFK Stage 6 F-B3: `afk: true` writes `Server.afk_channel_id`, a
    /// SERVER-level field, so it needs `ManageServer` on top of the route's
    /// own `ManageChannel` - otherwise a ManageChannel-only moderator can
    /// designate the AFK channel, which hard-mutes everyone in it. And the
    /// check has to run BEFORE `Channel::create_server_channel`, which
    /// persists the channel and announces it to the whole server: a refusal
    /// after it leaves an orphan behind. Mutations: `ManageChannel` in place
    /// of `ManageServer`, the check deleted, or the check moved below the
    /// create.
    #[test]
    fn designating_on_create_needs_manage_server_before_the_channel_exists() {
        let body = route_body();
        const GATE: &str = "if designate_afk \u{7b} \
             permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageServer)?;";

        assert_eq!(
            body.matches(GATE).count(),
            1,
            "`afk: true` must demand ManageServer exactly once, first thing in \
             the designation block: {}",
            body
        );
        assert_eq!(
            body.matches("ChannelPermission::ManageServer").count(),
            1,
            "{}",
            body
        );
        let gate = body.find(GATE).expect("counted above");
        let create = body
            .find("Channel::create_server_channel(")
            .unwrap_or_else(|| panic!("the route no longer creates a channel: {}", body));
        assert!(
            gate < create,
            "ManageServer must be checked BEFORE the channel is created: {}",
            body
        );
    }

    // ---- behavior (needs RabbitMQ) ---------------------------------------
    //
    // Compile-only on a box without RabbitMQ: `TestHarness::new` connects to
    // it, so this fails before it asserts anything there, like every other
    // route test in this crate.

    #[test]
    fn never_on_create_clears_the_servers_timeout() {
        crate::util::test::rt().block_on(never_on_create_clears_the_servers_timeout_case())
    }

    async fn never_on_create_clears_the_servers_timeout_case() {
        use crate::util::test::TestHarness;
        use revolt_database::{events::client::EventV1, PartialServer};
        use rocket::http::{ContentType, Header, Status};

        let mut harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (mut server, _channels) = harness.new_server(&owner).await;
        server
            .update(
                &harness.db,
                PartialServer {
                    afk_timeout: Some(300),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("seed a timeout");

        async fn create(
            harness: &TestHarness,
            token: &str,
            server_id: &str,
            body: serde_json::Value,
        ) -> Status {
            harness
                .client
                .post(format!("/servers/{}/channels", server_id))
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", token.to_string()))
                .body(body.to_string())
                .dispatch()
                .await
                .status()
        }

        // Never together with a timeout is refused.
        let status = create(
            &harness,
            &session.token,
            &server.id,
            serde_json::json!({
                "type": "Voice", "name": "AFK", "afk": true,
                "afk_timeout": 600, "afk_timeout_never": true
            }),
        )
        .await;
        assert_eq!(status, Status::BadRequest);

        let status = create(
            &harness,
            &session.token,
            &server.id,
            serde_json::json!({
                "type": "Voice", "name": "AFK", "afk": true, "afk_timeout_never": true
            }),
        )
        .await;
        assert_eq!(status, Status::Ok);
        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert!(stored.afk_channel_id.is_some());
        assert_eq!(stored.afk_timeout, None);

        let server_id = server.id.clone();
        harness
            .wait_for_event(&server_id, |event| {
                matches!(
                    event,
                    EventV1::ServerUpdate { clear, .. }
                        if clear.contains(&v0::FieldsServer::AfkTimeout)
                )
            })
            .await;
    }

    /// Wave BG, through the route: `afk: true` on a gated body is refused
    /// before the channel exists, so nothing is created and nothing is
    /// designated. The actor is the server OWNER, who holds every permission,
    /// so a refusal written as a permission check could not pass this. The
    /// same body without the gate is the positive control.
    #[test]
    fn a_gated_afk_channel_is_refused_before_it_exists() {
        crate::util::test::rt().block_on(a_gated_afk_channel_is_refused_before_it_exists_case())
    }

    async fn a_gated_afk_channel_is_refused_before_it_exists_case() {
        use crate::util::test::TestHarness;
        use rocket::http::{ContentType, Header, Status};

        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _channels) = harness.new_server(&owner).await;

        async fn create(
            harness: &TestHarness,
            token: &str,
            server_id: &str,
            body: &serde_json::Value,
        ) -> (Status, String) {
            let response = harness
                .client
                .post(format!("/servers/{}/channels", server_id))
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", token.to_string()))
                .body(body.to_string())
                .dispatch()
                .await;
            let status = response.status();
            (status, response.into_string().await.unwrap_or_default())
        }

        for body in [
            serde_json::json!({ "type": "Voice", "name": "AFK", "afk": true, "nsfw": true }),
            serde_json::json!({ "type": "Voice", "name": "AFK", "afk": true, "spoiler": true }),
            serde_json::json!({
                "type": "Voice", "name": "AFK", "afk": true,
                "description": password_description("Welcome\n")
            }),
        ] {
            let (status, text) = create(&harness, &session.token, &server.id, &body).await;
            assert_eq!(status, Status::BadRequest, "{body}: {text}");
            assert!(text.contains("InvalidProperty"), "{}: {}", body, text);
        }

        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.channels, server.channels, "no channel was created");
        assert_eq!(stored.afk_channel_id, None, "nothing was designated");

        let body = serde_json::json!({ "type": "Voice", "name": "AFK", "afk": true });
        let (status, text) = create(&harness, &session.token, &server.id, &body).await;
        assert_eq!(status, Status::Ok, "{text}");
        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.channels.len(), server.channels.len() + 1);
        assert!(stored.afk_channel_id.is_some());
    }

    // ---- the audit log entry ---------------------------------------------

    /// Every request type has its own recorded name, spelled as the wire
    /// form of `DataCreateServerChannel.type`.
    #[test]
    fn the_recorded_type_names_the_requested_type() {
        assert_eq!(
            audit_channel_type(&v0::LegacyServerChannelType::Text),
            "Text"
        );
        assert_eq!(
            audit_channel_type(&v0::LegacyServerChannelType::Voice),
            "Voice"
        );
        assert_eq!(
            audit_channel_type(&v0::LegacyServerChannelType::Forum),
            "Forum"
        );
    }

    /// The reason is validated before the permission check and the create,
    /// and the `channel_create` entry is recorded after the create and
    /// before the AFK designation's server update and re-sync, each once.
    /// Mutations: the validation moved below the create; the record moved
    /// above the create or below the designation.
    #[test]
    fn the_create_validates_the_reason_first_and_records_after_the_create() {
        const VALIDATE: &str = "let reason = reason.validated()?;";
        const PERMISSION: &str =
            "permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;";
        const CREATE: &str = "Channel::create_server_channel(db, &mut server, data, true).await?;";
        const RECORD: &str = "AuditLogEntry::record(";
        const UPDATE: &str = ".update(";
        const SYNC: &str = "sync_afk_designation_change(";

        let body = route_body();
        let mut last = 0;
        for needle in [VALIDATE, PERMISSION, CREATE, RECORD, UPDATE, SYNC] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the create must carry `{}` exactly once: {}",
                needle,
                body
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
        for field in [
            "action: AuditLogAction::ChannelCreate,",
            "actor: Some(user.id.clone()),",
            "target: Some(channel.id().to_string()),",
        ] {
            assert!(body.contains(field), "the entry lost `{}`: {}", field, body);
        }
    }

    /// `create_server_channel`, optionally with an `X-Audit-Log-Reason`
    /// header sent as given (the client percent-encodes it).
    async fn post_channel(
        harness: &crate::util::test::TestHarness,
        token: &str,
        server_id: &str,
        body: &serde_json::Value,
        reason: Option<&str>,
    ) -> (rocket::http::Status, String) {
        use rocket::http::{ContentType, Header};

        let mut request = harness
            .client
            .post(format!("/servers/{}/channels", server_id))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string());
        if let Some(reason) = reason {
            request = request.header(Header::new("X-Audit-Log-Reason", reason.to_string()));
        }
        let response = request.dispatch().await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// Every audit log entry of `server_id`, newest first.
    async fn audit_entries(
        harness: &crate::util::test::TestHarness,
        server_id: &str,
    ) -> Vec<revolt_database::AuditLogEntry> {
        harness
            .db
            .fetch_audit_log(server_id, None, 50, None, None)
            .await
            .expect("audit log read")
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    #[test]
    fn a_create_records_one_channel_create_with_the_header_reason() {
        crate::util::test::rt()
            .block_on(a_create_records_one_channel_create_with_the_header_reason_case())
    }

    /// Each create writes exactly one `channel_create` entry: the creator as
    /// actor, the new channel as target, no channel or count, `name` and
    /// `type` as new values only, and the reason percent-decoded from the
    /// header. A create without the header records no reason. Entries are
    /// selected by target, never by position: entries minted in the same
    /// millisecond have no guaranteed order.
    async fn a_create_records_one_channel_create_with_the_header_reason_case() {
        use crate::util::test::TestHarness;
        use revolt_database::{AuditLogAction, AuditLogChange, AuditValue};
        use rocket::http::Status;

        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _channels) = harness.new_server(&owner).await;

        let requests = vec![
            (
                serde_json::json!({ "type": "Text", "name": "audit-text" }),
                Some("create%20reason"),
                "audit-text",
                "Text",
                Some("create reason"),
            ),
            (
                serde_json::json!({ "type": "Voice", "name": "audit-voice" }),
                None,
                "audit-voice",
                "Voice",
                None,
            ),
        ];

        let mut created = Vec::new();
        for (body, header, name, kind, expected_reason) in requests {
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, header).await;
            assert_eq!(status, Status::Ok, "{}", text);
            let id = serde_json::from_str::<serde_json::Value>(&text).expect("a channel body")
                ["_id"]
                .as_str()
                .expect("a channel id")
                .to_string();
            created.push((id, name, kind, expected_reason));
        }

        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.channels.len(), server.channels.len() + 2);

        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 2, "one entry per create: {:?}", entries);
        for (id, name, kind, expected_reason) in &created {
            assert!(
                stored.channels.contains(id),
                "the target is the created channel: {:?}",
                stored.channels
            );
            let matching: Vec<_> = entries
                .iter()
                .filter(|entry| entry.target.as_deref() == Some(id.as_str()))
                .collect();
            assert_eq!(matching.len(), 1, "one entry for {}: {:?}", id, entries);
            let entry = matching[0];
            assert_eq!(entry.server, server.id);
            assert_eq!(entry.action, AuditLogAction::ChannelCreate);
            assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
            assert_eq!(entry.channel, None);
            assert_eq!(entry.count, None);
            assert_eq!(
                entry.changes,
                vec![
                    AuditLogChange::new("name", None, Some(AuditValue::String(name.to_string()))),
                    AuditLogChange::new("type", None, Some(AuditValue::String(kind.to_string()))),
                ]
            );
            assert_eq!(entry.reason.as_deref(), *expected_reason);
        }
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    #[test]
    fn a_create_without_manage_channel_is_refused_and_records_nothing() {
        crate::util::test::rt()
            .block_on(a_create_without_manage_channel_is_refused_and_records_nothing_case())
    }

    /// A member without ManageChannel is refused, nothing is created and
    /// nothing is recorded, although the request carried a valid reason.
    /// Mutation: the record moved above the permission check.
    async fn a_create_without_manage_channel_is_refused_and_records_nothing_case() {
        use crate::util::test::TestHarness;
        use revolt_database::Member;
        use rocket::http::Status;

        let harness = TestHarness::new().await;
        let (_, _owner_session, owner) = harness.new_user().await;
        let (_, session, member) = harness.new_user().await;
        let (server, _channels) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &member, None)
            .await
            .expect("member");

        let body = serde_json::json!({ "type": "Text", "name": "refused" });
        let (status, text) =
            post_channel(&harness, &session.token, &server.id, &body, Some("refused")).await;
        assert_eq!(status, Status::Forbidden, "{}", text);
        assert!(text.contains("MissingPermission"), "{}", text);
        assert!(text.contains("ManageChannel"), "{}", text);

        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.channels, server.channels, "no channel was created");
        let entries = audit_entries(&harness, &server.id).await;
        assert!(entries.is_empty(), "{:?}", entries);
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    #[test]
    fn a_too_long_reason_refuses_the_create() {
        crate::util::test::rt().block_on(a_too_long_reason_refuses_the_create_case())
    }

    /// A 513-character reason is refused with AuditLogReasonTooLong before
    /// anything happens: no channel exists and nothing is recorded. The same
    /// body with a 512-character reason is the positive control. Mutation:
    /// the validation moved below the create.
    async fn a_too_long_reason_refuses_the_create_case() {
        use crate::util::test::TestHarness;
        use revolt_database::AuditLogAction;
        use rocket::http::Status;

        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (server, _channels) = harness.new_server(&owner).await;
        let body = serde_json::json!({ "type": "Text", "name": "reasoned" });

        let too_long = "a".repeat(513);
        let (status, text) = post_channel(
            &harness,
            &session.token,
            &server.id,
            &body,
            Some(too_long.as_str()),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{}", text);
        assert!(text.contains("AuditLogReasonTooLong"), "{}", text);

        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.channels, server.channels, "no channel was created");
        let entries = audit_entries(&harness, &server.id).await;
        assert!(entries.is_empty(), "{:?}", entries);

        let longest = "a".repeat(512);
        let (status, text) = post_channel(
            &harness,
            &session.token,
            &server.id,
            &body,
            Some(longest.as_str()),
        )
        .await;
        assert_eq!(status, Status::Ok, "{}", text);
        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.channels.len(), server.channels.len() + 1);
        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        assert_eq!(entries[0].action, AuditLogAction::ChannelCreate);
        assert_eq!(entries[0].reason.as_deref(), Some(longest.as_str()));
    }

    // ---- voice settings on create ------------------------------------------

    fn voice(
        e2ee_mode: Option<v0::VoiceE2eeMode>,
        allow_guests: Option<bool>,
    ) -> v0::VoiceInformation {
        v0::VoiceInformation {
            max_users: Some(5),
            disabled: false,
            e2ee_mode,
            allow_guests,
        }
    }

    /// The error refused voice settings answer
    fn voice_refusal(voice: &v0::VoiceInformation, mode_feature_enabled: bool) -> ErrorType {
        new_voice_settings_with(Some(voice), mode_feature_enabled)
            .expect_err("the settings must be refused")
            .error_type
    }

    /// Settings with neither new key are stored as they were sent, whatever
    /// the feature switch says: nothing changes for the apps that exist. A
    /// body with no `voice` stays without one.
    #[test]
    fn voice_without_the_new_keys_is_left_as_sent() {
        for enabled in [false, true] {
            assert_eq!(
                new_voice_settings_with(None, enabled).expect("no voice"),
                None
            );

            for sent in [
                v0::VoiceInformation::default(),
                voice(None, None),
                v0::VoiceInformation {
                    max_users: None,
                    disabled: true,
                    e2ee_mode: None,
                    allow_guests: None,
                },
            ] {
                assert_eq!(
                    new_voice_settings_with(Some(&sent), enabled).expect("accepted"),
                    Some(sent.clone()),
                    "feature {}",
                    enabled
                );
            }
        }
    }

    /// `Automatic` and "no guests" are what an absent key means, so neither
    /// is ever stored, with the feature on or off. Control: the mode beside
    /// them survives.
    #[test]
    fn the_default_voice_spellings_are_not_stored() {
        for enabled in [false, true] {
            for sent in [
                voice(Some(v0::VoiceE2eeMode::Automatic), None),
                voice(None, Some(false)),
                voice(Some(v0::VoiceE2eeMode::Automatic), Some(false)),
            ] {
                assert_eq!(
                    new_voice_settings_with(Some(&sent), enabled).expect("accepted"),
                    Some(voice(None, None)),
                    "{:?}, feature {}",
                    sent,
                    enabled
                );
            }
        }

        assert_eq!(
            new_voice_settings_with(
                Some(&voice(Some(v0::VoiceE2eeMode::Open), Some(false))),
                true
            )
            .expect("accepted"),
            Some(voice(Some(v0::VoiceE2eeMode::Open), None))
        );
    }

    /// With the feature on, a mode and the guest setting are stored as sent.
    #[test]
    fn a_mode_and_guests_are_stored_while_the_feature_is_on() {
        for sent in [
            voice(Some(v0::VoiceE2eeMode::Open), None),
            voice(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            voice(Some(v0::VoiceE2eeMode::Open), Some(true)),
        ] {
            assert_eq!(
                new_voice_settings_with(Some(&sent), true).expect("accepted"),
                Some(sent.clone())
            );
        }
    }

    /// A mode this build does not know is never stored, feature on or off.
    #[test]
    fn an_unknown_voice_mode_is_refused() {
        for enabled in [false, true] {
            for guests in [None, Some(false), Some(true)] {
                let error =
                    voice_refusal(&voice(Some(v0::VoiceE2eeMode::Unknown), guests), enabled);
                assert!(
                    matches!(error, ErrorType::InvalidOperation),
                    "guests {:?}, feature {}: {:?}",
                    guests,
                    enabled,
                    error
                );
            }
        }
    }

    /// Guests are only let into a channel that is Open: asked for with no
    /// mode, with Automatic or with Encrypted only, they are refused, feature
    /// on or off. (Open with guests is accepted above.)
    #[test]
    fn guests_without_open_are_refused() {
        for enabled in [false, true] {
            for mode in [
                None,
                Some(v0::VoiceE2eeMode::Automatic),
                Some(v0::VoiceE2eeMode::EncryptedOnly),
            ] {
                let error = voice_refusal(&voice(mode, Some(true)), enabled);
                assert!(
                    matches!(error, ErrorType::InvalidOperation),
                    "mode {:?}, feature {}: {:?}",
                    mode,
                    enabled,
                    error
                );
            }
        }
    }

    /// With the feature off, nothing but the defaults can be stored: Open,
    /// Encrypted only and guests turned on each answer `FeatureDisabled`
    /// naming the feature. (The same settings are accepted with it on,
    /// above.)
    #[test]
    fn a_mode_or_guests_are_refused_while_the_feature_is_off() {
        for sent in [
            voice(Some(v0::VoiceE2eeMode::Open), None),
            voice(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            voice(Some(v0::VoiceE2eeMode::Open), Some(true)),
        ] {
            let error = voice_refusal(&sent, false);
            assert!(
                matches!(
                    &error,
                    ErrorType::FeatureDisabled { feature } if feature == "voice_e2ee_mode"
                ),
                "{:?}: {:?}",
                sent,
                error
            );
        }
    }

    /// The AFK channel never requires an encryption device: a body that
    /// would create one with `afk: true` is refused. Controls: no mode,
    /// Automatic and Open are accepted.
    #[test]
    fn afk_rejects_a_channel_that_requires_a_device() {
        for mode in [
            v0::VoiceE2eeMode::EncryptedOnly,
            v0::VoiceE2eeMode::Unknown,
        ] {
            let error = validate_afk_creation_shape(&data(
                v0::LegacyServerChannelType::Voice,
                Some(voice(Some(mode), None)),
            ))
            .expect_err("the AFK channel never requires a device");

            assert!(
                matches!(error.error_type, ErrorType::InvalidProperty),
                "{:?}",
                mode
            );
        }

        for mode in [
            None,
            Some(v0::VoiceE2eeMode::Automatic),
            Some(v0::VoiceE2eeMode::Open),
        ] {
            assert!(
                validate_afk_creation_shape(&data(
                    v0::LegacyServerChannelType::Voice,
                    Some(voice(mode, None)),
                ))
                .is_ok(),
                "{:?}",
                mode
            );
        }
    }

    /// The audit rows: nothing for a channel with default settings, the mode
    /// by its wire name when it is not Automatic, and guests only when on.
    #[test]
    fn the_audit_rows_name_only_voice_settings_that_are_not_the_default() {
        use revolt_database::{AuditLogChange, AuditValue, VoiceE2eeMode};

        let stored = |e2ee_mode, allow_guests| revolt_database::VoiceInformation {
            max_users: Some(5),
            disabled: false,
            e2ee_mode,
            allow_guests,
        };

        // No voice settings at all: a text channel, or a forum
        assert!(audit_voice_changes(None).is_empty());
        for plain in [
            revolt_database::VoiceInformation::default(),
            stored(None, None),
            stored(Some(VoiceE2eeMode::Automatic), Some(false)),
        ] {
            assert!(audit_voice_changes(Some(&plain)).is_empty(), "{:?}", plain);
        }

        assert_eq!(
            audit_voice_changes(Some(&stored(Some(VoiceE2eeMode::EncryptedOnly), None))),
            vec![AuditLogChange::new(
                "voice.e2ee_mode",
                None,
                Some(AuditValue::String("EncryptedOnly".to_string())),
            )]
        );
        assert_eq!(
            audit_voice_changes(Some(&stored(Some(VoiceE2eeMode::Open), Some(true)))),
            vec![
                AuditLogChange::new(
                    "voice.e2ee_mode",
                    None,
                    Some(AuditValue::String("Open".to_string())),
                ),
                AuditLogChange::new("voice.allow_guests", None, Some(AuditValue::Bool(true))),
            ]
        );
    }

    /// The voice settings are checked, and replaced by their stored form,
    /// after the permission check and before the AFK checks and the create:
    /// a refusal must leave no channel behind, and the create must never be
    /// handed the settings as they were sent (it stores them unchecked). The
    /// audit rows are read from the channel as stored and ride in the one
    /// entry. Mutations: the two statements removed, or moved below the
    /// create.
    #[test]
    fn the_voice_settings_are_checked_before_the_channel_exists() {
        const PERMISSION: &str =
            "permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageChannel)?;";
        const CHECK: &str = "let voice = new_voice_settings(data.voice.as_ref()).await?; \
             let data = v0::DataCreateServerChannel \u{7b} voice, ..data \u{7d};";
        const AFK: &str = "validate_afk_creation_shape(&data)?;";
        const CREATE: &str = "Channel::create_server_channel(db, &mut server, data, true).await?;";
        const ROWS: &str =
            "\u{5d} .into_iter() .chain(audit_voice_changes(channel.stored_voice())) .collect(),";

        let body = route_body();
        let mut last = 0;
        for needle in [PERMISSION, CHECK, AFK, CREATE, ROWS] {
            assert_eq!(
                body.matches(needle).count(),
                1,
                "the create must carry `{}` exactly once: {}",
                needle,
                body
            );
            let at = body.find(needle).expect("counted above");
            assert!(last < at, "`{}` is out of order: {}", needle, body);
            last = at;
        }
    }

    /// The voice settings a channel is stored with, read back from the
    /// database
    async fn stored_voice(
        harness: &crate::util::test::TestHarness,
        channel_id: &str,
    ) -> Option<revolt_database::VoiceInformation> {
        harness
            .db
            .fetch_channel(channel_id)
            .await
            .expect("the channel")
            .stored_voice()
            .cloned()
    }

    /// The id in a channel reply
    fn created_id(text: &str) -> String {
        serde_json::from_str::<serde_json::Value>(text).expect("a channel body")["_id"]
            .as_str()
            .expect("a channel id")
            .to_string()
    }

    /// In a Protected server only a voice channel is asked for, with no mode
    /// of its own.
    /// Controls: `protected_server_voice` not asked; the mode left in the
    /// request (the switched-off mode feature then refuses it)
    #[test]
    fn a_protected_server_is_asked_for_voice_channels_only() {
        use super::protected_server_request;

        let voice = |e2ee_mode| {
            Some(v0::VoiceInformation {
                max_users: Some(5),
                disabled: false,
                e2ee_mode,
                allow_guests: None,
            })
        };
        let request = |channel_type, voice| v0::DataCreateServerChannel {
            afk: None,
            ..data(channel_type, voice)
        };
        for mode in [
            None,
            Some(v0::VoiceE2eeMode::Automatic),
            Some(v0::VoiceE2eeMode::EncryptedOnly),
        ] {
            let sent = request(v0::LegacyServerChannelType::Voice, voice(mode));
            let asked = protected_server_request(sent).expect("a voice channel");
            assert_eq!(asked.voice, voice(None), "{mode:?}");
            new_voice_settings_with(asked.voice.as_ref(), false).expect("no mode to switch on");
        }
        for refused in [
            request(v0::LegacyServerChannelType::Text, None),
            request(v0::LegacyServerChannelType::Text, voice(None)),
            request(v0::LegacyServerChannelType::Forum, None),
            request(
                v0::LegacyServerChannelType::Voice,
                voice(Some(v0::VoiceE2eeMode::Open)),
            ),
            data(v0::LegacyServerChannelType::Voice, None),
        ] {
            let error = protected_server_request(refused.clone()).expect_err("refused");
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{:?}: {:?}",
                refused,
                error
            );
        }
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    #[test]
    fn a_protected_server_gains_voice_channels_only() {
        crate::util::test::rt()
            .block_on(Box::pin(a_protected_server_gains_voice_channels_only_case()))
    }

    /// Through the route, with Protected servers on and the switch for the
    /// mode off: the owner makes a voice channel by the request of an old app
    /// and of a new one, each stored Encrypted only and without a text chat,
    /// audited, and closed to someone who is not a member. Everything else is
    /// refused with nothing stored, and a member without the permission is
    /// told only that. Every request has a server of its own, as creations
    /// are limited per server.
    ///
    /// Controls: `server.protected_mode` not read in the route (the mode and
    /// `afk` are then answered by their own rules); `no_text` not stamped
    /// (the outsider is let in)
    async fn a_protected_server_gains_voice_channels_only_case() {
        use crate::routes::servers::server_create::tests::{protected_server, servers_on, staff};
        use crate::util::test::TestHarness;
        use rocket::http::Status;

        servers_on().await;
        let harness = TestHarness::new().await;
        assert!(
            !revolt_config::config()
                .await
                .features
                .voice_e2ee_mode
                .enabled,
            "the control: the feature is off in the test config"
        );
        let (session, owner) = staff(&harness).await;
        let (_, other_session, other) = harness.new_user().await;

        for body in [
            serde_json::json!({ "type": "Voice", "name": "v" }),
            serde_json::json!({
                "type": "Voice", "name": "v", "voice": { "e2ee_mode": "EncryptedOnly" }
            }),
        ] {
            let server = protected_server(&harness, &owner).await;
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, None).await;
            assert_eq!(status, Status::Ok, "{}: {}", body, text);
            let id = created_id(&text);
            let channel = harness.db.fetch_channel(&id).await.expect("the channel");
            assert!(channel.refuse_no_text().is_err(), "{}: {:?}", body, channel);
            let voice = channel.stored_voice().expect("a voice channel");
            assert!(voice.encrypted_only_without_guests(), "{:?}", voice);
            let stored = harness.db.fetch_server(&server.id).await.expect("server");
            assert_eq!(stored.channels.len(), 2, "{:?}", stored.channels);
            assert_eq!(stored.channels[1], id);
            assert_eq!(audit_entries(&harness, &server.id).await.len(), 1);

            let outsider = revolt_database::refuse_call_outsider(&harness.db, &other, &channel)
                .await
                .expect("every row can be read");
            assert!(outsider.is_err(), "{}", body);
            let own = revolt_database::refuse_call_outsider(&harness.db, &owner, &channel)
                .await
                .expect("every row can be read");
            assert!(own.is_ok(), "{}", body);
        }

        for body in [
            serde_json::json!({ "type": "Text", "name": "t" }),
            serde_json::json!({ "type": "Text", "name": "t", "announcement": true }),
            serde_json::json!({ "type": "Forum", "name": "f" }),
            serde_json::json!({ "type": "Voice", "name": "v", "afk": true }),
            serde_json::json!({
                "type": "Voice", "name": "v", "afk": true, "afk_timeout_never": true
            }),
            serde_json::json!({ "type": "Voice", "name": "v", "voice": { "e2ee_mode": "Open" } }),
        ] {
            let server = protected_server(&harness, &owner).await;
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, None).await;
            assert_eq!(status, Status::BadRequest, "{}: {}", body, text);
            assert!(text.contains("InvalidOperation"), "{}: {}", body, text);
            let stored = harness.db.fetch_server(&server.id).await.expect("server");
            assert_eq!(stored, server, "{}", body);
            let rows = harness.db.fetch_channel_ids_by_server(&server.id).await;
            assert_eq!(rows.expect("ids"), server.channels, "{}", body);
            assert!(audit_entries(&harness, &server.id).await.is_empty());
        }

        let server = protected_server(&harness, &owner).await;
        let body = serde_json::json!({ "type": "Voice", "name": "v" });
        revolt_database::Member::create(&harness.db, &server, &other, None)
            .await
            .expect("member");
        let (status, text) =
            post_channel(&harness, &other_session.token, &server.id, &body, None).await;
        assert_eq!(status, Status::Forbidden, "{}", text);
        assert!(text.contains("MissingPermission"), "{}", text);
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    #[test]
    fn a_protected_server_gains_no_channel_while_the_switches_are_off() {
        crate::util::test::rt().block_on(Box::pin(
            a_protected_server_gains_no_channel_while_the_switches_are_off_case(),
        ))
    }

    /// The configuration of the tests, where Protected servers can't be made:
    /// a voice channel for one that is there names the switch. A request that
    /// would be refused with them on, too, gets the same answer as then.
    /// Nothing is stored either way.
    ///
    /// Controls: the switch not asked in the route (the channel is made); the
    /// switch asked before the request is looked at
    async fn a_protected_server_gains_no_channel_while_the_switches_are_off_case() {
        use crate::routes::servers::protected_state::fixture::store_server;
        use crate::routes::servers::server_create::tests::staff;
        use crate::util::test::TestHarness;
        use rocket::http::Status;

        let harness = TestHarness::new().await;
        let (session, owner) = staff(&harness).await;
        let (server, _) = store_server(&harness, &owner).await;
        for (body, error) in [
            (
                serde_json::json!({ "type": "Voice", "name": "v" }),
                "FeatureDisabled",
            ),
            (
                serde_json::json!({ "type": "Text", "name": "t" }),
                "InvalidOperation",
            ),
            (
                serde_json::json!({ "type": "Voice", "name": "v", "afk": true }),
                "InvalidOperation",
            ),
        ] {
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, None).await;
            assert_eq!(status, Status::BadRequest, "{}: {}", body, text);
            let answer: serde_json::Value = serde_json::from_str(&text).expect("an error");
            assert_eq!(answer["type"], error, "{}", body);
            if error == "FeatureDisabled" {
                assert_eq!(answer["feature"], "protected_servers", "{}", body);
            }
            let stored = harness.db.fetch_server(&server.id).await.expect("server");
            assert_eq!(stored, server, "{}", body);
            let rows = harness.db.fetch_channel_ids_by_server(&server.id).await;
            assert_eq!(rows.expect("ids"), server.channels, "{}", body);
        }
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    #[test]
    fn a_mode_or_guests_on_create_are_refused_while_the_feature_is_off() {
        crate::util::test::rt()
            .block_on(a_mode_or_guests_on_create_are_refused_while_the_feature_is_off_case())
    }

    /// The default config: the `voice_e2ee_mode` feature is off. Through the
    /// route, as the server OWNER (who holds every permission, so a refusal
    /// written as a permission check could not pass this): a mode, guests,
    /// an unknown mode and guests without Open are each refused, nothing is
    /// created and nothing is recorded. Bodies without the new keys, and the
    /// default spellings, create the channel exactly as before: the reply and
    /// the stored row carry neither key, and the audit entry has its two
    /// rows. Every request has a server of its own, as creations are limited
    /// per server.
    async fn a_mode_or_guests_on_create_are_refused_while_the_feature_is_off_case() {
        use crate::util::test::TestHarness;
        use rocket::http::Status;

        let harness = TestHarness::new().await;
        assert!(
            !revolt_config::config()
                .await
                .features
                .voice_e2ee_mode
                .enabled,
            "the control: the feature is off in the test config"
        );
        let (_, session, owner) = harness.new_user().await;

        let refused = [
            (
                serde_json::json!({
                    "type": "Voice", "name": "v", "voice": { "e2ee_mode": "Open" }
                }),
                "FeatureDisabled",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "v", "voice": { "e2ee_mode": "EncryptedOnly" }
                }),
                "FeatureDisabled",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "v",
                    "voice": { "e2ee_mode": "Open", "allow_guests": true }
                }),
                "FeatureDisabled",
            ),
            (
                serde_json::json!({
                    "type": "Text", "name": "t", "voice": { "e2ee_mode": "Open" }
                }),
                "FeatureDisabled",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "v", "voice": { "e2ee_mode": "SomethingNew" }
                }),
                "InvalidOperation",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "v", "voice": { "allow_guests": true }
                }),
                "InvalidOperation",
            ),
        ];
        for (body, error) in refused {
            let (server, _channels) = harness.new_server(&owner).await;
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, None).await;
            assert_eq!(status, Status::BadRequest, "{}: {}", body, text);
            assert!(text.contains(error), "{}: {}", body, text);
            if error == "FeatureDisabled" {
                assert!(text.contains("voice_e2ee_mode"), "{}: {}", body, text);
            }

            let stored = harness.db.fetch_server(&server.id).await.expect("server");
            assert_eq!(stored.channels, server.channels, "{}: a channel was created", body);
            let entries = audit_entries(&harness, &server.id).await;
            assert!(entries.is_empty(), "{}: {:?}", body, entries);
        }

        let accepted = [
            (
                serde_json::json!({ "type": "Voice", "name": "plain" }),
                serde_json::json!({}),
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "limited", "voice": { "max_users": 5 }
                }),
                serde_json::json!({ "max_users": 5 }),
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "off", "voice": { "disabled": true }
                }),
                serde_json::json!({ "disabled": true }),
            ),
            (
                serde_json::json!({ "type": "Text", "name": "text-voice", "voice": {} }),
                serde_json::json!({}),
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "spelled",
                    "voice": { "e2ee_mode": "Automatic", "allow_guests": false }
                }),
                serde_json::json!({}),
            ),
        ];
        for (body, voice) in accepted {
            let (server, _channels) = harness.new_server(&owner).await;
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, None).await;
            assert_eq!(status, Status::Ok, "{}: {}", body, text);
            let answer: serde_json::Value = serde_json::from_str(&text).expect("a channel body");
            assert_eq!(answer["voice"], voice, "{}: {}", body, text);

            let stored = stored_voice(&harness, &created_id(&text))
                .await
                .expect("voice settings");
            assert_eq!(stored.e2ee_mode, None, "{}", body);
            assert_eq!(stored.allow_guests, None, "{}", body);

            let entries = audit_entries(&harness, &server.id).await;
            assert_eq!(entries.len(), 1, "{}: {:?}", body, entries);
            let keys: Vec<&str> = entries[0]
                .changes
                .iter()
                .map(|change| change.key.as_str())
                .collect();
            assert_eq!(keys, ["name", "type"], "{}", body);
        }

        // A text channel with no `voice` still has none
        let (server, _channels) = harness.new_server(&owner).await;
        let body = serde_json::json!({ "type": "Text", "name": "text" });
        let (status, text) = post_channel(&harness, &session.token, &server.id, &body, None).await;
        assert_eq!(status, Status::Ok, "{}", text);
        assert_eq!(stored_voice(&harness, &created_id(&text)).await, None);
    }

    // Compile-only without RabbitMQ: see the behavior section note above.
    // nextest only: it sets the config, which works once per process.
    #[test]
    fn a_mode_and_guests_are_stored_on_create_with_the_feature_on() {
        crate::util::test::rt()
            .block_on(a_mode_and_guests_are_stored_on_create_with_the_feature_on_case())
    }

    /// The `voice_e2ee_mode` feature turned on. A mode and the guest setting
    /// are stored as sent, reach the reply, and are named in the one audit
    /// entry; a Text body with `voice` is checked the same way. Still
    /// refused, with nothing created: an unknown mode, guests without Open,
    /// and an AFK channel that would require a device. Controls: a plain
    /// voice channel is stored with neither key, and an Open AFK channel is
    /// designated.
    async fn a_mode_and_guests_are_stored_on_create_with_the_feature_on_case() {
        use crate::util::test::TestHarness;
        use revolt_database::{AuditLogChange, AuditValue, VoiceE2eeMode};
        use rocket::http::Status;

        crate::util::test::voice_mode_on().await;
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        // Open with guests
        let (server, _channels) = harness.new_server(&owner).await;
        let body = serde_json::json!({
            "type": "Voice", "name": "lobby",
            "voice": { "e2ee_mode": "Open", "allow_guests": true }
        });
        let (status, text) = post_channel(&harness, &session.token, &server.id, &body, None).await;
        assert_eq!(status, Status::Ok, "{}", text);
        let answer: serde_json::Value = serde_json::from_str(&text).expect("a channel body");
        assert_eq!(
            answer["voice"],
            serde_json::json!({ "e2ee_mode": "Open", "allow_guests": true }),
            "{}",
            text
        );
        let stored = stored_voice(&harness, &created_id(&text))
            .await
            .expect("voice settings");
        assert_eq!(stored.e2ee_mode, Some(VoiceE2eeMode::Open));
        assert_eq!(stored.allow_guests, Some(true));
        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        assert_eq!(
            entries[0].changes,
            vec![
                AuditLogChange::new("name", None, Some(AuditValue::String("lobby".to_string()))),
                AuditLogChange::new("type", None, Some(AuditValue::String("Voice".to_string()))),
                AuditLogChange::new(
                    "voice.e2ee_mode",
                    None,
                    Some(AuditValue::String("Open".to_string())),
                ),
                AuditLogChange::new("voice.allow_guests", None, Some(AuditValue::Bool(true))),
            ]
        );

        // A Text body with `voice` is a voice channel too
        let (server, _channels) = harness.new_server(&owner).await;
        let body = serde_json::json!({
            "type": "Text", "name": "sealed", "voice": { "e2ee_mode": "EncryptedOnly" }
        });
        let (status, text) = post_channel(&harness, &session.token, &server.id, &body, None).await;
        assert_eq!(status, Status::Ok, "{}", text);
        let stored = stored_voice(&harness, &created_id(&text))
            .await
            .expect("voice settings");
        assert_eq!(stored.e2ee_mode, Some(VoiceE2eeMode::EncryptedOnly));
        assert_eq!(stored.allow_guests, None);
        let entries = audit_entries(&harness, &server.id).await;
        assert_eq!(entries.len(), 1, "{:?}", entries);
        assert_eq!(
            entries[0].changes.last(),
            Some(&AuditLogChange::new(
                "voice.e2ee_mode",
                None,
                Some(AuditValue::String("EncryptedOnly".to_string())),
            ))
        );
        assert_eq!(entries[0].changes.len(), 3, "{:?}", entries);

        // Still refused, and nothing is created
        let refused = [
            (
                serde_json::json!({
                    "type": "Voice", "name": "v", "voice": { "e2ee_mode": "SomethingNew" }
                }),
                "InvalidOperation",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "v", "voice": { "allow_guests": true }
                }),
                "InvalidOperation",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "v",
                    "voice": { "e2ee_mode": "EncryptedOnly", "allow_guests": true }
                }),
                "InvalidOperation",
            ),
            (
                serde_json::json!({
                    "type": "Voice", "name": "AFK", "afk": true,
                    "voice": { "e2ee_mode": "EncryptedOnly" }
                }),
                "InvalidProperty",
            ),
        ];
        for (body, error) in refused {
            let (server, _channels) = harness.new_server(&owner).await;
            let (status, text) =
                post_channel(&harness, &session.token, &server.id, &body, None).await;
            assert_eq!(status, Status::BadRequest, "{}: {}", body, text);
            assert!(text.contains(error), "{}: {}", body, text);

            let stored = harness.db.fetch_server(&server.id).await.expect("server");
            assert_eq!(stored.channels, server.channels, "{}: a channel was created", body);
            assert_eq!(stored.afk_channel_id, None, "{}", body);
        }

        // The controls: an Open AFK channel, and a plain voice channel
        let (server, _channels) = harness.new_server(&owner).await;
        let body = serde_json::json!({
            "type": "Voice", "name": "AFK", "afk": true, "voice": { "e2ee_mode": "Open" }
        });
        let (status, text) = post_channel(&harness, &session.token, &server.id, &body, None).await;
        assert_eq!(status, Status::Ok, "{}", text);
        let stored = harness.db.fetch_server(&server.id).await.expect("server");
        assert_eq!(stored.afk_channel_id, Some(created_id(&text)));

        let (server, _channels) = harness.new_server(&owner).await;
        let body = serde_json::json!({ "type": "Voice", "name": "plain" });
        let (status, text) = post_channel(&harness, &session.token, &server.id, &body, None).await;
        assert_eq!(status, Status::Ok, "{}", text);
        let answer: serde_json::Value = serde_json::from_str(&text).expect("a channel body");
        assert_eq!(answer["voice"], serde_json::json!({}), "{}", text);
        let stored = stored_voice(&harness, &created_id(&text))
            .await
            .expect("voice settings");
        assert_eq!(stored.e2ee_mode, None);
        assert_eq!(stored.allow_guests, None);
    }
}
