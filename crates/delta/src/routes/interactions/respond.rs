use std::time::{SystemTime, UNIX_EPOCH};

use iso8601_timestamp::Timestamp;
use revolt_database::events::client::EventV1;
use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::util::reference::Reference;
use revolt_database::{
    Channel, Database, InteractionKind, Message, MessageFlagsValue, MessageInteraction,
    PartialMessage, User, AMQP,
};
use revolt_models::v0::{self, MessageFlags};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission, PermissionQuery};
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;
use ulid::Ulid;
use validator::Validate;

/// # Respond to Interaction
///
/// Respond to an interaction as its target bot. Requires the bot's session
/// (bot token) AND the interaction's single-use response token; the response
/// window closes 15 minutes after invocation.
///
/// The reply is a regular channel message carrying the unforgeable
/// `Interaction` flag and `command_context` ("used /cmd") — the regular send
/// path rejects both, so their presence proves authenticity.
#[openapi(tag = "Interactions")]
#[post("/<target>/respond", data = "<data>")]
pub async fn interaction_respond(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    target: Reference<'_>,
    data: Json<v0::DataInteractionRespond>,
) -> Result<Json<v0::Message>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // Only bots respond to interactions.
    if user.bot.is_none() {
        return Err(create_error!(IsNotBot));
    }

    let interaction = db.fetch_interaction(target.id).await?;

    // Wrong-bot probes get NotFound (no existence leak), and the token check
    // is constant-time — the two combined defeat cross-bot response forgery.
    if interaction.bot_id != user.id {
        return Err(create_error!(NotFound));
    }
    interaction.assert_token(&data.token)?;

    // Every kind whose answer is a message lands here. Autocomplete is
    // answered on its own route: its reply is a list of suggestions for one
    // user's dropdown, not a message anyone else ever sees.
    if !matches!(
        interaction.kind,
        InteractionKind::Command | InteractionKind::Component | InteractionKind::ModalSubmit
    ) {
        return Err(create_error!(InvalidOperation));
    }

    // A form is only answerable once it has actually been filled in.
    // Unreachable today — a submission's token first reaches the bot on
    // submission — but it is the only thing standing between a bot and a
    // server-attributed "used /cmd" message for a form nobody submitted, and
    // the two slots are deliberately independent.
    if matches!(interaction.kind, InteractionKind::ModalSubmit) && !interaction.submitted {
        return Err(create_error!(InvalidOperation));
    }

    if let Some(components) = &data.components {
        // On the edit path an explicit empty array means "remove the rows"
        // (one-shot flows must be able to retire their buttons); everywhere
        // else components must be structurally valid, which implies
        // non-empty.
        if !(data.edit && components.is_empty()) {
            v0::ActionRow::validate_structure(components)
                .map_err(|error| create_error!(FailedValidation { error }))?;
        }
    }

    // Editing targets the message the interaction came from, so it needs
    // one: a component click, or a modal opened from a component click
    // (which carries the host message forward).
    if data.edit
        && (!matches!(
            interaction.kind,
            InteractionKind::Component | InteractionKind::ModalSubmit
        ) || interaction.message_id.is_none())
    {
        return Err(create_error!(InvalidOperation));
    }

    // Ephemeral responses are delivery-only: editing a persisted message
    // "ephemerally" is a contradiction, and components on a never-persisted
    // message would be dead buttons (the interact route resolves custom_ids
    // against stored messages).
    if data.ephemeral && (data.edit || data.components.is_some()) {
        return Err(create_error!(InvalidOperation));
    }

    // A response must change something: a new message needs content or
    // components; an edit needs at least one of the two to replace.
    if data.content.is_none() && data.components.is_none() {
        return Err(create_error!(FailedValidation {
            error: "response must carry content or components".to_string()
        }));
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    if interaction.is_expired(now_ms) {
        return Err(create_error!(InteractionExpired));
    }

    // Re-check the bot's standing NOW, not at invoke time: in the 15-minute
    // window the bot can be kicked, lose SendMessage, or the channel can be
    // deleted — a stale interaction must not bypass any of that.
    let channel = db
        .fetch_channel(&interaction.channel_id)
        .await
        .map_err(|_| create_error!(NotFound))?;

    if let Channel::Group { recipients, .. } = &channel {
        if !recipients.contains(&user.id) {
            return Err(create_error!(NotFound));
        }
    }

    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;

    // A voice channel without a text chat takes no reply. The ephemeral reply
    // below never reaches `insert_message`, so it is refused here only.
    permission_channel.refuse_no_text()?;

    // A thread archived/locked since invocation rejects the response too.
    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;

    // A protected channel carries only ciphertext the server cannot read, so
    // no bot may answer into it. Refused after the standing re-check (a bot
    // that can no longer see the channel learns nothing about its status)
    // and before the edit fetch and the slot claim, so it covers every path
    // below, including the ephemeral reply that never reaches
    // `insert_message`. A thread is judged by its parent too (W2 audit B1).
    // An encrypted-only group takes no bot reply either, refused at the same
    // point.
    crate::util::interactions::ensure_interactions_allowed_in(
        db,
        &user,
        &channel,
        &permission_channel,
        // Bot-authenticated: a bot holds no session
        None,
    )
    .await?;

    // Edit path: fetch and verify the component's host message BEFORE
    // claiming the single-use slot, so a deleted message doesn't burn it.
    let mut edit_target = None;
    if data.edit {
        let Some(message_id) = interaction.message_id.clone() else {
            return Err(create_error!(InvalidOperation));
        };
        let message = db
            .fetch_message(&message_id)
            .await
            .map_err(|_| create_error!(NotFound))?;

        // Bots only ever edit their own component message, in the channel
        // the interaction was created in.
        if message.author != user.id || message.channel != interaction.channel_id {
            return Err(create_error!(InvalidOperation));
        }

        edit_target = Some(message);
    }

    // Single-use: atomically claim the response slot (replay defence).
    // A transient send/update failure AFTER this point burns the slot —
    // accepted trade-off (slice-1 LOW-11, Discord-comparable): the claim
    // must precede the side effect or replays could double-post.
    if !db.try_claim_interaction_response(&interaction.id).await? {
        return Err(create_error!(InteractionAlreadyResponded));
    }

    if let Some(mut message) = edit_target {
        // Component-driven update of the original bot message; fans out as
        // a regular MessageUpdate on the channel topic.
        let mut partial = PartialMessage {
            edited: Some(Timestamp::now_utc()),
            ..Default::default()
        };
        let mut remove = Vec::new();
        if let Some(content) = data.content {
            partial.content = Some(content);
        }
        if let Some(components) = data.components {
            if components.is_empty() {
                // Explicit empty array retires the rows entirely
                remove.push(revolt_database::FieldsMessage::Components);
            } else {
                partial.components = Some(components);
            }
        }

        message.update(db, partial, remove).await?;

        let expiry =
            revolt_database::AttachmentExpiry::for_message(db, &message, Some(&channel)).await;
        return Ok(Json(message.into_model(None, None, expiry)));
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

    let mut message = match interaction.kind {
        // A modal submission inherits the command name from the interaction
        // that opened it, so a form filled in mid-command still attributes
        // to the command the user actually typed. Submissions opened from a
        // component click carry no command name and fall to the arm below.
        InteractionKind::Command | InteractionKind::ModalSubmit
            if interaction.command_name.is_some() =>
        {
            // Exact DiceRoll pattern: the flag is set here, server-side, and
            // the regular send path rejects client-supplied flag values
            // above 7 — flag + command_context prove "used /cmd".
            let mut flags = MessageFlagsValue(0);
            flags.set(MessageFlags::Interaction, true);

            Message {
                flags: Some(flags.0),
                command_context: Some(MessageInteraction {
                    id: interaction.id.clone(),
                    user_id: interaction.user_id.clone(),
                    command_name: interaction.command_name.clone().unwrap_or_default(),
                }),
                ..Default::default()
            }
        }
        // Component follow-ups are plain bot messages; provenance comes
        // from replying to the message the component lives on ("used /cmd"
        // is reserved for actual command invocations).
        InteractionKind::Component | InteractionKind::ModalSubmit => Message {
            replies: interaction.message_id.clone().map(|id| vec![id]),
            ..Default::default()
        },
        // Rejected above.
        _ => return Err(create_error!(InvalidOperation)),
    };

    message.id = Ulid::new().to_string();
    message.channel = channel.id().to_string();
    message.author = user.id.clone();
    message.content = data.content;
    message.components = data.components;

    if data.ephemeral {
        // Delivery-only: skip persistence, the channel topic, AMQP push,
        // unread/mention processing, and last_message_id — the response
        // exists solely as this one event on the invoker's private topic.
        // The slot claim above still applies: one response per interaction
        // regardless of visibility.
        let expiry =
            revolt_database::AttachmentExpiry::for_message(db, &message, Some(&channel)).await;
        let model = message.into_model(Some(model_user), model_member, expiry);
        EventV1::InteractionEphemeralMessage {
            message: model.clone(),
        }
        .private(interaction.user_id.clone())
        .await;

        return Ok(Json(model));
    }

    message
        .send(
            db,
            Some(amqp),
            v0::MessageAuthor::User(&author),
            Some(model_user.clone()),
            model_member.clone(),
            &channel,
            false,
        )
        .await?;

    let expiry = revolt_database::AttachmentExpiry::for_message(db, &message, Some(&channel)).await;
    Ok(Json(message.into_model(
        Some(model_user),
        model_member,
        expiry,
    )))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::events::client::EventV1;
    use revolt_database::{
        Bot, Interaction, InteractionKind, Member, Message, MessageFlagsValue, Server, User,
    };
    use revolt_models::v0::{self, MessageFlags};
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;

    async fn setup_bot(
        harness: &TestHarness,
        owner: &User,
        server: &Server,
    ) -> (Bot, User) {
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), owner, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        Member::create(&harness.db, server, &bot_user, None)
            .await
            .expect("bot member");
        (bot, bot_user)
    }

    fn interaction_row(
        id: String,
        token: &str,
        bot_id: &str,
        user_id: &str,
        channel_id: &str,
    ) -> Interaction {
        Interaction {
            id,
            kind: InteractionKind::Command,
            token: token.to_string(),
            bot_id: bot_id.to_string(),
            user_id: user_id.to_string(),
            channel_id: channel_id.to_string(),
            message_id: None,
            command_id: Some("01COMMAND000000000000000000".to_string()),
            command_name: Some("ping".to_string()),
            custom_id: None,
            values: Vec::new(),
            options: Default::default(),
            focused_option: None,
            modal: None,
            submitted_values: Vec::new(),
            submitted: false,
            responded: false,
        }
    }

    #[test]
    fn respond_flow_token_replay_and_expiry() {
        crate::util::test::rt().block_on(respond_flow_token_replay_and_expiry_case())
    }

    async fn respond_flow_token_replay_and_expiry_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let (bot, _) = setup_bot(&harness, &user, &server).await;
        let (other_bot, _) = setup_bot(&harness, &user, &server).await;

        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "sekrit-token",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        // Wrong token → 401 (constant-time compare, same NotAuthenticated)
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "wrong", "content": "Pong!" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Unauthorized);

        // Another bot with the right token → 404 (no existence leak)
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", other_bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "sekrit-token", "content": "Pong!" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NotFound);

        // A regular user session cannot respond at all
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-session-token", _session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "token": "sekrit-token", "content": "Pong!" }).to_string())
            .dispatch()
            .await;
        assert_ne!(response.status(), Status::Ok);

        // Right bot + right token → 200 with unforgeable context
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "sekrit-token", "content": "Pong!" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");
        assert_eq!(message.author, bot.id);
        assert!(
            MessageFlagsValue(message.flags).has(MessageFlags::Interaction),
            "Interaction flag not set"
        );
        let context = message.command_context.expect("command context");
        assert_eq!(context.id, interaction.id);
        assert_eq!(context.user_id, user.id);
        assert_eq!(context.command_name, "ping");

        // Replay → 409 (single-use responded flip)
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "sekrit-token", "content": "Pong again!" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Conflict);

        // Expired interaction (stale ULID clock) → 410
        let stale = interaction_row(
            ulid::Ulid::from_parts(1_000_000, 42).to_string(),
            "sekrit-token",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness.db.insert_interaction(&stale).await.expect("stale");

        let response = harness
            .client
            .post(format!("/interactions/{}/respond", stale.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "sekrit-token", "content": "Too late" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Gone);
    }

    #[test]
    fn respond_rechecks_bot_standing_at_response_time() {
        crate::util::test::rt().block_on(respond_rechecks_bot_standing_at_response_time_case())
    }

    async fn respond_rechecks_bot_standing_at_response_time_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let (bot, bot_user) = setup_bot(&harness, &user, &server).await;

        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "sekrit-token",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        // Kick the bot between invoke and respond.
        let member = harness
            .db
            .fetch_member(&server.id, &bot_user.id)
            .await
            .expect("member");
        member
            .remove(
                &harness.db,
                &server,
                revolt_database::RemovalIntention::Kick,
                false,
            )
            .await
            .expect("kick bot");

        // The stale interaction must not let the kicked bot post.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "sekrit-token", "content": "I was kicked" }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "kicked bot must not respond into the channel"
        );
    }

    #[test]
    fn regular_send_cannot_forge_interaction_flag() {
        crate::util::test::rt().block_on(regular_send_cannot_forge_interaction_flag_case())
    }

    async fn regular_send_cannot_forge_interaction_flag_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        // Attempt to send a normal message carrying the Interaction flag bit
        // (bit 5 → value 32). The send path rejects flags > 7 outright.
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "totally used /ping",
                    "flags": 32
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "regular send must not accept the Interaction flag"
        );

        // And the context field is not accepted from clients either: it is
        // not part of DataMessageSend, so a message sent with it comes back
        // without any command_context.
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "content": "sneaky",
                    "command_context": {
                        "id": "01FAKE000000000000000000000",
                        "user_id": user.id,
                        "command_name": "ping"
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");
        assert!(
            message.command_context.is_none(),
            "client-supplied command_context must be stripped"
        );
    }
    fn component_message(channel_id: &str, author_id: &str) -> Message {
        Message {
            id: ulid::Ulid::new().to_string(),
            channel: channel_id.to_string(),
            author: author_id.to_string(),
            content: Some("pick something".to_string()),
            components: Some(vec![v0::ActionRow {
                components: vec![v0::Component::Button {
                    custom_id: "btn_a".to_string(),
                    label: "Click me".to_string(),
                    style: v0::ButtonStyle::Primary,
                    disabled: false,
                }],
            }]),
            ..Default::default()
        }
    }

    fn component_interaction_row(
        token: &str,
        bot_id: &str,
        user_id: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Interaction {
        Interaction {
            id: ulid::Ulid::new().to_string(),
            kind: InteractionKind::Component,
            token: token.to_string(),
            bot_id: bot_id.to_string(),
            user_id: user_id.to_string(),
            channel_id: channel_id.to_string(),
            message_id: Some(message_id.to_string()),
            command_id: None,
            command_name: None,
            custom_id: Some("btn_a".to_string()),
            values: Vec::new(),
            options: Default::default(),
            focused_option: None,
            modal: None,
            submitted_values: Vec::new(),
            submitted: false,
            responded: false,
        }
    }

    #[test]
    fn component_respond_edit_and_followup_paths() {
        crate::util::test::rt().block_on(component_respond_edit_and_followup_paths_case())
    }

    async fn component_respond_edit_and_followup_paths_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        let message = component_message(channel.id(), &bot.id);
        harness.db.insert_message(&message).await.expect("message");

        // Edit path: the bot updates the message the component lives on
        let interaction =
            component_interaction_row("tok-edit", &bot.id, &user.id, channel.id(), &message.id);
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        let new_components = json!([
            { "components": [
                { "type": "Button", "custom_id": "btn_b", "label": "Next", "style": "Secondary" }
            ] }
        ]);
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "token": "tok-edit",
                    "content": "updated!",
                    "components": new_components,
                    "edit": true
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        let updated = harness
            .db
            .fetch_message(&message.id)
            .await
            .expect("message");
        assert_eq!(updated.content.as_deref(), Some("updated!"));
        assert!(updated.edited.is_some(), "edit must stamp the timestamp");
        let rows = updated.components.expect("components");
        assert_eq!(rows[0].components[0].custom_id(), "btn_b");

        // The single-use slot still applies to edits (replay defence)
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-edit", "content": "again", "edit": true }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Conflict);

        // Follow-up path: a component response WITHOUT edit is a plain bot
        // message replying to the component's host message — no Interaction
        // flag, no command_context ("used /cmd" is reserved for commands).
        let followup =
            component_interaction_row("tok-new", &bot.id, &user.id, channel.id(), &message.id);
        harness
            .db
            .insert_interaction(&followup)
            .await
            .expect("interaction");

        let response = harness
            .client
            .post(format!("/interactions/{}/respond", followup.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-new", "content": "you clicked!" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let reply: v0::Message = response.into_json().await.expect("`Message`");
        assert_eq!(reply.replies, Some(vec![message.id.clone()]));
        assert!(
            !MessageFlagsValue(reply.flags).has(MessageFlags::Interaction),
            "component follow-ups are not command responses"
        );
        assert!(reply.command_context.is_none());

        // Editing is meaningless for Command interactions
        let command_interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-cmd",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness
            .db
            .insert_interaction(&command_interaction)
            .await
            .expect("interaction");
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", command_interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-cmd", "content": "nope", "edit": true }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "edit must be rejected for Command interactions"
        );

        // Retiring the rows: an edit with an explicit empty array clears
        // the message's components entirely (one-shot flows must be able
        // to take their buttons out of service).
        let clear = component_interaction_row(
            "tok-clear",
            &bot.id,
            &user.id,
            channel.id(),
            &message.id,
        );
        harness.db.insert_interaction(&clear).await.expect("row");
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", clear.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({ "token": "tok-clear", "edit": true, "components": [] }).to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let retired = harness
            .db
            .fetch_message(&message.id)
            .await
            .expect("message");
        assert!(
            retired.components.is_none(),
            "an empty array on the edit path must clear components"
        );

        // A response must change something
        let empty = component_interaction_row(
            "tok-empty",
            &bot.id,
            &user.id,
            channel.id(),
            &message.id,
        );
        harness.db.insert_interaction(&empty).await.expect("row");
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", empty.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-empty" }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "a response with neither content nor components is rejected"
        );
    }

    #[test]
    fn component_edit_of_deleted_message_does_not_burn_the_slot() {
        crate::util::test::rt().block_on(component_edit_of_deleted_message_does_not_burn_the_slot_case())
    }

    async fn component_edit_of_deleted_message_does_not_burn_the_slot_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        // Interaction points at a message that no longer exists
        let interaction = component_interaction_row(
            "tok-gone",
            &bot.id,
            &user.id,
            channel.id(),
            "01DELETED000000000000000000",
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-gone", "content": "edit me", "edit": true }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NotFound);

        // The failed edit must not have consumed the single-use slot: the
        // bot can still answer with a plain follow-up message.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-gone", "content": "fallback" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
    }

    #[test]
    fn component_edit_rechecks_bot_standing_at_response_time() {
        crate::util::test::rt().block_on(component_edit_rechecks_bot_standing_at_response_time_case())
    }

    async fn component_edit_rechecks_bot_standing_at_response_time_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, bot_user) = setup_bot(&harness, &user, &server).await;

        let message = component_message(channel.id(), &bot.id);
        harness.db.insert_message(&message).await.expect("message");

        let interaction = component_interaction_row(
            "tok-kicked",
            &bot.id,
            &user.id,
            channel.id(),
            &message.id,
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        // Kick the bot between click and respond — the permission re-check
        // must reject the EDIT path too, not just new-message responses.
        let member = harness
            .db
            .fetch_member(&server.id, &bot_user.id)
            .await
            .expect("member");
        member
            .remove(
                &harness.db,
                &server,
                revolt_database::RemovalIntention::Kick,
                false,
            )
            .await
            .expect("kick bot");

        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({ "token": "tok-kicked", "content": "still here", "edit": true })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "a kicked bot must not edit its component message"
        );

        let untouched = harness
            .db
            .fetch_message(&message.id)
            .await
            .expect("message");
        assert_eq!(
            untouched.content.as_deref(),
            Some("pick something"),
            "the message must be untouched after the rejected edit"
        );
    }

    #[test]
    fn ephemeral_respond_is_delivery_only() {
        crate::util::test::rt().block_on(ephemeral_respond_is_delivery_only_case())
    }

    async fn ephemeral_respond_is_delivery_only_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-eph",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        // Rejected combo first — validation precedes the slot claim, so the
        // interaction must remain answerable afterwards.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "token": "tok-eph",
                    "content": "secret",
                    "ephemeral": true,
                    "components": [
                        { "components": [
                            { "type": "Button", "custom_id": "x", "label": "X", "style": "Primary" }
                        ] }
                    ]
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "ephemeral+components must be rejected (dead buttons)"
        );

        // Plain ephemeral succeeds, carrying the unforgeable context.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({ "token": "tok-eph", "content": "only you", "ephemeral": true })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");
        assert_eq!(message.author, bot.id);
        assert!(
            MessageFlagsValue(message.flags).has(MessageFlags::Interaction),
            "ephemeral command responses still carry the Interaction flag"
        );
        assert_eq!(
            message.command_context.expect("context").id,
            interaction.id
        );

        // Never persisted.
        assert!(
            harness.db.fetch_message(&message.id).await.is_err(),
            "ephemeral responses must not be persisted"
        );

        // The single-use slot burns regardless of visibility: no visible
        // follow-up can ride the same interaction.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "token": "tok-eph", "content": "now visible" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Conflict);
    }

    #[test]
    fn ephemeral_component_respond_replies_without_flag() {
        crate::util::test::rt().block_on(ephemeral_component_respond_replies_without_flag_case())
    }

    async fn ephemeral_component_respond_replies_without_flag_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        let message = component_message(channel.id(), &bot.id);
        harness.db.insert_message(&message).await.expect("message");

        let interaction = component_interaction_row(
            "tok-eph-comp",
            &bot.id,
            &user.id,
            channel.id(),
            &message.id,
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        // Ephemeral edits are a contradiction — rejected before the slot
        // claim even for Component interactions where edit is otherwise
        // valid.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "token": "tok-eph-comp",
                    "content": "sneaky",
                    "edit": true,
                    "ephemeral": true
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "ephemeral+edit must be rejected"
        );

        // A plain ephemeral component response replies to the host message
        // with no Interaction flag ("used /cmd" stays command-only).
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({ "token": "tok-eph-comp", "content": "just for you", "ephemeral": true })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let reply: v0::Message = response.into_json().await.expect("`Message`");
        assert_eq!(reply.replies, Some(vec![message.id.clone()]));
        assert!(!MessageFlagsValue(reply.flags).has(MessageFlags::Interaction));
        assert!(reply.command_context.is_none());
        assert!(
            harness.db.fetch_message(&reply.id).await.is_err(),
            "ephemeral component responses must not be persisted"
        );
    }

    #[test]
    fn ephemeral_respond_delivers_only_to_invoker_private_topic() {
        crate::util::test::rt().block_on(ephemeral_respond_delivers_only_to_invoker_private_topic_case())
    }

    async fn ephemeral_respond_delivers_only_to_invoker_private_topic_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-topic",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({ "token": "tok-topic", "content": "only you", "ephemeral": true })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let ephemeral: v0::Message = response.into_json().await.expect("`Message`");

        // Marker published to the channel topic AFTER the respond: pub/sub
        // is FIFO per subscription, so once the marker is observed, every
        // event the respond route published — the private-topic delivery
        // and any channel-topic leak — is already in the event buffer.
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": "marker" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);

        // Single live stream session (parallel-suite noise can be heavy;
        // the wildcard psubscribe sees every test's events).
        harness
            .wait_for_event(channel.id(), |event| match event {
                EventV1::Message(message) => message.content.as_deref() == Some("marker"),
                _ => false,
            })
            .await;

        // The one delivery this slice exists to guarantee: the event lands
        // on the INVOKER's private topic ("{user_id}!"). Served from the
        // buffer filled while waiting for the marker above.
        let event = harness
            .wait_for_event(&format!("{}!", user.id), |event| match event {
                EventV1::InteractionEphemeralMessage { message } => message.id == ephemeral.id,
                _ => false,
            })
            .await;
        match event {
            EventV1::InteractionEphemeralMessage { message } => {
                assert_eq!(message.author, bot.id);
                assert_eq!(message.channel, channel.id());
            }
            _ => unreachable!(),
        }

        // Nothing about the ephemeral response reached the channel topic.
        harness.assert_no_buffered_event(channel.id(), |event| match event {
            EventV1::InteractionEphemeralMessage { message } => message.id == ephemeral.id,
            EventV1::Message(message) => message.id == ephemeral.id,
            _ => false,
        });
    }

    #[test]
    fn ephemeral_respond_rechecks_bot_standing_at_response_time() {
        crate::util::test::rt().block_on(ephemeral_respond_rechecks_bot_standing_at_response_time_case())
    }

    async fn ephemeral_respond_rechecks_bot_standing_at_response_time_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, bot_user) = setup_bot(&harness, &user, &server).await;

        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-eph-kick",
            &bot.id,
            &user.id,
            channel.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        let member = harness
            .db
            .fetch_member(&server.id, &bot_user.id)
            .await
            .expect("member");
        member
            .remove(
                &harness.db,
                &server,
                revolt_database::RemovalIntention::Kick,
                false,
            )
            .await
            .expect("kick bot");

        // The standing re-check applies to ephemeral delivery too — a
        // kicked bot must not reach the invoker's private topic either.
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(
                json!({ "token": "tok-eph-kick", "content": "psst", "ephemeral": true })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "a kicked bot must not deliver ephemeral responses"
        );
    }

    /// Answer a Command interaction in a protected channel (`ephemeral`
    /// picks the reply path), and prove the refusal: 400 `ChannelProtected`, the single-use slot still unclaimed,
    /// and no event on the channel topic or the invoker's private topic.
    /// Then the same request against a twin interaction in an unprotected
    /// channel of the same server succeeds (positive control).
    async fn assert_protected_respond_refused(ephemeral: bool) {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let protected = harness.new_protected_channel(&user, &session, &[]).await;
        assert!(protected.channel.is_protected());
        let open = harness.new_channel(&protected.server).await;
        let (bot, _) = setup_bot(&harness, &user, &protected.server).await;

        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-protected",
            &bot.id,
            &user.id,
            protected.channel.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");

        let body = json!({
            "token": "tok-protected",
            "content": "plaintext into a protected channel",
            "ephemeral": ephemeral
        })
        .to_string();

        let response = harness
            .client
            .post(format!("/interactions/{}/respond", interaction.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(body.clone())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);
        let error: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("JSON");
        assert_eq!(error["type"], "ChannelProtected", "{error}");

        // The refusal precedes the claim: the slot is still unused.
        let stored = harness
            .db
            .fetch_interaction(&interaction.id)
            .await
            .expect("interaction");
        assert!(
            !stored.responded,
            "a refused response must not claim the single-use slot"
        );

        // Marker published AFTER the refused respond (FIFO per subscription):
        // once it is observed, anything the respond published is buffered.
        let response = harness
            .client
            .post(format!("/channels/{}/messages", open.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": "marker" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        drop(response);
        harness
            .wait_for_event(open.id(), |event| match event {
                EventV1::Message(message) => message.content.as_deref() == Some("marker"),
                _ => false,
            })
            .await;

        harness.assert_no_buffered_event(protected.channel.id(), |event| match event {
            EventV1::Message(message) => message.author == bot.id,
            EventV1::InteractionEphemeralMessage { .. } => true,
            _ => false,
        });
        harness.assert_no_buffered_event(&format!("{}!", user.id), |event| {
            matches!(event, EventV1::InteractionEphemeralMessage { .. })
        });

        // Positive control: the identical request in an unprotected channel.
        let twin = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-protected",
            &bot.id,
            &user.id,
            open.id(),
        );
        harness.db.insert_interaction(&twin).await.expect("twin");
        let response = harness
            .client
            .post(format!("/interactions/{}/respond", twin.id))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(body)
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");
        assert_eq!(message.channel, open.id());
        assert_eq!(
            harness.db.fetch_message(&message.id).await.is_ok(),
            !ephemeral,
            "only the non-ephemeral twin is persisted"
        );
    }

    #[test]
    fn respond_in_protected_channel_refused_before_claim() {
        crate::util::test::rt().block_on(assert_protected_respond_refused(false))
    }

    #[test]
    fn ephemeral_respond_in_protected_channel_refused_before_claim() {
        crate::util::test::rt().block_on(assert_protected_respond_refused(true))
    }

    /// W2 audit B1: a thread is judged by its parent. A response (persisted
    /// or ephemeral) into a thread left under a protected parent (stored
    /// directly) is refused with `ChannelProtected` before the slot claim,
    /// and nothing is stored in the thread.
    ///
    /// Control: the `2acdf5f0` helper call (the thread judged alone) → the
    /// ephemeral reply is delivered (200) and the persisted one claims the
    /// slot before the floor refuses its row.
    #[test]
    fn respond_in_a_thread_under_a_protected_parent_is_refused_before_claim() {
        crate::util::test::rt()
            .block_on(respond_in_a_thread_under_a_protected_parent_is_refused_before_claim_case())
    }

    async fn respond_in_a_thread_under_a_protected_parent_is_refused_before_claim_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let protected = harness.new_protected_channel(&user, &session, &[]).await;
        let orphan = revolt_database::Channel::Thread {
            id: ulid::Ulid::new().to_string(),
            server: protected.server.id.clone(),
            parent_channel: protected.channel.id().to_string(),
            name: "Thread".to_string(),
            creator: user.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        harness.db.insert_channel(&orphan).await.expect("thread");
        let (bot, _) = setup_bot(&harness, &user, &protected.server).await;

        for ephemeral in [false, true] {
            let interaction = interaction_row(
                ulid::Ulid::new().to_string(),
                "tok-orphan",
                &bot.id,
                &user.id,
                orphan.id(),
            );
            harness
                .db
                .insert_interaction(&interaction)
                .await
                .expect("interaction");

            let response = harness
                .client
                .post(format!("/interactions/{}/respond", interaction.id))
                .header(Header::new("x-bot-token", bot.token.clone()))
                .header(ContentType::JSON)
                .body(
                    json!({
                        "token": "tok-orphan",
                        "content": "plaintext into an orphan thread",
                        "ephemeral": ephemeral
                    })
                    .to_string(),
                )
                .dispatch()
                .await;
            assert_eq!(
                response.status(),
                Status::BadRequest,
                "ephemeral {ephemeral}"
            );
            let error: serde_json::Value =
                serde_json::from_str(&response.into_string().await.expect("body")).expect("JSON");
            assert_eq!(
                error["type"], "ChannelProtected",
                "ephemeral {ephemeral}: {error}"
            );

            let stored = harness
                .db
                .fetch_interaction(&interaction.id)
                .await
                .expect("interaction");
            assert!(
                !stored.responded,
                "ephemeral {ephemeral}: the slot was claimed"
            );
        }

        let rows = harness
            .db
            .fetch_messages(revolt_database::MessageQuery {
                limit: Some(10),
                filter: revolt_database::MessageFilter {
                    channel: Some(orphan.id().to_string()),
                    ..Default::default()
                },
                time_period: revolt_database::MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("the thread's messages");
        assert!(rows.is_empty(), "{rows:?}");
    }

    #[test]
    fn respond_auth_failure_identical_protected_or_not() {
        crate::util::test::rt().block_on(respond_auth_failure_identical_protected_or_not_case())
    }

    /// A responder who fails the route's first authorization (a bad response
    /// token, or the wrong bot) gets the pre-W2 error, byte-identical
    /// whether or not the channel is protected.
    async fn respond_auth_failure_identical_protected_or_not_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let protected = harness.new_protected_channel(&user, &session, &[]).await;
        let open = harness.new_channel(&protected.server).await;
        let (bot, _) = setup_bot(&harness, &user, &protected.server).await;
        let (other_bot, _) = setup_bot(&harness, &user, &protected.server).await;

        let mut answers = Vec::new();
        for channel_id in [protected.channel.id(), open.id()] {
            let interaction = interaction_row(
                ulid::Ulid::new().to_string(),
                "tok-auth",
                &bot.id,
                &user.id,
                channel_id,
            );
            harness
                .db
                .insert_interaction(&interaction)
                .await
                .expect("interaction");

            let mut pair = Vec::new();
            for (bot_token, token) in [
                (bot.token.clone(), "wrong"),
                (other_bot.token.clone(), "tok-auth"),
            ] {
                let response = harness
                    .client
                    .post(format!("/interactions/{}/respond", interaction.id))
                    .header(Header::new("x-bot-token", bot_token))
                    .header(ContentType::JSON)
                    .body(json!({ "token": token, "content": "hi" }).to_string())
                    .dispatch()
                    .await;
                let status = response.status();
                pair.push((status, response.into_string().await.unwrap_or_default()));
            }
            answers.push(pair);
        }

        assert_eq!(answers[0][0].0, Status::Unauthorized);
        assert_eq!(answers[0][1].0, Status::NotFound);
        assert_eq!(
            answers[0], answers[1],
            "auth failures must not reveal the channel's protected status"
        );
        for (_, body) in &answers[0] {
            assert!(!body.contains("ChannelProtected"), "{}", body);
        }
    }

    /// A group of `owner` and a new bot, stored directly and unmarked
    async fn group_with_bot(
        harness: &TestHarness,
        owner: &User,
    ) -> (revolt_database::Channel, Bot) {
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), owner, None)
            .await
            .expect("`Bot`");
        let group = revolt_database::Channel::Group {
            id: ulid::Ulid::new().to_string(),
            name: "Group".to_string(),
            owner: owner.id.clone(),
            description: None,
            recipients: vec![owner.id.clone(), bot.id.clone()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: false,
        };
        harness.db.insert_channel(&group).await.expect("group");
        (group, bot)
    }

    /// Set or clear a stored group's encrypted-only mark, raw: no route
    /// writes it after creation
    async fn mark_group_raw(db: &revolt_database::Database, channel_id: &str, marked: bool) {
        match db {
            revolt_database::Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(revolt_database::Channel::Group { e2ee_only, .. }) => *e2ee_only = marked,
                    other => panic!("expected a group, got {:?}", other),
                }
            }
            revolt_database::Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "e2ee_only": marked } },
                    )
                    .await
                    .expect("raw mark");
                assert_eq!(result.matched_count, 1);
            }
        }
    }

    /// How many messages are stored in `channel_id`
    async fn stored_messages(harness: &TestHarness, channel_id: &str) -> usize {
        harness
            .db
            .fetch_messages(revolt_database::MessageQuery {
                limit: Some(10),
                filter: revolt_database::MessageFilter {
                    channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                time_period: revolt_database::MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("the channel's messages")
            .len()
    }

    /// POST a response to `interaction_id` as `bot`; the status and raw body
    async fn respond_as(
        harness: &TestHarness,
        bot: &Bot,
        interaction_id: &str,
        body: &serde_json::Value,
    ) -> (Status, String) {
        let response = harness
            .client
            .post(format!("/interactions/{interaction_id}/respond"))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// Encrypted-only: a bot reply into a marked group is refused (`group`)
    /// on both reply paths, before the slot claim, with no message row. With
    /// the mark lifted the identical reply goes through (the control), so
    /// the refusal consumed nothing. The acting account is the bot, which
    /// can never be encrypted-only itself, so `sender` does not arise here.
    ///
    /// Control: the helper's `plain_write_allowed` call removed → the first
    /// reply is accepted.
    #[test]
    fn respond_in_an_encrypted_only_group_is_refused_before_claim() {
        crate::util::test::rt()
            .block_on(respond_in_an_encrypted_only_group_is_refused_before_claim_case())
    }

    async fn respond_in_an_encrypted_only_group_is_refused_before_claim_case() {
        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (group, bot) = group_with_bot(&harness, &user).await;

        for ephemeral in [false, true] {
            let interaction = interaction_row(
                ulid::Ulid::new().to_string(),
                "tok-group",
                &bot.id,
                &user.id,
                group.id(),
            );
            harness
                .db
                .insert_interaction(&interaction)
                .await
                .expect("interaction");
            let body = json!({
                "token": "tok-group",
                "content": "plaintext into an encrypted-only group",
                "ephemeral": ephemeral
            });

            // The previous round's accepted reply is already stored
            let messages_before = stored_messages(&harness, group.id()).await;
            mark_group_raw(&harness.db, group.id(), true).await;
            let refused = respond_as(&harness, &bot, &interaction.id, &body).await;
            mark_group_raw(&harness.db, group.id(), false).await;

            assert_eq!(refused.0, Status::Forbidden, "ephemeral {ephemeral}: {:?}", refused);
            let error: serde_json::Value = serde_json::from_str(&refused.1).expect("JSON");
            assert_eq!(error["type"], "EncryptionRequired", "{error}");
            assert_eq!(error["side"], "group", "{error}");
            let stored = harness
                .db
                .fetch_interaction(&interaction.id)
                .await
                .expect("interaction");
            assert!(
                !stored.responded,
                "ephemeral {ephemeral}: the slot was claimed"
            );
            assert_eq!(
                stored_messages(&harness, group.id()).await,
                messages_before,
                "ephemeral {ephemeral}: the refusal stored a message"
            );

            let allowed = respond_as(&harness, &bot, &interaction.id, &body).await;
            assert_eq!(allowed.0, Status::Ok, "ephemeral {ephemeral}: {:?}", allowed);
        }

        // Only the persisted reply left a row
        assert_eq!(stored_messages(&harness, group.id()).await, 1);
    }

    /// `only_enforced = false` lifts the refusal. Process-wide config, so
    /// nextest only (one process per test).
    #[test]
    fn respond_in_an_encrypted_only_group_is_allowed_when_not_enforced() {
        crate::util::test::rt()
            .block_on(respond_in_an_encrypted_only_group_is_allowed_when_not_enforced_case())
    }

    async fn respond_in_an_encrypted_only_group_is_allowed_when_not_enforced_case() {
        // Must run before the harness primes the config cache
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee.only_enforced = false;
        })
        .await;

        let harness = TestHarness::new().await;
        let (_, _session, user) = harness.new_user().await;
        let (group, bot) = group_with_bot(&harness, &user).await;
        let interaction = interaction_row(
            ulid::Ulid::new().to_string(),
            "tok-group",
            &bot.id,
            &user.id,
            group.id(),
        );
        harness
            .db
            .insert_interaction(&interaction)
            .await
            .expect("interaction");
        mark_group_raw(&harness.db, group.id(), true).await;

        let allowed = respond_as(
            &harness,
            &bot,
            &interaction.id,
            &json!({ "token": "tok-group", "content": "Pong!" }),
        )
        .await;
        assert_eq!(allowed.0, Status::Ok, "{:?}", allowed);
        assert_eq!(stored_messages(&harness, group.id()).await, 1);
    }
}
