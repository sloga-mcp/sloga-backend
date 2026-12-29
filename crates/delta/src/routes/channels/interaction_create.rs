use revolt_database::events::client::EventV1;
use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::util::reference::Reference;
use revolt_database::{Channel, Database, Interaction, InteractionKind, Session, User};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;
use ulid::Ulid;

/// # Invoke Command
///
/// Invoke a slash command in this channel. Creates a transient interaction
/// addressed to the command's bot; the bot receives it (with a single-use
/// response token) on its private topic and replies via
/// `POST /interactions/{id}/respond`.
///
/// Structurally excluded from DMs and saved messages (E2EE fail-closed):
/// the bot must be a group recipient or a member of the channel's server.
#[openapi(tag = "Interactions")]
#[post("/<target>/interactions", data = "<data>")]
pub async fn interaction_create(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
    target: Reference<'_>,
    data: Json<v0::DataCreateInteraction>,
) -> Result<Json<v0::CreateInteractionResponse>> {
    let data = data.into_inner();

    // Bots don't invoke commands on other bots.
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let channel = target.as_channel(db).await?;

    // Forum containers have no message stream — fail closed like
    // message_send; DMs / saved messages are structurally excluded.
    match &channel {
        Channel::Forum { .. }
        | Channel::DirectMessage { .. }
        | Channel::SavedMessages { .. } => {
            return Err(create_error!(InvalidOperation));
        }
        _ => {}
    }

    // Same gate as sending a normal message. Threads inherit their parent
    // channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;

    // A voice channel without a text chat takes no command: nothing is stored
    // and no bot is told.
    permission_channel.refuse_no_text()?;

    // A protected channel carries only ciphertext: no bot may be addressed
    // there. Refused after the permission check (a caller who cannot send
    // here learns nothing about the flag) and before slowmode, the
    // interaction insert and the event to the bot. A thread is judged by
    // its parent too (W2 audit B1). An encrypted-only group, or an
    // encrypted-only invoker in a group, is refused at the same point.
    crate::util::interactions::ensure_interactions_allowed_in(
        db,
        &user,
        &channel,
        &permission_channel,
        session.as_ref(),
    )
    .await?;

    // Archived or locked threads reject invocations exactly like messages.
    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;

    crate::util::slowmode::enforce_slowmode(&user, &channel, &permissions).await?;

    let command = db.fetch_command(&data.command_id).await?;

    // Scope rule: a server-scoped command is only invocable in that server.
    // Presence rule: the bot must actually be party to this channel.
    match &channel {
        Channel::Group { recipients, .. } => {
            if command.server.is_some() {
                return Err(create_error!(NotFound));
            }
            if !recipients.contains(&command.bot_id) {
                return Err(create_error!(NotFound));
            }
        }
        Channel::TextChannel { server, .. } | Channel::Thread { server, .. } => {
            if let Some(scope) = &command.server {
                if scope != server {
                    return Err(create_error!(NotFound));
                }
            }
            db.fetch_member(server, &command.bot_id)
                .await
                .map_err(|_| create_error!(NotFound))?;
        }
        // Already rejected above.
        _ => return Err(create_error!(InvalidOperation)),
    }

    // Validate supplied options against the command's typed schema.
    for option in &command.options {
        let wire_option: v0::CommandOption = option.clone().into();
        match data.options.get(&wire_option.name) {
            Some(value) => wire_option
                .validate_value(value)
                .map_err(|error| create_error!(FailedValidation { error }))?,
            None if wire_option.required => {
                return Err(create_error!(FailedValidation {
                    error: format!("missing required option `{}`", wire_option.name)
                }));
            }
            None => {}
        }
    }
    for name in data.options.keys() {
        if !command.options.iter().any(|option| &option.name == name) {
            return Err(create_error!(FailedValidation {
                error: format!("unknown option `{name}`")
            }));
        }
    }

    // Fail fast if the bot has no live session — nothing would ever answer.
    if !revolt_presence::is_online(&command.bot_id).await {
        return Err(create_error!(BotOffline));
    }

    let interaction = Interaction {
        id: Ulid::new().to_string(),
        kind: InteractionKind::Command,
        // Response token: secret between server and bot. 64 chars of the
        // nanoid alphabet ≈ 384 bits of OS-CSPRNG entropy.
        token: nanoid::nanoid!(64),
        bot_id: command.bot_id.clone(),
        user_id: user.id.clone(),
        channel_id: channel.id().to_string(),
        message_id: None,
        command_id: Some(command.id.clone()),
        command_name: Some(command.name.clone()),
        custom_id: None,
        values: Vec::new(),
        options: data.options,
        focused_option: None,
        modal: None,
        submitted_values: Vec::new(),
        submitted: false,
        responded: false,
    };

    db.insert_interaction(&interaction).await?;

    let interaction_id = interaction.id.clone();
    let bot_id = interaction.bot_id.clone();

    // Private topic ONLY — the payload carries the response token.
    EventV1::InteractionCreate {
        interaction: interaction.into_wire(),
    }
    .private(bot_id)
    .await;

    // Invoking a command in a thread joins you to it (same rule as sending
    // a message there) — otherwise the bot's reply could never notify you.
    if let Channel::Thread { id, server, .. } = &channel {
        if db.join_thread_if_absent(id, &user.id).await? {
            EventV1::ThreadMemberJoin {
                id: id.clone(),
                user: user.id.clone(),
            }
            .p(server.clone())
            .await;
        }
    }

    Ok(Json(v0::CreateInteractionResponse { interaction_id }))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::events::client::EventV1;
    use revolt_database::{Bot, Channel, Database, Member, PartialUser, User};
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;

    async fn register_command(
        harness: &TestHarness,
        session_token: &str,
        bot_id: &str,
        body: serde_json::Value,
    ) -> v0::ApplicationCommand {
        let response = harness
            .client
            .post(format!("/bots/{bot_id}/commands"))
            .header(Header::new("x-session-token", session_token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        response.into_json().await.expect("`Command`")
    }

    #[test]
    fn invoke_rejects_saved_messages_and_offline_bot() {
        crate::util::test::rt().block_on(invoke_rejects_saved_messages_and_offline_bot_case())
    }

    async fn invoke_rejects_saved_messages_and_offline_bot_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        Member::create(&harness.db, &server, &bot_user, None)
            .await
            .expect("bot member");

        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;

        // Structural exclusion: saved-messages channels reject invocations
        // outright (E2EE fail-closed rule).
        let notes = Channel::SavedMessages {
            id: ulid::Ulid::new().to_string(),
            user: user.id.clone(),
        };
        harness.db.insert_channel(&notes).await.expect("notes");

        let response = harness
            .client
            .post(format!("/channels/{}/interactions", notes.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // A bot with no live session fails fast with BotOffline.
        let response = harness
            .client
            .post(format!("/channels/{}/interactions", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);
        let error: serde_json::Value = response.into_json().await.expect("error body");
        assert_eq!(error["type"], "BotOffline");
    }

    #[test]
    fn invoke_enforces_scope_membership_and_option_schema() {
        crate::util::test::rt().block_on(invoke_enforces_scope_membership_and_option_schema_case())
    }

    async fn invoke_enforces_scope_membership_and_option_schema_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        // Bot is NOT a member of this server.
        let (stranger_bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let stranger_command = register_command(
            &harness,
            &session.token,
            &stranger_bot.id,
            json!({ "name": "lurk", "description": "Lurk" }),
        )
        .await;

        let response = harness
            .client
            .post(format!("/channels/{}/interactions", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": stranger_command.id }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NotFound);

        // Member bot with a typed option schema.
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        Member::create(&harness.db, &server, &bot_user, None)
            .await
            .expect("bot member");

        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({
                "name": "add",
                "description": "Add a number",
                "options": [
                    { "name": "count", "description": "How many", "kind": "Integer", "required": true }
                ]
            }),
        )
        .await;

        // Missing required option
        let response = harness
            .client
            .post(format!("/channels/{}/interactions", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Type mismatch
        let response = harness
            .client
            .post(format!("/channels/{}/interactions", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id, "options": { "count": "not-a-number" } }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Unknown option
        let response = harness
            .client
            .post(format!("/channels/{}/interactions", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id, "options": { "count": "3", "extra": "x" } }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Well-formed invocation passes every gate up to the presence check
        // (no live bot session in the harness → BotOffline, not a 4xx from
        // scope/membership/options).
        let response = harness
            .client
            .post(format!("/channels/{}/interactions", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id, "options": { "count": "3" } }).to_string())
            .dispatch()
            .await;
        let error: serde_json::Value = response.into_json().await.expect("error body");
        assert_eq!(error["type"], "BotOffline");
    }

    #[test]
    fn invoke_in_thread_auto_joins_invoker() {
        crate::util::test::rt().block_on(invoke_in_thread_auto_joins_invoker_case())
    }

    async fn invoke_in_thread_auto_joins_invoker_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        Member::create(&harness.db, &server, &bot_user, None)
            .await
            .expect("bot member");

        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;

        // Create a thread, then leave it — invoking must re-join us.
        let response = harness
            .client
            .post(format!("/channels/{}/threads", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "name": "cmd thread" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let thread: serde_json::Value = response.into_json().await.expect("thread");
        let thread_id = thread["_id"].as_str().expect("thread id").to_string();

        harness
            .db
            .leave_thread(&thread_id, &user.id)
            .await
            .expect("leave");

        // Give the bot a live presence session so the invoke goes through.
        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;

        let response = harness
            .client
            .post(format!("/channels/{thread_id}/interactions"))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command.id }).to_string())
            .dispatch()
            .await;

        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(response.status(), Status::Ok);

        // Invoking a command in a thread joins you to it (message_send parity)
        let members = harness
            .db
            .fetch_thread_members(&thread_id)
            .await
            .expect("members");
        assert!(
            members.iter().any(|member| member.id.user == user.id),
            "invoker should be auto-joined to the thread"
        );
    }

    async fn invoke(
        harness: &TestHarness,
        session_token: &str,
        channel_id: &str,
        command_id: &str,
    ) -> (Status, serde_json::Value) {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/interactions"))
            .header(Header::new("x-session-token", session_token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "command_id": command_id }).to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_json().await.expect("response body");
        (status, body)
    }

    /// A protected channel refuses the invocation with `ChannelProtected`,
    /// and the bot is never told: no `InteractionCreate` for the channel
    /// reaches its private topic (the event is published only after the
    /// interaction row is inserted, so none was written either). The same
    /// invocation in an unprotected channel reaches the bot; its event is
    /// published after the refused attempt, so once it is observed anything
    /// the refused attempt published is already in the buffer.
    #[test]
    fn invoke_in_protected_channel_is_refused_before_reaching_the_bot() {
        crate::util::test::rt()
            .block_on(invoke_in_protected_channel_is_refused_before_reaching_the_bot_case())
    }

    async fn invoke_in_protected_channel_is_refused_before_reaching_the_bot_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let protected = harness.new_protected_channel(&user, &session, &[]).await;
        assert!(protected.channel.is_protected(), "precondition: protected");
        let (open_server, open_channel) = harness.new_protectable_channel(&user).await;
        assert!(!open_channel.is_protected(), "precondition: unprotected");

        // The bot is a member of both servers, so only the flag differs.
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        harness.join_server(&protected.server, &bot_user).await;
        harness.join_server(&open_server, &bot_user).await;

        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;

        // A live bot session: without the refusal the invocation would go
        // all the way through to the bot.
        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;

        let refused = invoke(
            &harness,
            &session.token,
            protected.channel.id(),
            &command.id,
        )
        .await;
        let allowed = invoke(&harness, &session.token, open_channel.id(), &command.id).await;

        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(refused.0, Status::BadRequest, "body: {}", refused.1);
        assert_eq!(refused.1["type"], "ChannelProtected");

        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        let allowed_id = allowed.1["interaction_id"]
            .as_str()
            .expect("interaction id")
            .to_string();

        let bot_topic = format!("{}!", bot.id);
        harness
            .wait_for_event(&bot_topic, |event| match event {
                EventV1::InteractionCreate { interaction } => interaction.id == allowed_id,
                _ => false,
            })
            .await;

        let protected_id = protected.channel.id().to_string();
        harness.assert_no_buffered_event(&bot_topic, |event| match event {
            EventV1::InteractionCreate { interaction } => interaction.channel_id == protected_id,
            _ => false,
        });
    }

    /// A caller who fails the permission check gets the same error whether
    /// or not the channel is protected, so the refusal reveals nothing about
    /// a channel the caller cannot send to.
    #[test]
    fn invoke_without_permission_errors_identically_protected_or_not() {
        crate::util::test::rt()
            .block_on(invoke_without_permission_errors_identically_protected_or_not_case())
    }

    async fn invoke_without_permission_errors_identically_protected_or_not_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (_, outsider_session, _) = harness.new_user().await;
        let protected = harness.new_protected_channel(&user, &session, &[]).await;
        assert!(protected.channel.is_protected(), "precondition: protected");
        let (open_server, open_channel) = harness.new_protectable_channel(&user).await;

        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        harness.join_server(&protected.server, &bot_user).await;
        harness.join_server(&open_server, &bot_user).await;

        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;

        // The outsider is a member of neither server.
        let on_protected = invoke(
            &harness,
            &outsider_session.token,
            protected.channel.id(),
            &command.id,
        )
        .await;
        let on_open = invoke(
            &harness,
            &outsider_session.token,
            open_channel.id(),
            &command.id,
        )
        .await;

        assert_ne!(on_open.1["type"], "ChannelProtected");
        assert!(
            on_open.0.code >= 400,
            "precondition: refused, got {}",
            on_open.0
        );
        assert_eq!(on_protected.0, on_open.0);
        assert_eq!(on_protected.1, on_open.1);
    }

    /// A thread under `parent`, stored directly: under a protected parent it
    /// stands for the thread `create_thread` leaves behind when its delete
    /// after a refused hold fails (W2 audit B1)
    async fn thread_under(harness: &TestHarness, parent: &Channel, creator: &str) -> Channel {
        let thread = Channel::Thread {
            id: ulid::Ulid::new().to_string(),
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

    /// W2 audit B1: a thread is judged by its parent. An invocation in a
    /// thread under a protected parent is refused with `ChannelProtected`
    /// and never reaches the bot; the same invocation in a thread under an
    /// open parent does (positive control and event marker).
    ///
    /// Control: the `2acdf5f0` helper call (the thread judged alone) → the
    /// invocation in the orphan reaches the bot.
    #[test]
    fn invoke_in_a_thread_under_a_protected_parent_is_refused() {
        crate::util::test::rt()
            .block_on(invoke_in_a_thread_under_a_protected_parent_is_refused_case())
    }

    async fn invoke_in_a_thread_under_a_protected_parent_is_refused_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let protected = harness.new_protected_channel(&user, &session, &[]).await;
        let orphan = thread_under(&harness, &protected.channel, &user.id).await;
        let open = harness.new_channel(&protected.server).await;
        let open_thread = thread_under(&harness, &open, &user.id).await;

        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        harness.join_server(&protected.server, &bot_user).await;
        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;

        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;
        let refused = invoke(&harness, &session.token, orphan.id(), &command.id).await;
        let allowed = invoke(&harness, &session.token, open_thread.id(), &command.id).await;
        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(refused.0, Status::BadRequest, "body: {}", refused.1);
        assert_eq!(refused.1["type"], "ChannelProtected");
        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        let allowed_id = allowed.1["interaction_id"]
            .as_str()
            .expect("interaction id")
            .to_string();

        let bot_topic = format!("{}!", bot.id);
        harness
            .wait_for_event(&bot_topic, |event| match event {
                EventV1::InteractionCreate { interaction } => interaction.id == allowed_id,
                _ => false,
            })
            .await;
        let orphan_id = orphan.id().to_string();
        harness.assert_no_buffered_event(&bot_topic, |event| match event {
            EventV1::InteractionCreate { interaction } => interaction.channel_id == orphan_id,
            _ => false,
        });
    }

    /// A group of `owner` and `member_id`, stored directly and unmarked
    async fn group_with(harness: &TestHarness, owner: &User, member_id: &str) -> Channel {
        let group = Channel::Group {
            id: ulid::Ulid::new().to_string(),
            name: "Group".to_string(),
            owner: owner.id.clone(),
            description: None,
            recipients: vec![owner.id.clone(), member_id.to_string()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: false,
        };
        harness.db.insert_channel(&group).await.expect("group");
        group
    }

    /// Set or clear a stored group's encrypted-only mark, raw: no route
    /// writes it after creation
    async fn mark_group_raw(db: &Database, channel_id: &str, marked: bool) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::Group { e2ee_only, .. }) => *e2ee_only = marked,
                    other => panic!("expected a group, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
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

    async fn set_e2ee_only(db: &Database, user: &User, e2ee_only: bool) {
        let mut user = user.clone();
        user.update(
            db,
            PartialUser {
                e2ee_only: Some(e2ee_only),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("e2ee_only");
    }

    /// How many interaction rows are stored for `channel_id`
    async fn interactions_in(db: &Database, channel_id: &str) -> u64 {
        match db {
            Database::Reference(reference) => reference
                .interactions
                .lock()
                .await
                .values()
                .filter(|interaction| interaction.channel_id == channel_id)
                .count() as u64,
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                mongo
                    .col::<Document>("interactions")
                    .count_documents(doc! { "channel_id": channel_id })
                    .await
                    .expect("count interactions")
            }
        }
    }

    fn assert_encryption_required(answer: &(Status, serde_json::Value), side: &str) {
        assert_eq!(answer.0, Status::Forbidden, "body: {}", answer.1);
        assert_eq!(answer.1["type"], "EncryptionRequired", "body: {}", answer.1);
        assert_eq!(answer.1["side"], side, "body: {}", answer.1);
    }

    /// Encrypted-only: a marked group refuses the invocation (`group`) and
    /// an unmarked one refuses an encrypted-only invoker (`sender`), with
    /// no interaction row and nothing sent to the bot. With the mark and
    /// the flag lifted the identical invocation goes through (the control),
    /// so the refusals consumed nothing.
    ///
    /// Control: the helper's `plain_write_allowed` call removed → the first
    /// invocation is accepted.
    #[test]
    fn invoke_in_an_encrypted_only_group_is_refused() {
        crate::util::test::rt().block_on(invoke_in_an_encrypted_only_group_is_refused_case())
    }

    async fn invoke_in_an_encrypted_only_group_is_refused_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let group = group_with(&harness, &user, &bot.id).await;
        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;

        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;

        mark_group_raw(&harness.db, group.id(), true).await;
        let marked = invoke(&harness, &session.token, group.id(), &command.id).await;
        mark_group_raw(&harness.db, group.id(), false).await;

        set_e2ee_only(&harness.db, &user, true).await;
        let sender = invoke(&harness, &session.token, group.id(), &command.id).await;
        set_e2ee_only(&harness.db, &user, false).await;

        let allowed = invoke(&harness, &session.token, group.id(), &command.id).await;

        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_encryption_required(&marked, "group");
        assert_encryption_required(&sender, "sender");

        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        let allowed_id = allowed.1["interaction_id"]
            .as_str()
            .expect("interaction id")
            .to_string();
        assert_eq!(interactions_in(&harness.db, group.id()).await, 1);

        let bot_topic = format!("{}!", bot.id);
        harness
            .wait_for_event(&bot_topic, |event| match event {
                EventV1::InteractionCreate { interaction } => interaction.id == allowed_id,
                _ => false,
            })
            .await;
        harness.assert_no_buffered_event(&bot_topic, |event| match event {
            EventV1::InteractionCreate { interaction } => interaction.id != allowed_id,
            _ => false,
        });
    }

    /// `only_enforced = false` lifts both refusals: the marked group and the
    /// encrypted-only invoker are each let through. Process-wide config, so
    /// nextest only (one process per test).
    #[test]
    fn invoke_in_an_encrypted_only_group_is_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(
            invoke_in_an_encrypted_only_group_is_allowed_when_not_enforced_case(),
        )
    }

    async fn invoke_in_an_encrypted_only_group_is_allowed_when_not_enforced_case() {
        // Must run before the harness primes the config cache
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee.only_enforced = false;
        })
        .await;

        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
            .await
            .expect("`Bot`");
        let group = group_with(&harness, &user, &bot.id).await;
        let command = register_command(
            &harness,
            &session.token,
            &bot.id,
            json!({ "name": "ping", "description": "Ping" }),
        )
        .await;
        mark_group_raw(&harness.db, group.id(), true).await;
        set_e2ee_only(&harness.db, &user, true).await;

        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;
        let allowed = invoke(&harness, &session.token, group.id(), &command.id).await;
        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        assert_eq!(interactions_in(&harness.db, group.id()).await, 1);
    }
}
