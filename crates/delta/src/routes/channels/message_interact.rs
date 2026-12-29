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

/// # Interact with Component
///
/// Click a button or submit a select on a bot message. Creates a transient
/// Component interaction addressed to the message's bot; the bot receives it
/// (with a single-use response token) on its private topic and replies via
/// `POST /interactions/{id}/respond` — with a new message, or `edit: true`
/// to update the message the component lives on.
///
/// Requires only ViewChannel + ReadMessageHistory: users who cannot send
/// messages may still click components (the bot's own response is
/// permission-checked separately at respond time).
#[openapi(tag = "Interactions")]
#[post("/<target>/messages/<msg>/interact", data = "<data>")]
pub async fn message_interact(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
    target: Reference<'_>,
    msg: Reference<'_>,
    data: Json<v0::DataMessageInteract>,
) -> Result<Json<v0::CreateInteractionResponse>> {
    let data = data.into_inner();

    // Bots don't click other bots' buttons.
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let channel = target.as_channel(db).await?;

    // Same structural exclusions as invoking a command (E2EE fail-closed):
    // no forums, DMs or saved messages.
    match &channel {
        Channel::Forum { .. }
        | Channel::DirectMessage { .. }
        | Channel::SavedMessages { .. } => {
            return Err(create_error!(InvalidOperation));
        }
        _ => {}
    }

    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::ReadMessageHistory)?;

    // A voice channel without a text chat holds no message to click on: nothing
    // is stored and no bot is told.
    permission_channel.refuse_no_text()?;

    // A protected channel carries only ciphertext: no bot may be addressed
    // there. Refused after the permission checks (a caller who cannot view
    // the channel learns nothing about the flag) and before the interaction
    // insert and the event to the bot. A thread is judged by its parent
    // too (W2 audit B1). An encrypted-only group, or an encrypted-only
    // clicker in a group, is refused at the same point.
    crate::util::interactions::ensure_interactions_allowed_in(
        db,
        &user,
        &channel,
        &permission_channel,
        session.as_ref(),
    )
    .await?;

    // Archived / locked threads are read-only: clicking would create an
    // interaction whose response is guaranteed to be rejected — fail early.
    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;

    let message = msg.as_message_in_channel(db, channel.id()).await?;

    // Find the clicked component on the message — a custom_id the message
    // doesn't carry must not fan anything out to the bot.
    let component = message
        .components
        .as_deref()
        .unwrap_or_default()
        .iter()
        .flat_map(|row| row.components.iter())
        .find(|component| component.custom_id() == data.custom_id)
        .ok_or_else(|| create_error!(NotFound))?;

    if component.is_disabled() {
        return Err(create_error!(InvalidOperation));
    }

    // Validate the submitted values against the component's shape: buttons
    // carry none; selects submit exactly one of their declared options.
    match component {
        v0::Component::Button { .. } => {
            if !data.values.is_empty() {
                return Err(create_error!(FailedValidation {
                    error: "buttons do not accept values".to_string()
                }));
            }
        }
        v0::Component::StringSelect { options, .. } => {
            let [value] = data.values.as_slice() else {
                return Err(create_error!(FailedValidation {
                    error: "selects require exactly one value".to_string()
                }));
            };
            if !options.iter().any(|option| &option.value == value) {
                return Err(create_error!(FailedValidation {
                    error: "value is not one of the select's options".to_string()
                }));
            }
        }
    }

    // Only bot messages carry components (the send path enforces this), but
    // the bot must ALSO still be party to the conversation — a kicked bot's
    // stale buttons must not fan out.
    let bot_id = message.author.clone();
    let bot_user = db.fetch_user(&bot_id).await.map_err(|_| create_error!(NotFound))?;
    if bot_user.bot.is_none() {
        return Err(create_error!(InvalidOperation));
    }

    match &channel {
        Channel::Group { recipients, .. } => {
            if !recipients.contains(&bot_id) {
                return Err(create_error!(NotFound));
            }
        }
        Channel::TextChannel { server, .. } | Channel::Thread { server, .. } => {
            db.fetch_member(server, &bot_id)
                .await
                .map_err(|_| create_error!(NotFound))?;
        }
        // Already rejected above.
        _ => return Err(create_error!(InvalidOperation)),
    }

    // Fail fast if the bot has no live session — nothing would ever answer.
    if !revolt_presence::is_online(&bot_id).await {
        return Err(create_error!(BotOffline));
    }

    let interaction = Interaction {
        id: Ulid::new().to_string(),
        kind: InteractionKind::Component,
        // Response token: secret between server and bot (same shape as
        // command invocations).
        token: nanoid::nanoid!(64),
        bot_id: bot_id.clone(),
        user_id: user.id.clone(),
        channel_id: channel.id().to_string(),
        message_id: Some(message.id.clone()),
        command_id: None,
        command_name: None,
        custom_id: Some(data.custom_id),
        values: data.values,
        options: Default::default(),
        focused_option: None,
        modal: None,
        submitted_values: Vec::new(),
        submitted: false,
        responded: false,
    };

    db.insert_interaction(&interaction).await?;

    let interaction_id = interaction.id.clone();

    // Private topic ONLY — the payload carries the response token.
    EventV1::InteractionCreate {
        interaction: interaction.into_wire(),
    }
    .private(bot_id)
    .await;

    Ok(Json(v0::CreateInteractionResponse { interaction_id }))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::events::client::EventV1;
    use revolt_database::{
        Bot, Channel, Database, Interaction, InteractionKind, Member, Message, PartialChannel,
        PartialUser, Server, User,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;

    async fn setup_bot(harness: &TestHarness, owner: &User, server: &Server) -> (Bot, User) {
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), owner, None)
            .await
            .expect("`Bot`");
        let bot_user = harness.db.fetch_user(&bot.id).await.expect("bot user");
        Member::create(&harness.db, server, &bot_user, None)
            .await
            .expect("bot member");
        (bot, bot_user)
    }

    fn component_rows() -> Vec<v0::ActionRow> {
        vec![
            v0::ActionRow {
                components: vec![
                    v0::Component::Button {
                        custom_id: "btn_a".to_string(),
                        label: "Click me".to_string(),
                        style: v0::ButtonStyle::Primary,
                        disabled: false,
                    },
                    v0::Component::Button {
                        custom_id: "btn_off".to_string(),
                        label: "Disabled".to_string(),
                        style: v0::ButtonStyle::Secondary,
                        disabled: true,
                    },
                ],
            },
            v0::ActionRow {
                components: vec![v0::Component::StringSelect {
                    custom_id: "sel_a".to_string(),
                    options: vec![
                        v0::SelectOption {
                            label: "Option X".to_string(),
                            value: "x".to_string(),
                        },
                        v0::SelectOption {
                            label: "Option Y".to_string(),
                            value: "y".to_string(),
                        },
                    ],
                    placeholder: None,
                    disabled: false,
                }],
            },
        ]
    }

    async fn insert_bot_message(
        harness: &TestHarness,
        channel_id: &str,
        author_id: &str,
    ) -> Message {
        let message = Message {
            id: ulid::Ulid::new().to_string(),
            channel: channel_id.to_string(),
            author: author_id.to_string(),
            content: Some("pick something".to_string()),
            components: Some(component_rows()),
            ..Default::default()
        };
        harness
            .db
            .insert_message(&message)
            .await
            .expect("message");
        message
    }

    #[test]
    fn interact_validates_and_fans_out() {
        crate::util::test::rt().block_on(interact_validates_and_fans_out_case())
    }

    async fn interact_validates_and_fans_out_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let (bot, _) = setup_bot(&harness, &user, &server).await;
        let message = insert_bot_message(&harness, channel.id(), &bot.id).await;

        let interact = |body: serde_json::Value| {
            harness
                .client
                .post(format!(
                    "/channels/{}/messages/{}/interact",
                    channel.id(),
                    message.id
                ))
                .header(Header::new("x-session-token", session.token.to_string()))
                .header(ContentType::JSON)
                .body(body.to_string())
        };

        // A custom_id the message does not carry must not fan out
        let response = interact(json!({ "custom_id": "nope" })).dispatch().await;
        assert_eq!(response.status(), Status::NotFound);

        // Buttons take no values; selects take exactly one of their options
        let response = interact(json!({ "custom_id": "btn_a", "values": ["x"] }))
            .dispatch()
            .await;
        assert_ne!(response.status(), Status::Ok);
        let response = interact(json!({ "custom_id": "sel_a" })).dispatch().await;
        assert_ne!(response.status(), Status::Ok);
        let response = interact(json!({ "custom_id": "sel_a", "values": ["z"] }))
            .dispatch()
            .await;
        assert_ne!(response.status(), Status::Ok);

        // Disabled components reject interaction
        let response = interact(json!({ "custom_id": "btn_off" })).dispatch().await;
        assert_ne!(response.status(), Status::Ok);

        // Offline bot fails fast — nothing would ever answer
        let response = interact(json!({ "custom_id": "btn_a" })).dispatch().await;
        assert_ne!(response.status(), Status::Ok);

        // With a live bot session the click goes through
        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;

        let response = interact(json!({ "custom_id": "btn_a" })).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let created: v0::CreateInteractionResponse = response
            .into_json()
            .await
            .expect("`CreateInteractionResponse`");

        let row: Interaction = harness
            .db
            .fetch_interaction(&created.interaction_id)
            .await
            .expect("interaction row");
        assert!(matches!(row.kind, InteractionKind::Component));
        assert_eq!(row.bot_id, bot.id);
        assert_eq!(row.user_id, user.id);
        assert_eq!(row.message_id.as_deref(), Some(message.id.as_str()));
        assert_eq!(row.custom_id.as_deref(), Some("btn_a"));
        assert!(row.values.is_empty());

        // Select clicks record the submitted value
        let response = interact(json!({ "custom_id": "sel_a", "values": ["y"] }))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let created: v0::CreateInteractionResponse = response
            .into_json()
            .await
            .expect("`CreateInteractionResponse`");
        let row = harness
            .db
            .fetch_interaction(&created.interaction_id)
            .await
            .expect("interaction row");
        assert_eq!(row.values, vec!["y".to_string()]);

        revolt_presence::delete_session(&bot.id, presence_session).await;
    }

    #[test]
    fn interact_rejects_non_bot_targets_and_kicked_bots() {
        crate::util::test::rt().block_on(interact_rejects_non_bot_targets_and_kicked_bots_case())
    }

    async fn interact_rejects_non_bot_targets_and_kicked_bots_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        // A components-bearing message from a NON-bot author (inserted
        // directly, bypassing the send path bot-only rule) must not fan
        // out interactions.
        let forged = insert_bot_message(&harness, channel.id(), &user.id).await;
        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/interact",
                channel.id(),
                forged.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "custom_id": "btn_a" }).to_string())
            .dispatch()
            .await;
        assert_ne!(response.status(), Status::Ok);

        // A kicked bot has stale buttons — they must not fan out either
        let (bot, bot_user) = setup_bot(&harness, &user, &server).await;
        let message = insert_bot_message(&harness, channel.id(), &bot.id).await;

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
            .post(format!(
                "/channels/{}/messages/{}/interact",
                channel.id(),
                message.id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "custom_id": "btn_a" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NotFound);
    }

    #[test]
    fn components_are_bot_only_on_send() {
        crate::util::test::rt().block_on(components_are_bot_only_on_send_case())
    }

    async fn components_are_bot_only_on_send_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        let components = json!([
            { "components": [
                { "type": "Button", "custom_id": "b", "label": "Hi", "style": "Primary" }
            ] }
        ]);

        // Regular users cannot attach components
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "content": "mine", "components": components }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "non-bot senders must not attach components"
        );

        // Bots can — and the field round-trips
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "content": "bots may", "components": components }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let message: v0::Message = response.into_json().await.expect("`Message`");
        let rows = message.components.expect("components");
        assert_eq!(rows.len(), 1);

        // Structural limits are enforced on the send path too (6 rows)
        let six_rows: Vec<serde_json::Value> = (0..6)
            .map(|i| {
                json!({ "components": [
                    { "type": "Button", "custom_id": format!("b{i}"), "label": "Hi", "style": "Primary" }
                ] })
            })
            .collect();
        let response = harness
            .client
            .post(format!("/channels/{}/messages", channel.id()))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(ContentType::JSON)
            .body(json!({ "content": "too many", "components": six_rows }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "structural limits must apply to the send path"
        );
    }

    #[test]
    fn interact_requires_view_channel() {
        crate::util::test::rt().block_on(interact_requires_view_channel_case())
    }

    async fn interact_requires_view_channel_case() {
        let harness = TestHarness::new().await;
        let (_, _owner_session, owner) = harness.new_user().await;
        let (_, viewer_session, viewer) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let mut channel = harness.new_channel(&server).await;

        let (bot, _) = setup_bot(&harness, &owner, &server).await;
        let message = insert_bot_message(&harness, channel.id(), &bot.id).await;

        Member::create(&harness.db, &server, &viewer, None)
            .await
            .expect("member");

        // Deny ViewChannel by default — a plain member with no roles must
        // not be able to fan interactions out of a channel they can't see.
        channel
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

        let response = harness
            .client
            .post(format!(
                "/channels/{}/messages/{}/interact",
                channel.id(),
                message.id
            ))
            .header(Header::new(
                "x-session-token",
                viewer_session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(json!({ "custom_id": "btn_a" }).to_string())
            .dispatch()
            .await;
        assert_ne!(
            response.status(),
            Status::Ok,
            "a member denied ViewChannel must not interact"
        );
    }

    /// Mark `channel_id` protected under the rows already stored in it. The
    /// database refuses a plaintext row in a protected channel, so a bot
    /// message with components can only sit in one that was protected after
    /// the message was written.
    async fn protect_under_stored_rows(db: &Database, channel_id: &str) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::TextChannel { protected, .. }) => *protected = true,
                    other => panic!("expected a text channel, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "protected": true } },
                    )
                    .await
                    .expect("raw protect");
                assert_eq!(result.matched_count, 1);
            }
        }

        assert!(db
            .fetch_channel(channel_id)
            .await
            .expect("channel")
            .is_protected());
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

    async fn click(
        harness: &TestHarness,
        session_token: &str,
        channel_id: &str,
        message_id: &str,
    ) -> (Status, String) {
        let response = harness
            .client
            .post(format!(
                "/channels/{channel_id}/messages/{message_id}/interact"
            ))
            .header(Header::new("x-session-token", session_token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "custom_id": "btn_a" }).to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        (status, body)
    }

    /// A click in a protected channel is refused with `ChannelProtected`,
    /// no interaction row is written and the bot is never told: no
    /// `InteractionCreate` for the channel reaches its private topic. The
    /// same click in an unprotected channel of the same server reaches the
    /// bot; its event is published after the refused click, so once it is
    /// observed anything the refused click published is already buffered.
    #[test]
    fn interact_in_protected_channel_is_refused_before_reaching_the_bot() {
        crate::util::test::rt()
            .block_on(interact_in_protected_channel_is_refused_before_reaching_the_bot_case())
    }

    async fn interact_in_protected_channel_is_refused_before_reaching_the_bot_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        // Everything but the flag is identical: same server, same bot, a
        // components-bearing bot message in each.
        let protected = harness.new_channel(&server).await;
        let stray = insert_bot_message(&harness, protected.id(), &bot.id).await;
        protect_under_stored_rows(&harness.db, protected.id()).await;
        let open = harness.new_channel(&server).await;
        let message = insert_bot_message(&harness, open.id(), &bot.id).await;
        assert!(!open.is_protected(), "precondition: unprotected");

        // A live bot session: without the refusal the click would go all
        // the way through to the bot.
        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;

        let refused = click(&harness, &session.token, protected.id(), &stray.id).await;
        let allowed = click(&harness, &session.token, open.id(), &message.id).await;

        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(refused.0, Status::BadRequest, "body: {}", refused.1);
        let refused_body: serde_json::Value = serde_json::from_str(&refused.1).expect("error body");
        assert_eq!(refused_body["type"], "ChannelProtected");
        assert_eq!(interactions_in(&harness.db, protected.id()).await, 0);

        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        let allowed: v0::CreateInteractionResponse =
            serde_json::from_str(&allowed.1).expect("`CreateInteractionResponse`");
        assert_eq!(interactions_in(&harness.db, open.id()).await, 1);

        let bot_topic = format!("{}!", bot.id);
        harness
            .wait_for_event(&bot_topic, |event| match event {
                EventV1::InteractionCreate { interaction } => {
                    interaction.id == allowed.interaction_id
                }
                _ => false,
            })
            .await;

        let protected_id = protected.id().to_string();
        harness.assert_no_buffered_event(&bot_topic, |event| match event {
            EventV1::InteractionCreate { interaction } => interaction.channel_id == protected_id,
            _ => false,
        });
    }

    /// A member who cannot view the channel gets the same error, body and
    /// all, whether or not the channel is protected, so the refusal reveals
    /// nothing about a channel the caller cannot see.
    #[test]
    fn interact_without_view_errors_identically_protected_or_not() {
        crate::util::test::rt()
            .block_on(interact_without_view_errors_identically_protected_or_not_case())
    }

    async fn interact_without_view_errors_identically_protected_or_not_case() {
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, viewer_session, viewer) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (bot, _) = setup_bot(&harness, &owner, &server).await;
        Member::create(&harness.db, &server, &viewer, None)
            .await
            .expect("member");

        let protected = harness.new_channel(&server).await;
        let stray = insert_bot_message(&harness, protected.id(), &bot.id).await;
        protect_under_stored_rows(&harness.db, protected.id()).await;
        let open = harness.new_channel(&server).await;
        let message = insert_bot_message(&harness, open.id(), &bot.id).await;

        for channel_id in [protected.id(), open.id()] {
            let mut channel = harness
                .db
                .fetch_channel(channel_id)
                .await
                .expect("the channel");
            channel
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

        let on_open = click(&harness, &viewer_session.token, open.id(), &message.id).await;
        let on_protected = click(&harness, &viewer_session.token, protected.id(), &stray.id).await;

        assert_eq!(on_open.0, Status::Forbidden, "body: {}", on_open.1);
        let body: serde_json::Value = serde_json::from_str(&on_open.1).expect("error body");
        assert_eq!(body["type"], "MissingPermission");
        assert_eq!(on_protected, on_open);
    }

    /// W2 audit B1: a thread is judged by its parent. A click on a bot
    /// message in a thread left under a protected parent (stored directly,
    /// the message written before the flag) is refused with
    /// `ChannelProtected`, writes no interaction and wakes no bot.
    ///
    /// Control: the `2acdf5f0` helper call (the thread judged alone) → the
    /// click is accepted and an interaction row is written.
    #[test]
    fn interact_in_a_thread_under_a_protected_parent_is_refused() {
        crate::util::test::rt()
            .block_on(interact_in_a_thread_under_a_protected_parent_is_refused_case())
    }

    async fn interact_in_a_thread_under_a_protected_parent_is_refused_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let (bot, _) = setup_bot(&harness, &user, &server).await;

        let parent = harness.new_channel(&server).await;
        let orphan = Channel::Thread {
            id: ulid::Ulid::new().to_string(),
            server: server.id.clone(),
            parent_channel: parent.id().to_string(),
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
        let stray = insert_bot_message(&harness, orphan.id(), &bot.id).await;
        protect_under_stored_rows(&harness.db, parent.id()).await;

        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;
        let refused = click(&harness, &session.token, orphan.id(), &stray.id).await;
        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(refused.0, Status::BadRequest, "body: {}", refused.1);
        let refused_body: serde_json::Value = serde_json::from_str(&refused.1).expect("error body");
        assert_eq!(refused_body["type"], "ChannelProtected");
        assert_eq!(interactions_in(&harness.db, orphan.id()).await, 0);
    }

    /// A group of `owner` and a new bot, stored directly and unmarked, with
    /// a components-bearing message from the bot written before any mark
    async fn group_with_bot_message(
        harness: &TestHarness,
        owner: &User,
    ) -> (Channel, Bot, Message) {
        let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), owner, None)
            .await
            .expect("`Bot`");
        let group = Channel::Group {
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
        let message = insert_bot_message(harness, group.id(), &bot.id).await;
        (group, bot, message)
    }

    /// Set or clear a stored group's encrypted-only mark, raw: no route
    /// writes it after creation, and a marked group takes no plain row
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

    fn assert_encryption_required(answer: &(Status, String), side: &str) {
        assert_eq!(answer.0, Status::Forbidden, "body: {}", answer.1);
        let error: serde_json::Value = serde_json::from_str(&answer.1).expect("error body");
        assert_eq!(error["type"], "EncryptionRequired", "body: {}", answer.1);
        assert_eq!(error["side"], side, "body: {}", answer.1);
    }

    /// Encrypted-only: a click in a marked group is refused (`group`), and
    /// one by an encrypted-only account in an unmarked group (`sender`),
    /// with no interaction row and nothing sent to the bot. With the mark
    /// and the flag lifted the identical click reaches the bot (the
    /// control).
    ///
    /// Control: the helper's `plain_write_allowed` call removed → the first
    /// click is accepted.
    #[test]
    fn interact_in_an_encrypted_only_group_is_refused() {
        crate::util::test::rt().block_on(interact_in_an_encrypted_only_group_is_refused_case())
    }

    async fn interact_in_an_encrypted_only_group_is_refused_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (group, bot, message) = group_with_bot_message(&harness, &user).await;

        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;

        mark_group_raw(&harness.db, group.id(), true).await;
        let marked = click(&harness, &session.token, group.id(), &message.id).await;
        mark_group_raw(&harness.db, group.id(), false).await;

        set_e2ee_only(&harness.db, &user, true).await;
        let sender = click(&harness, &session.token, group.id(), &message.id).await;
        set_e2ee_only(&harness.db, &user, false).await;

        let allowed = click(&harness, &session.token, group.id(), &message.id).await;

        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_encryption_required(&marked, "group");
        assert_encryption_required(&sender, "sender");

        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        let allowed: v0::CreateInteractionResponse =
            serde_json::from_str(&allowed.1).expect("`CreateInteractionResponse`");
        assert_eq!(interactions_in(&harness.db, group.id()).await, 1);

        let bot_topic = format!("{}!", bot.id);
        harness
            .wait_for_event(&bot_topic, |event| match event {
                EventV1::InteractionCreate { interaction } => {
                    interaction.id == allowed.interaction_id
                }
                _ => false,
            })
            .await;
        let allowed_id = allowed.interaction_id.clone();
        harness.assert_no_buffered_event(&bot_topic, |event| match event {
            EventV1::InteractionCreate { interaction } => interaction.id != allowed_id,
            _ => false,
        });
    }

    /// `only_enforced = false` lifts both refusals. Process-wide config, so
    /// nextest only (one process per test).
    #[test]
    fn interact_in_an_encrypted_only_group_is_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(
            interact_in_an_encrypted_only_group_is_allowed_when_not_enforced_case(),
        )
    }

    async fn interact_in_an_encrypted_only_group_is_allowed_when_not_enforced_case() {
        // Must run before the harness primes the config cache
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee.only_enforced = false;
        })
        .await;

        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (group, bot, message) = group_with_bot_message(&harness, &user).await;
        mark_group_raw(&harness.db, group.id(), true).await;
        set_e2ee_only(&harness.db, &user, true).await;

        let (_, presence_session) = revolt_presence::create_session(&bot.id, 0).await;
        let allowed = click(&harness, &session.token, group.id(), &message.id).await;
        revolt_presence::delete_session(&bot.id, presence_session).await;

        assert_eq!(allowed.0, Status::Ok, "body: {}", allowed.1);
        assert_eq!(interactions_in(&harness.db, group.id()).await, 1);
    }
}
