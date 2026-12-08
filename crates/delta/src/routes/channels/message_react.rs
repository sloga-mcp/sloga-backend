use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, Emoji, GuestOrUser, GUEST_REACTED_CAP,
};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Add Reaction to Message
///
/// React to a given message.
#[openapi(tag = "Interactions")]
#[put("/<target>/messages/<msg>/reactions/<emoji>")]
pub async fn react_message(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
    msg: Reference<'_>,
    emoji: Reference<'_>,
) -> Result<EmptyResponse> {
    let GuestOrUser(user) = user;
    let channel = target.as_channel(db).await?;
    // A guest is kept out of threads. Asked on the channel the request
    // named, before its parent stands in for it below.
    channel.refuse_guest_in_thread(&user)?;
    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::React)?;

    // Archived/locked threads reject participation.
    crate::util::threads::ensure_thread_writable(&channel, &permissions)?;
    crate::util::prot_gate::refuse_if_tank_frozen(db, &channel, &permission_channel).await?;

    // A guest reacts at a limited rate
    if user.is_guest() {
        crate::util::guest_chat::guest_reaction_rate_check(&user.id).await?;
    }

    // Fetch relevant message
    let message = msg.as_message_in_channel(db, channel.id()).await?;

    // A guest reacts with unicode emoji or an emoji of its own server
    // (`add_reaction` asks again, with the same answer). Then the message
    // goes on the guest's list BEFORE the reaction is added, so the guest's
    // removal finds every reaction it left; a list that is full, or a guest
    // that is being removed, refuses the reaction.
    if let Some(guest) = &user.guest {
        if !Emoji::guest_can_use(db, emoji.id, &guest.server).await? {
            return Err(create_error!(InvalidOperation));
        }

        if !db
            .record_guest_reaction(&user.id, &message.id, GUEST_REACTED_CAP)
            .await?
        {
            return Err(create_error!(InvalidOperation));
        }
    }

    // Add the reaction
    message
        .add_reaction(db, &user, emoji.id)
        .await
        .map(|_| EmptyResponse)
}

#[cfg(test)]
mod guest_tests {
    //! A guest on the two reaction routes (adding here, removing in
    //! `message_unreact.rs`).
    //!
    //! These need Redis, RabbitMQ and a database, like every route test.
    //! Each one turns guest access on with `guests_on`, which works once per
    //! process: run them under nextest (one process per test).
    //!
    //! Each test says, under "Fails if", the change to a route that turns it
    //! red.

    use revolt_database::{Emoji, EmojiParent, GUEST_REACTED_CAP};
    use rocket::http::{Method, Status};
    use serde_json::Value;
    use ulid::Ulid;

    use crate::util::guest_chat::test_support::{
        call, guest_room, set_reaction_count, stored_message, thread_under, GuestRoom,
    };
    use crate::util::guest_chat::GUEST_REACTIONS_PER_MINUTE;
    use crate::util::test::{guests_on, rt, TestHarness};

    /// Thumbs up, as the message stores it and as a path carries it
    const THUMBS_UP: &str = "\u{1F44D}";
    const THUMBS_UP_PATH: &str = "%F0%9F%91%8D";

    fn path(channel_id: &str, message_id: &str, emoji: &str) -> String {
        format!("/channels/{channel_id}/messages/{message_id}/reactions/{emoji}")
    }

    async fn react(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> (Status, Value) {
        call(
            harness,
            Method::Put,
            path(channel_id, message_id, emoji),
            token,
            None,
        )
        .await
    }

    /// `query` is empty or starts with `?`
    async fn unreact(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        message_id: &str,
        emoji: &str,
        query: &str,
    ) -> (Status, Value) {
        call(
            harness,
            Method::Delete,
            format!("{}{query}", path(channel_id, message_id, emoji)),
            token,
            None,
        )
        .await
    }

    /// Who reacted to a message with `emoji`
    async fn reacted(harness: &TestHarness, message_id: &str, emoji: &str) -> Vec<String> {
        harness
            .db
            .fetch_message(message_id)
            .await
            .expect("message")
            .reactions
            .get(emoji)
            .map(|users| users.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The messages on a guest's list of reactions
    async fn listed(harness: &TestHarness, user_id: &str) -> Vec<String> {
        harness
            .db
            .fetch_user(user_id)
            .await
            .expect("user")
            .guest_reacted
    }

    /// A custom emoji of the server `server_id`
    #[allow(clippy::disallowed_methods)] // a test fixture, stored directly
    async fn emoji_of(harness: &TestHarness, server_id: &str, creator_id: &str) -> String {
        let emoji = Emoji {
            id: Ulid::new().to_string(),
            parent: EmojiParent::Server {
                id: server_id.to_string(),
            },
            creator_id: creator_id.to_string(),
            name: "emoji".to_string(),
            animated: false,
            nsfw: false,
        };
        harness.db.insert_emoji(&emoji).await.expect("emoji");
        emoji.id
    }

    async fn room_with_message(harness: &TestHarness) -> (GuestRoom, String) {
        let room = guest_room(harness).await;
        let message = stored_message(harness, room.channel.id(), &room.member.id, "react").await;
        (room, message)
    }

    /// Fails if: either route stays closed to a guest, a guest's reaction
    /// is added without the message going on the guest's list, or a guest
    /// cannot take its own reaction back.
    #[test]
    fn a_guest_reacts_with_unicode_and_takes_it_back() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (room, message) = room_with_message(&harness).await;
            let channel = room.channel.id();

            let (status, body) =
                react(&harness, &room.guest_token, channel, &message, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::NoContent, "{body}");
            assert_eq!(
                reacted(&harness, &message, THUMBS_UP).await,
                vec![room.guest.id.clone()]
            );
            assert_eq!(listed(&harness, &room.guest.id).await, vec![message.clone()]);

            let (status, body) = unreact(
                &harness,
                &room.guest_token,
                channel,
                &message,
                THUMBS_UP_PATH,
                "",
            )
            .await;
            assert_eq!(status, Status::NoContent, "{body}");
            assert!(reacted(&harness, &message, THUMBS_UP).await.is_empty());
        })
    }

    /// Fails if: a guest reacts with another server's emoji, the refusal
    /// differs from the one for an emoji that cannot be used, a refused
    /// emoji puts the message on the guest's list, or a guest loses its own
    /// server's emoji; or an ordinary member loses another server's emoji.
    #[test]
    fn a_guest_reacts_with_its_own_servers_emoji_only() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (room, message) = room_with_message(&harness).await;
            let channel = room.channel.id();
            let (elsewhere, _) = harness.new_server(&room.owner).await;
            let own = emoji_of(&harness, &room.server.id, &room.owner.id).await;
            let foreign = emoji_of(&harness, &elsewhere.id, &room.owner.id).await;

            let (status, body) =
                react(&harness, &room.guest_token, channel, &message, &foreign).await;
            assert_eq!(status, Status::BadRequest, "{body}");
            assert_eq!(body["type"], "InvalidOperation", "{body}");
            assert!(reacted(&harness, &message, &foreign).await.is_empty());
            assert!(listed(&harness, &room.guest.id).await.is_empty());

            let (status, body) = react(&harness, &room.guest_token, channel, &message, &own).await;
            assert_eq!(status, Status::NoContent, "{body}");
            assert_eq!(
                reacted(&harness, &message, &own).await,
                vec![room.guest.id.clone()]
            );

            let (status, body) =
                react(&harness, &room.member_token, channel, &message, &foreign).await;
            assert_eq!(status, Status::NoContent, "a member: {body}");
        })
    }

    /// Fails if: a guest adds or removes a reaction past the limit, or the
    /// refusal is not `InSlowmode`; or an ordinary member is counted.
    #[test]
    fn a_guest_reacts_at_a_limited_rate() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (room, message) = room_with_message(&harness).await;
            let channel = room.channel.id();

            // One under the limit: this reaction is the last one allowed
            set_reaction_count(&room.guest.id, GUEST_REACTIONS_PER_MINUTE - 1).await;
            let (status, body) =
                react(&harness, &room.guest_token, channel, &message, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::NoContent, "{body}");

            // Taking it back is counted too, and is one too many
            let (status, body) = unreact(
                &harness,
                &room.guest_token,
                channel,
                &message,
                THUMBS_UP_PATH,
                "",
            )
            .await;
            assert_eq!(status, Status::TooManyRequests, "{body}");
            assert_eq!(body["type"], "InSlowmode", "{body}");
            assert!(body["retry_after"].as_u64().is_some_and(|wait| wait >= 1));
            assert_eq!(
                reacted(&harness, &message, THUMBS_UP).await,
                vec![room.guest.id.clone()],
                "the reaction is still there"
            );

            let other = stored_message(&harness, channel, &room.member.id, "another").await;
            let (status, body) =
                react(&harness, &room.guest_token, channel, &other, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::TooManyRequests, "{body}");
            assert_eq!(body["type"], "InSlowmode", "{body}");
            assert!(reacted(&harness, &other, THUMBS_UP).await.is_empty());

            let (status, body) =
                react(&harness, &room.member_token, channel, &other, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::NoContent, "a member: {body}");
        })
    }

    /// Fails if: a guest reacts to a message that does not fit on its full
    /// list (the guest's removal could not find that reaction), or a
    /// message already on the list is refused.
    #[test]
    fn a_full_list_refuses_a_guests_reaction_to_another_message() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (room, message) = room_with_message(&harness).await;
            let channel = room.channel.id();
            let other = stored_message(&harness, channel, &room.member.id, "another").await;

            // The list: `message` and as many others as it takes to fill it
            let mut ids = vec![message.clone()];
            ids.extend((1..GUEST_REACTED_CAP).map(|_| Ulid::new().to_string()));
            for id in &ids {
                assert!(
                    harness
                        .db
                        .record_guest_reaction(&room.guest.id, id, GUEST_REACTED_CAP)
                        .await
                        .expect("recorded"),
                    "the list took fewer than its cap"
                );
            }

            let (status, body) =
                react(&harness, &room.guest_token, channel, &other, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::BadRequest, "{body}");
            assert_eq!(body["type"], "InvalidOperation", "{body}");
            assert!(reacted(&harness, &other, THUMBS_UP).await.is_empty());

            let (status, body) =
                react(&harness, &room.guest_token, channel, &message, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::NoContent, "a listed message: {body}");
        })
    }

    /// Fails if: a guest removes someone else's reaction or every reaction
    /// of one emoji.
    #[test]
    fn a_guest_removes_no_reaction_but_its_own() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (room, message) = room_with_message(&harness).await;
            let channel = room.channel.id();

            let (status, body) =
                react(&harness, &room.member_token, channel, &message, THUMBS_UP_PATH).await;
            assert_eq!(status, Status::NoContent, "{body}");

            for query in [
                format!("?user_id={}", room.member.id),
                format!("?user_id={}", room.guest.id),
                "?remove_all=true".to_string(),
            ] {
                let (status, body) = unreact(
                    &harness,
                    &room.guest_token,
                    channel,
                    &message,
                    THUMBS_UP_PATH,
                    &query,
                )
                .await;
                assert_eq!(status, Status::Forbidden, "{query}: {body}");
                assert_eq!(body["type"], "GuestNotAllowed", "{query}: {body}");
            }

            assert_eq!(
                reacted(&harness, &message, THUMBS_UP).await,
                vec![room.member.id.clone()],
                "the member's reaction is still there"
            );
        })
    }

    /// Fails if: a guest's reaction, or its removal, reaches a message in a
    /// thread (the parent's permissions would answer for it).
    #[test]
    fn a_guest_reacts_to_nothing_in_a_thread() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let room = guest_room(&harness).await;
            let thread = thread_under(&harness, &room.channel, &room.member).await;
            let message = stored_message(&harness, thread.id(), &room.member.id, "react").await;

            let (status, body) = react(
                &harness,
                &room.guest_token,
                thread.id(),
                &message,
                THUMBS_UP_PATH,
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            assert_eq!(body["type"], "GuestNotAllowed", "{body}");

            let (status, body) = unreact(
                &harness,
                &room.guest_token,
                thread.id(),
                &message,
                THUMBS_UP_PATH,
                "",
            )
            .await;
            assert_eq!(status, Status::Forbidden, "{body}");
            assert_eq!(body["type"], "GuestNotAllowed", "{body}");
            assert!(reacted(&harness, &message, THUMBS_UP).await.is_empty());
        })
    }
}
