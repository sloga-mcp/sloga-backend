use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Channel, Database, GuestOrUser, ProtectedReadView,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

use crate::util::prot_gate::closed_by_staff;

/// # Fetch Message
///
/// Retrieves a message by its id.
#[openapi(tag = "Messaging")]
#[get("/<target>/messages/<msg>")]
pub async fn fetch(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
    msg: Reference<'_>,
) -> Result<Json<v0::Message>> {
    let GuestOrUser(user) = user;
    let channel = target.as_channel(db).await?;
    // Guests are kept out of threads; asked before the parent is resolved
    channel.refuse_guest_in_thread(&user)?;
    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;

    // Thread and forum-post listings hand out every thread's id (which is
    // also its starter message's id) and its last_message_id to anyone with
    // ViewChannel. Fetching those ids here would read history the member was
    // denied, so threads need ReadMessageHistory, as message_query does. A
    // plain channel keeps ViewChannel: ids there only come from messages the
    // member already received live.
    if matches!(channel, Channel::Thread { .. }) {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ReadMessageHistory)?;
    }

    // Staff ended the server: no message of it is there any more, for anyone
    if closed_by_staff(db, &channel, &permission_channel).await? {
        return Err(create_error!(NotFound));
    }

    // A protected channel serves encrypted rows and, while its history is
    // kept, the plaintext rows at or below its boundary (design 7.5 "S4");
    // any other plaintext row (a stray, R15, or a row a pending wipe is
    // about to delete) answers exactly as a message from another channel
    // does, from this one site. A thread is judged by its parent (W2 audit
    // B1, #182).
    let message = msg.as_message(db).await?;
    if message.channel != channel.id()
        || !message.is_servable(&ProtectedReadView::of_read_target(
            &channel,
            &permission_channel,
        ))
    {
        return Err(create_error!(NotFound));
    }

    let expiry = revolt_database::AttachmentExpiry::for_message(db, &message, Some(&channel)).await;
    Ok(Json(message.into_model(None, None, expiry)))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{Channel, Database, Message, PartialChannel, Session};
    use revolt_permissions::{ChannelPermission, OverrideField};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    /// The route's full answer: status and body
    async fn get(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        message_id: &str,
    ) -> (Status, String) {
        let response = harness
            .client
            .get(format!("/channels/{channel_id}/messages/{message_id}"))
            .header(Header::new("x-session-token", session.token.clone()))
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    #[track_caller]
    fn body(answer: &(Status, String)) -> Value {
        serde_json::from_str(&answer.1).unwrap_or_else(|_| panic!("not JSON: {:?}", answer))
    }

    /// Mark `channel_id` protected under its stored plaintext rows, raw, as
    /// the R15 compensation window can leave a stray behind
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

    /// A plaintext row by `author` in `channel`, stored through the driver
    async fn insert_plaintext(db: &Database, channel: &Channel, author: &str) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.id().to_string(),
            author: author.to_string(),
            content: Some("Test message".to_string()),
            ..Default::default()
        };
        db.insert_message(&message)
            .await
            .expect("Failed to store test plaintext message");
        message
    }

    async fn deny_view(harness: &TestHarness, channel: &Channel) {
        let mut channel = channel.clone();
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

    #[test]
    fn stray_in_a_protected_channel_answers_as_a_foreign_message() {
        crate::util::test::rt()
            .block_on(stray_in_a_protected_channel_answers_as_a_foreign_message_case())
    }

    async fn stray_in_a_protected_channel_answers_as_a_foreign_message_case() {
        // R15 backstop, decision 9 (W2): a plaintext row stored in a
        // protected channel is never served, and the miss is byte-identical
        // to asking this channel for a message that lives in another one
        let harness = TestHarness::new().await;
        let (_, session, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, stray) = harness.new_message(&author, &server, channels).await;
        let other = harness.new_channel(&server).await;
        let foreign = insert_plaintext(&harness.db, &other, &author.id).await;

        // Served while the channel is unprotected, so the 404 below is the
        // protection and nothing else
        let before = get(&harness, &session, channel.id(), &stray.id).await;
        assert_eq!(before.0, Status::Ok, "{:?}", before);
        assert_eq!(body(&before)["_id"], stray.id.as_str());

        protect_under_stored_rows(&harness.db, channel.id()).await;

        let stray_answer = get(&harness, &session, channel.id(), &stray.id).await;
        let foreign_answer = get(&harness, &session, channel.id(), &foreign.id).await;

        assert_eq!(stray_answer.0, Status::NotFound, "{:?}", stray_answer);
        let value = body(&stray_answer);
        assert_eq!(value["type"], "NotFound", "{}", stray_answer.1);
        assert!(
            value.get("location").is_none(),
            "the body must not carry the error location: {}",
            stray_answer.1
        );
        assert_eq!(stray_answer, foreign_answer);

        // Dropped from the answer only: the row itself is still stored, so
        // message_delete can remove it
        assert!(harness.db.fetch_message(&stray.id).await.is_ok());
    }

    #[test]
    fn encrypted_message_in_a_protected_channel_is_served() {
        crate::util::test::rt().block_on(encrypted_message_in_a_protected_channel_is_served_case())
    }

    async fn encrypted_message_in_a_protected_channel_is_served_case() {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        assert!(protected.channel.is_protected());
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let message = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;

        let answer = get(&harness, &session, protected.channel.id(), &message.id).await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        let value = body(&answer);
        assert_eq!(value["_id"], message.id.as_str());
        assert!(value["encrypted"].is_object(), "{}", answer.1);
    }

    #[test]
    fn plaintext_message_in_an_unprotected_channel_is_served() {
        crate::util::test::rt()
            .block_on(plaintext_message_in_an_unprotected_channel_is_served_case())
    }

    async fn plaintext_message_in_an_unprotected_channel_is_served_case() {
        let harness = TestHarness::new().await;
        let (_, session, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        assert!(!channel.is_protected());

        let answer = get(&harness, &session, channel.id(), &message.id).await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        let value = body(&answer);
        assert_eq!(value["_id"], message.id.as_str());
        assert_eq!(value["content"], "Test message");
    }

    #[test]
    fn non_viewers_get_the_same_answer_protected_or_not() {
        crate::util::test::rt().block_on(non_viewers_get_the_same_answer_protected_or_not_case())
    }

    async fn non_viewers_get_the_same_answer_protected_or_not_case() {
        // Decision 18 (W2): a caller who cannot view the channel gets the
        // pre-W2 answer, whatever the channel's protection or the row's shape
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, session, member) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        let encrypted = harness
            .new_encrypted_message(&protected.channel, &protected.owner_device, &group)
            .await;

        let flipped = harness.new_channel(&protected.server).await;
        let stray = insert_plaintext(&harness.db, &flipped, &owner.id).await;
        protect_under_stored_rows(&harness.db, flipped.id()).await;

        let unprotected = harness.new_channel(&protected.server).await;
        let plaintext = insert_plaintext(&harness.db, &unprotected, &owner.id).await;

        harness.join_server(&protected.server, &member).await;

        // A viewer is served the encrypted row and refused the stray, so
        // the non-viewer comparison is with channels that really differ
        let served = get(&harness, &session, protected.channel.id(), &encrypted.id).await;
        assert_eq!(served.0, Status::Ok, "{:?}", served);
        let refused = get(&harness, &session, flipped.id(), &stray.id).await;
        assert_eq!(refused.0, Status::NotFound, "{:?}", refused);
        let open = get(&harness, &session, unprotected.id(), &plaintext.id).await;
        assert_eq!(open.0, Status::Ok, "{:?}", open);

        for channel in [&protected.channel, &flipped, &unprotected] {
            let channel = harness
                .db
                .fetch_channel(channel.id())
                .await
                .expect("the channel");
            deny_view(&harness, &channel).await;
        }

        let baseline = get(&harness, &session, unprotected.id(), &plaintext.id).await;
        assert_eq!(baseline.0, Status::Forbidden, "{:?}", baseline);
        assert_eq!(
            body(&baseline)["type"],
            "MissingPermission",
            "{}",
            baseline.1
        );

        for (case, channel_id, message_id) in [
            ("encrypted", protected.channel.id(), &encrypted.id),
            ("stray", flipped.id(), &stray.id),
        ] {
            let answer = get(&harness, &session, channel_id, message_id).await;
            assert_eq!(answer, baseline, "{}", case);
        }
    }

    /// W2 audit B1: a thread is judged by its parent. A plaintext row in a
    /// thread left under a protected parent (stored directly, the row
    /// written before the flag) is served until the parent is protected,
    /// then answers `NotFound`, byte-identical to a foreign message.
    ///
    /// Control: the `2acdf5f0` route (the thread's own flag) → the row is
    /// still served after the flag.
    #[test]
    fn stray_in_a_thread_under_a_protected_parent_is_not_served() {
        crate::util::test::rt()
            .block_on(stray_in_a_thread_under_a_protected_parent_is_not_served_case())
    }

    async fn stray_in_a_thread_under_a_protected_parent_is_not_served_case() {
        let harness = TestHarness::new().await;
        let (_, session, author) = harness.new_user().await;
        let (server, parent) = harness.new_protectable_channel(&author).await;
        let thread = Channel::Thread {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            parent_channel: parent.id().to_string(),
            name: "Thread".to_string(),
            creator: author.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        harness.db.insert_channel(&thread).await.expect("thread");
        let stray = insert_plaintext(&harness.db, &thread, &author.id).await;
        let foreign = insert_plaintext(&harness.db, &parent, &author.id).await;

        let before = get(&harness, &session, thread.id(), &stray.id).await;
        assert_eq!(before.0, Status::Ok, "{:?}", before);

        protect_under_stored_rows(&harness.db, parent.id()).await;

        let stray_answer = get(&harness, &session, thread.id(), &stray.id).await;
        assert_eq!(stray_answer.0, Status::NotFound, "{:?}", stray_answer);
        let foreign_answer = get(&harness, &session, thread.id(), &foreign.id).await;
        assert_eq!(stray_answer, foreign_answer);
    }

    /// Design 7.5 "S4" (S4-D15): on a channel protected with its history the
    /// single fetch serves a pre-boundary plaintext row (B included) and
    /// ciphertext, and answers a stray above B exactly as a foreign message;
    /// from `Requested` on the pre-boundary rows answer `NotFound` too
    ///
    /// Controls: `<=` to `<` (B answers 404); the wipe arm dropped.
    #[test]
    fn a_pre_boundary_row_is_served_and_a_stray_above_it_is_not() {
        crate::util::test::rt()
            .block_on(a_pre_boundary_row_is_served_and_a_stray_above_it_is_not_case())
    }

    async fn a_pre_boundary_row_is_served_and_a_stray_above_it_is_not_case() {
        use revolt_database::HistoryWipe;

        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, _, stray_author) = harness.new_user().await;
        let fixture = harness
            .new_history_channel(&owner, &session, &stray_author)
            .await;
        let channel_id = fixture.protected.channel.id();
        let other = harness.new_channel(&fixture.protected.server).await;
        let foreign = insert_plaintext(&harness.db, &other, &owner.id).await;
        let foreign_answer = get(&harness, &session, channel_id, &foreign.id).await;
        assert_eq!(foreign_answer.0, Status::NotFound, "{:?}", foreign_answer);

        for row in &fixture.pre_boundary {
            let answer = get(&harness, &session, channel_id, &row.id).await;
            assert_eq!(answer.0, Status::Ok, "{}: {:?}", row.id, answer);
            assert_eq!(body(&answer)["content"], "Before protect");
        }
        for row in &fixture.ciphertext {
            let answer = get(&harness, &session, channel_id, &row.id).await;
            assert_eq!(answer.0, Status::Ok, "{}: {:?}", row.id, answer);
        }
        for row in &fixture.strays {
            let answer = get(&harness, &session, channel_id, &row.id).await;
            assert_eq!(answer, foreign_answer, "{}", row.id);
        }

        harness
            .protect_with_history_raw(
                channel_id,
                fixture.boundary(),
                HistoryWipe::Requested {
                    at: iso8601_timestamp::Timestamp::now_utc(),
                    by: owner.id.clone(),
                },
            )
            .await;
        for row in &fixture.pre_boundary {
            let answer = get(&harness, &session, channel_id, &row.id).await;
            assert_eq!(answer, foreign_answer, "{} wipe pending", row.id);
        }
        let answer = get(&harness, &session, channel_id, &fixture.ciphertext[0].id).await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
    }

    #[test]
    fn a_guest_fetches_a_message_of_an_open_channel_only() {
        crate::util::test::rt().block_on(a_guest_fetches_a_message_of_an_open_channel_only_case())
    }

    /// A guest fetches a message of an open text channel of its server. A
    /// message in a thread under that channel is refused as a thread; one
    /// in a channel of another server, in a mature channel and in a
    /// protected channel for want of permission. An ordinary member fetches
    /// the thread's message as before.
    async fn a_guest_fetches_a_message_of_an_open_channel_only_case() {
        use crate::util::test::{guests_on, new_guest};
        use revolt_database::PartialServer;

        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, open) = harness.new_protectable_channel(&owner).await;
        let (_, session) = new_guest(&harness.db, &server).await;

        let thread = Channel::Thread {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            parent_channel: open.id().to_string(),
            name: "Thread".to_string(),
            creator: owner.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        harness.db.insert_channel(&thread).await.expect("thread");

        let mut mature = harness.new_channel(&server).await;
        mature
            .update(
                &harness.db,
                PartialChannel {
                    nsfw: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("mark the channel mature");
        let protected = harness.new_channel(&server).await;

        // Another server that takes guests too: the refusal there is about
        // membership and nothing else
        let (_, _, stranger) = harness.new_user().await;
        let (other, foreign) = harness.new_protectable_channel(&stranger).await;
        harness
            .db
            .update_server(
                &other.id,
                &PartialServer {
                    allow_guests: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("allow_guests");

        let in_open = insert_plaintext(&harness.db, &open, &owner.id).await;
        let in_thread = insert_plaintext(&harness.db, &thread, &owner.id).await;
        let in_foreign = insert_plaintext(&harness.db, &foreign, &owner.id).await;
        let in_mature = insert_plaintext(&harness.db, &mature, &owner.id).await;
        let in_protected = insert_plaintext(&harness.db, &protected, &owner.id).await;
        protect_under_stored_rows(&harness.db, protected.id()).await;

        let answer = get(&harness, &session, open.id(), &in_open.id).await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer)["_id"], in_open.id.as_str());

        for (case, closed, message, kind) in [
            ("a thread", &thread, &in_thread, "GuestNotAllowed"),
            ("another server", &foreign, &in_foreign, "MissingPermission"),
            ("a mature channel", &mature, &in_mature, "MissingPermission"),
            (
                "a protected channel",
                &protected,
                &in_protected,
                "MissingPermission",
            ),
        ] {
            let answer = get(&harness, &session, closed.id(), &message.id).await;
            assert_eq!(answer.0, Status::Forbidden, "{}: {:?}", case, answer);
            assert_eq!(body(&answer)["type"], kind, "{}: {}", case, answer.1);
        }

        let answer = get(&harness, &owner_session, thread.id(), &in_thread.id).await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer)["_id"], in_thread.id.as_str());
    }
}
