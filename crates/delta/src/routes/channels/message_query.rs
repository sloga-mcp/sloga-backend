use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser, Message, MessageFilter, MessageQuery, MessageTimePeriod,
    ProtectedReadView,
};
use revolt_models::v0::{self, MessageSort};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};
use validator::Validate;

use super::message_search::no_matches;
use crate::util::prot_gate::closed_by_staff;

/// # Fetch Messages
///
/// Fetch multiple messages. A protected channel of a server that was closed
/// by staff has none.
#[openapi(tag = "Messaging")]
#[get("/<target>/messages?<options..>")]
pub async fn query(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
    options: v0::OptionsQueryMessages,
) -> Result<Json<v0::BulkMessageResponse>> {
    let GuestOrUser(user) = user;
    options.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    if let Some(MessageSort::Relevance) = options.sort {
        return Err(create_error!(InvalidOperation));
    }

    let channel = target.as_channel(db).await?;
    // Guests are kept out of threads; asked before the parent is resolved
    channel.refuse_guest_in_thread(&user)?;

    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    calculate_channel_permissions(&mut query)
        .await
        .throw_if_lacking_channel_permission(ChannelPermission::ReadMessageHistory)?;

    let v0::OptionsQueryMessages {
        limit,
        before,
        after,
        sort,
        nearby,
        include_users,
    } = options;

    if closed_by_staff(db, &channel, &permission_channel).await? {
        return Ok(Json(no_matches(include_users, channel.server())));
    }

    // A protected channel serves its encrypted rows and, while its history
    // is kept, the plaintext rows at or below its boundary; strays and
    // wipe-pending rows are left out by the query itself (design 7.5 "S4").
    // A thread is judged by its parent (W2 audit B1, #182).
    let view = ProtectedReadView::of_read_target(&channel, &permission_channel);

    Message::fetch_with_users(
        db,
        MessageQuery {
            filter: MessageFilter {
                channel: Some(channel.id().to_string()),
                ..Default::default()
            },
            time_period: if let Some(nearby) = nearby {
                MessageTimePeriod::Relative { nearby }
            } else {
                MessageTimePeriod::Absolute {
                    before,
                    after,
                    sort,
                }
            },
            limit,
        },
        &user,
        include_users,
        channel.server(),
        &view,
    )
    .await
    .map(Json)
}

#[cfg(test)]
mod test {
    use crate::util::test::TestHarness;
    use revolt_database::{Channel, Database, Message};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    /// Ids of `channel_id`'s history as `token` reads it
    async fn history(harness: &TestHarness, token: &str, channel_id: &str) -> Vec<String> {
        let response = harness
            .client
            .get(format!("/channels/{channel_id}/messages"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let messages: Value = response.into_json().await.expect("JSON");
        messages
            .as_array()
            .expect("a list of messages")
            .iter()
            .map(|message| message["_id"].as_str().expect("an id").to_string())
            .collect()
    }

    /// Mark `channel_id` protected under its stored rows, raw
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

    /// W2 audit B1: a thread is judged by its parent. The history of a
    /// thread left under a protected parent (stored directly, its plaintext
    /// rows written before the flag) drops those rows; it served them while
    /// the parent was open.
    ///
    /// Control: the `2acdf5f0` route (the thread's own flag) → the rows are
    /// still served after the flag.
    #[test]
    fn history_of_a_thread_under_a_protected_parent_drops_strays() {
        crate::util::test::rt()
            .block_on(history_of_a_thread_under_a_protected_parent_drops_strays_case())
    }

    async fn history_of_a_thread_under_a_protected_parent_drops_strays_case() {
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

        let mut ids = Vec::new();
        for _ in 0..2 {
            let message = Message {
                id: Ulid::new().to_string(),
                channel: thread.id().to_string(),
                author: author.id.clone(),
                content: Some("Stray".to_string()),
                ..Default::default()
            };
            harness.db.insert_message(&message).await.expect("message");
            ids.push(message.id);
        }
        ids.sort();

        let mut before = history(&harness, &session.token, thread.id()).await;
        before.sort();
        assert_eq!(before, ids, "served while the parent is open");

        protect_under_stored_rows(&harness.db, parent.id()).await;
        let after = history(&harness, &session.token, thread.id()).await;
        assert!(after.is_empty(), "{after:?}");
    }

    /// The route's JSON answer to `GET /channels/{channel_id}/messages?{query}`
    async fn history_json(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        query: &str,
    ) -> Value {
        let response = harness
            .client
            .get(format!("/channels/{channel_id}/messages?{query}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok, "{query}");
        response.into_json().await.expect("JSON")
    }

    fn ids_of(list: &Value) -> Vec<String> {
        list.as_array()
            .unwrap_or_else(|| panic!("not a list: {}", list))
            .iter()
            .map(|message| message["_id"].as_str().expect("an id").to_string())
            .collect()
    }

    /// Design 7.5 "S4" (S4-D15, S4-PA-15): the history of a channel
    /// protected with its history serves the pre-boundary plaintext rows (B
    /// included) and leaves out the strays above B and their author, in FULL
    /// pages in both directions though the strays sit mid-history. From the
    /// moment the wipe is `Requested`, the pre-boundary rows are not served.
    ///
    /// Controls: `<=` to `<`; the wipe arm dropped; the query filter dropped
    /// from the driver (a page comes back short).
    #[test]
    fn history_serves_pre_boundary_rows_in_full_pages() {
        crate::util::test::rt().block_on(history_serves_pre_boundary_rows_in_full_pages_case())
    }

    async fn history_serves_pre_boundary_rows_in_full_pages_case() {
        use crate::util::test::HistoryChannel;
        use revolt_database::HistoryWipe;

        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, _, stray_author) = harness.new_user().await;
        let fixture = harness
            .new_history_channel(&owner, &session, &stray_author)
            .await;
        let channel_id = fixture.protected.channel.id();
        let [p1, b] = [&fixture.pre_boundary[0], &fixture.pre_boundary[1]];
        let [c1, c2] = [&fixture.ciphertext[0], &fixture.ciphertext[1]];

        for (query, expected) in [
            ("limit=2".to_string(), HistoryChannel::ids(&[c2, c1])),
            (
                format!("limit=2&before={}", c1.id),
                HistoryChannel::ids(&[b, p1]),
            ),
            (
                "limit=3&sort=Oldest".to_string(),
                HistoryChannel::ids(&[p1, b, c1]),
            ),
        ] {
            let page = history_json(&harness, &session.token, channel_id, &query).await;
            assert_eq!(ids_of(&page), expected, "{query}");

            let with_users = history_json(
                &harness,
                &session.token,
                channel_id,
                &format!("{query}&include_users=true"),
            )
            .await;
            assert_eq!(ids_of(&with_users["messages"]), expected, "{query}");
            let text = with_users.to_string();
            assert!(!text.contains(&stray_author.id), "{}: {}", query, text);
            for stray in &fixture.strays {
                assert!(!text.contains(&stray.id), "{}: {}", query, text);
            }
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
        let page = history_json(&harness, &session.token, channel_id, "limit=50").await;
        assert_eq!(
            ids_of(&page),
            HistoryChannel::ids(&[c2, c1]),
            "wipe pending"
        );
    }

    /// Status and JSON body (`Null` when there is none) of
    /// `GET /channels/{channel_id}/messages?{query}` as `token`
    async fn history_answer(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        query: &str,
    ) -> (Status, Value) {
        let response = harness
            .client
            .get(format!("/channels/{channel_id}/messages?{query}"))
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
        (status, body)
    }

    #[test]
    fn a_guest_reads_the_history_of_an_open_channel_only() {
        crate::util::test::rt().block_on(a_guest_reads_the_history_of_an_open_channel_only_case())
    }

    /// A guest reads the history of an open text channel of its server,
    /// with and without the users. A thread under that channel is refused
    /// as a thread; a channel of another server, a mature channel and a
    /// protected channel for want of permission, and so is the open channel
    /// once the server stops taking guests. An ordinary member reads the
    /// same thread as before.
    async fn a_guest_reads_the_history_of_an_open_channel_only_case() {
        use crate::util::test::{guests_on, new_guest};
        use revolt_database::{PartialChannel, PartialServer};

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

        let mut ids = Vec::new();
        for channel in [&open, &thread, &foreign, &mature, &protected] {
            let message = Message {
                id: Ulid::new().to_string(),
                channel: channel.id().to_string(),
                author: owner.id.clone(),
                content: Some("History".to_string()),
                ..Default::default()
            };
            harness.db.insert_message(&message).await.expect("message");
            ids.push(message.id);
        }
        protect_under_stored_rows(&harness.db, protected.id()).await;

        let answer = history_answer(&harness, &session.token, open.id(), "limit=50").await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(ids_of(&answer.1), vec![ids[0].clone()]);

        let answer = history_answer(
            &harness,
            &session.token,
            open.id(),
            "limit=50&include_users=true",
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(ids_of(&answer.1["messages"]), vec![ids[0].clone()]);
        assert_eq!(answer.1["users"][0]["_id"], owner.id.as_str());

        for (case, closed, kind) in [
            ("a thread", &thread, "GuestNotAllowed"),
            ("another server", &foreign, "MissingPermission"),
            ("a mature channel", &mature, "MissingPermission"),
            ("a protected channel", &protected, "MissingPermission"),
        ] {
            let answer = history_answer(&harness, &session.token, closed.id(), "limit=50").await;
            assert_eq!(answer.0, Status::Forbidden, "{case}: {}", answer.1);
            assert_eq!(answer.1["type"], kind, "{case}: {}", answer.1);
        }

        let answer = history_answer(&harness, &owner_session.token, thread.id(), "limit=50").await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(ids_of(&answer.1), vec![ids[1].clone()]);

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
            .expect("allow_guests");
        assert!(
            !harness
                .db
                .fetch_server(&server.id)
                .await
                .expect("the server")
                .allow_guests,
            "the fixture: the server stopped taking guests"
        );
        let answer = history_answer(&harness, &session.token, open.id(), "limit=50").await;
        assert_eq!(answer.0, Status::Forbidden, "{}", answer.1);
        assert_eq!(answer.1["type"], "MissingPermission", "{}", answer.1);
    }
}
