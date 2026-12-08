use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser,
};

use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::Result;
use rocket::{serde::json::Json, State};

/// # Fetch Channel
///
/// Fetch channel by its id.
#[openapi(tag = "Channel Information")]
#[get("/<target>")]
pub async fn fetch(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
) -> Result<Json<v0::Channel>> {
    let GuestOrUser(user) = user;
    let channel = target.as_channel(db).await?;
    // Guests are kept out of threads; asked before the parent is resolved
    channel.refuse_guest_in_thread(&user)?;

    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    calculate_channel_permissions(&mut query)
        .await
        .throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;

    Ok(Json(channel.into()))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::Channel;
    use revolt_models::v0;
    use rocket::http::{Header, Status};

    #[test]
    fn fetch_channel() {
        crate::util::test::rt().block_on(fetch_channel_case())
    }

    async fn fetch_channel_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;

        let group = Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: TestHarness::rand_string(),
                ..Default::default()
            },
            user.id.to_string(),
        )
        .await
        .unwrap();

        let response = harness
            .client
            .get(format!("/channels/{}", group.id()))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::Ok);

        let channel: v0::Channel = response.into_json().await.expect("`Channel`");
        assert_eq!(channel, group.into());
    }
}

#[cfg(test)]
mod guest_test {
    use revolt_database::{Channel, PartialChannel, PartialServer, Server, Session, User};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    use crate::util::test::{guests_on, new_guest, TestHarness};

    /// Status and JSON body (`Null` when there is none) of a GET as `token`
    async fn get(harness: &TestHarness, token: &str, path: String) -> (Status, Value) {
        let response = harness
            .client
            .get(path)
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
        (status, body)
    }

    #[track_caller]
    fn assert_refused(answer: &(Status, Value), status: Status, kind: &str, case: &str) {
        assert_eq!(answer.0, status, "{case}: {}", answer.1);
        assert_eq!(answer.1["type"], kind, "{case}: {}", answer.1);
    }

    /// A server with one open text channel, its owner (a member, with a
    /// session) and the session of a live guest of it. `guests_on` must have
    /// run first.
    async fn world(harness: &TestHarness) -> (User, Session, Server, Channel, Session) {
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;
        assert!(guest.is_guest(), "the fixture: a guest");

        // The fixture turned `allow_guests` on in the stored row only
        let server = harness.db.fetch_server(&server.id).await.expect("the server");
        assert!(server.allow_guests, "the fixture: the server takes guests");
        (owner, owner_session, server, channel, session)
    }

    /// An open text channel of another server that takes guests too, so a
    /// refusal there is about membership and nothing else
    async fn elsewhere(harness: &TestHarness) -> Channel {
        let (_, _, owner) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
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
            .expect("allow_guests");
        channel
    }

    /// A thread under `parent`, stored directly
    async fn thread_under(harness: &TestHarness, parent: &Channel, creator: &User) -> Channel {
        let thread = Channel::Thread {
            id: Ulid::new().to_string(),
            server: parent.server().expect("a server channel").to_string(),
            parent_channel: parent.id().to_string(),
            name: "Thread".to_string(),
            creator: creator.id.clone(),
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

    /// A mature text channel of `server`
    async fn mature_channel(harness: &TestHarness, server: &Server) -> Channel {
        let mut channel = harness.new_channel(server).await;
        channel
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
        channel
    }

    #[test]
    fn a_guest_fetches_an_open_channel_only() {
        crate::util::test::rt().block_on(a_guest_fetches_an_open_channel_only_case())
    }

    /// A guest fetches an open text channel of its server. A thread under
    /// that channel is refused as a thread, and a channel of another server
    /// and a mature channel for want of permission. An ordinary member
    /// fetches the same thread as before.
    async fn a_guest_fetches_an_open_channel_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (owner, owner_session, server, channel, session) = world(&harness).await;
        let thread = thread_under(&harness, &channel, &owner).await;
        let foreign = elsewhere(&harness).await;
        let mature = mature_channel(&harness, &server).await;

        let path = |channel: &Channel| format!("/channels/{}", channel.id());

        let answer = get(&harness, &session.token, path(&channel)).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(answer.1["_id"], channel.id());

        for (case, closed, kind) in [
            ("a thread", &thread, "GuestNotAllowed"),
            ("another server", &foreign, "MissingPermission"),
            ("a mature channel", &mature, "MissingPermission"),
        ] {
            let answer = get(&harness, &session.token, path(closed)).await;
            assert_refused(&answer, Status::Forbidden, kind, case);
        }

        let answer = get(&harness, &owner_session.token, path(&thread)).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(answer.1["_id"], thread.id());
    }
}
