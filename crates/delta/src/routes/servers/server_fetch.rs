use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission, PermissionQuery};
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

/// # Fetch Server
///
/// Fetch a server by its id.
#[openapi(tag = "Server Information")]
#[get("/<target>?<options..>")]
pub async fn fetch(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
    options: v0::OptionsFetchServer,
) -> Result<Json<v0::FetchServerResponse>> {
    let GuestOrUser(user) = user;
    let server = target.as_server(db).await?;
    let mut query = DatabasePermissionQuery::new(db, &user).server(&server);
    if !query.are_we_a_member().await {
        return Err(create_error!(NotFound));
    }

    // A guest is answered only while the server takes guests
    if user.is_guest() && query.is_server_closed_to_guests().await {
        return Err(create_error!(NotFound));
    }

    if let Some(true) = options.include_channels {
        let all_channels = db.fetch_channels(&server.channels).await?;
        let mut visible_channels: Vec<v0::Channel> = vec![];

        for channel in all_channels {
            let mut channel_query = query.clone().channel(&channel);
            if calculate_channel_permissions(&mut channel_query)
                .await
                .has_channel_permission(ChannelPermission::ViewChannel)
            {
                visible_channels.push(channel.into());
            }
        }

        Ok(Json(v0::FetchServerResponse::ServerWithChannels {
            server: server.into(),
            channels: visible_channels,
        }))
    } else {
        Ok(Json(v0::FetchServerResponse::JustServer(server.into())))
    }
}

#[cfg(test)]
mod guest_test {
    use revolt_database::{Channel, PartialServer, Server, Session, User};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use revolt_models::v0;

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

    /// Set `allow_guests` in the stored row
    async fn set_allow_guests(harness: &TestHarness, server_id: &str, value: bool) {
        harness
            .db
            .update_server(
                server_id,
                &PartialServer {
                    allow_guests: Some(value),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("allow_guests");
        let stored = harness.db.fetch_server(server_id).await.expect("the server");
        assert_eq!(stored.allow_guests, value, "the fixture: allow_guests is stored");
    }

    /// A server, its owner (a member, with a session) and a live guest of
    /// it. `guests_on` must have run first.
    async fn world(harness: &TestHarness) -> (User, Session, Server, User, Session) {
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        // The fixture turned `allow_guests` on in the stored row only
        let server = harness.db.fetch_server(&server.id).await.expect("the server");
        assert!(server.allow_guests, "the fixture: the server takes guests");
        (owner, owner_session, server, guest, session)
    }

    /// Another server that takes guests too (its owner a member), so a
    /// refusal there is about membership and nothing else
    async fn elsewhere(harness: &TestHarness) -> Server {
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &owner).await;
        set_allow_guests(harness, &server.id, true).await;
        harness
            .db
            .fetch_server(&server.id)
            .await
            .expect("the other server")
    }

    /// Ids of the channels listed in a fetch with `include_channels`
    fn listed(answer: &(Status, Value)) -> Vec<String> {
        answer.1["channels"]
            .as_array()
            .expect("the channels")
            .iter()
            .filter_map(|channel| channel["_id"].as_str())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_guest_fetches_its_own_server_and_the_channels_open_to_it() {
        crate::util::test::rt()
            .block_on(a_guest_fetches_its_own_server_and_the_channels_open_to_it_case())
    }

    /// A guest fetches the server it is a member of; with the channels, it
    /// is given the open text channel and neither the forum nor the mature
    /// channel (the owner is given all three). Another server answers as one
    /// that does not exist, and so does its own once it stops taking guests,
    /// while the owner is answered as before.
    async fn a_guest_fetches_its_own_server_and_the_channels_open_to_it_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_owner, owner_session, server, _guest, session) = world(&harness).await;

        // `&mut stored` for every create, so the server's channel list keeps
        // the channels made before
        let mut stored = server.clone();
        let mut channels = Vec::new();
        for (channel_type, nsfw) in [
            (v0::LegacyServerChannelType::Text, false),
            (v0::LegacyServerChannelType::Forum, false),
            (v0::LegacyServerChannelType::Text, true),
        ] {
            channels.push(
                Channel::create_server_channel(
                    &harness.db,
                    &mut stored,
                    v0::DataCreateServerChannel {
                        channel_type,
                        name: "guest-test".to_string(),
                        nsfw: Some(nsfw),
                        ..Default::default()
                    },
                    true,
                )
                .await
                .expect("server channel"),
            );
        }
        let [open, forum, mature] = [&channels[0], &channels[1], &channels[2]];

        let path = format!("/servers/{}?include_channels=true", server.id);
        let answer = get(&harness, &session.token, path.clone()).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(answer.1["_id"], server.id.as_str());
        let seen = listed(&answer);
        assert!(seen.contains(&open.id().to_string()), "{seen:?}");
        for (case, hidden) in [("forum", forum), ("mature", mature)] {
            assert!(!seen.contains(&hidden.id().to_string()), "{case}: {seen:?}");
        }

        let owner_answer = get(&harness, &owner_session.token, path.clone()).await;
        assert_eq!(owner_answer.0, Status::Ok, "{}", owner_answer.1);
        let seen = listed(&owner_answer);
        for (case, shown) in [("open", open), ("forum", forum), ("mature", mature)] {
            assert!(seen.contains(&shown.id().to_string()), "{case}: {seen:?}");
        }

        let bare = get(&harness, &session.token, format!("/servers/{}", server.id)).await;
        assert_eq!(bare.0, Status::Ok, "{}", bare.1);
        assert_eq!(bare.1["_id"], server.id.as_str());

        let other = elsewhere(&harness).await;
        let answer = get(&harness, &session.token, format!("/servers/{}", other.id)).await;
        assert_refused(&answer, Status::NotFound, "NotFound", "another server");

        set_allow_guests(&harness, &server.id, false).await;
        let answer = get(&harness, &session.token, path.clone()).await;
        assert_refused(&answer, Status::NotFound, "NotFound", "closed to guests");
        let owner_answer = get(&harness, &owner_session.token, path).await;
        assert_eq!(owner_answer.0, Status::Ok, "{}", owner_answer.1);
    }
}
