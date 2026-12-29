use revolt_config::config;
use revolt_database::{Channel, Database, Member, Server, User};
use revolt_models::v0;
use revolt_result::{create_error, Result};

use rocket::serde::json::Json;
use rocket::State;
use validator::Validate;

/// # Create Server
///
/// Create a new server.
#[openapi(tag = "Server Information")]
#[post("/create", data = "<data>")]
pub async fn create_server(
    db: &State<Database>,
    user: User,
    data: Json<v0::DataCreateServer>,
) -> Result<Json<v0::CreateServerLegacyResponse>> {
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let config = config().await;

    if !config
        .features
        .limits
        .global
        .restrict_server_creation
        .is_empty()
        && !config
            .features
            .limits
            .global
            .restrict_server_creation
            .contains(&user.id)
    {
        return Err(create_error!(CantCreateServers));
    }

    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // A Protected server that can't be made is refused before anything is
    // written, never answered with an ordinary server instead.
    if data.protected_mode == Some(true) {
        let growth = config.features.can_create_protected_servers();
        Server::refuse_protected_create(&user, growth)?;
    }

    user.can_acquire_server(db).await?;

    let (server, channels) = Server::create(db, data, &user, true).await?;
    let channels = join_as_owner(db, &server, &user, channels).await?;

    Ok(Json(v0::CreateServerLegacyResponse {
        server: server.into(),
        channels: channels.into_iter().map(|channel| channel.into()).collect(),
    }))
}

/// Make the owner a member of the server just created for them. If that
/// fails the server goes again: they were told that there is none, and would
/// not see it.
async fn join_as_owner(
    db: &Database,
    server: &Server,
    user: &User,
    channels: Vec<Channel>,
) -> Result<Vec<Channel>> {
    match Member::create(db, server, user, Some(channels)).await {
        Ok((_, channels)) => Ok(channels),
        Err(error) => {
            if let Err(cleanup) = Box::pin(server.clone().delete(db)).await {
                log::error!(
                    "server {} without its owner's membership stays: {:?}",
                    server.id,
                    cleanup
                );
            }
            Err(error)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use revolt_database::{refuse_call_outsider, Member, PartialUser, Server, Session, User};
    use revolt_models::v0;
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::{json, Value};

    use crate::util::test::{rt, TestHarness};

    /// Let Protected servers be created in this test process. Call it before
    /// anything reads the config: it is the one overwrite a process gets
    /// (`revolt_config::overwrite_config`), so the test needs nextest.
    pub(crate) async fn servers_on() {
        revolt_config::overwrite_config(|settings| {
            let protected = &mut settings.features.protected_channels;
            protected.enabled = true;
            protected.formats_v2 = true;
            protected.history_setting = true;
            protected.servers = true;
        })
        .await;
        assert!(
            revolt_config::config()
                .await
                .features
                .can_create_protected_servers(),
            "`servers_on` did not take: call it before anything else reads the config"
        );
    }

    pub(crate) async fn staff(harness: &TestHarness) -> (Session, User) {
        let (_, session, mut user) = harness.new_user().await;
        user.update(
            &harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("make staff");
        (session, user)
    }

    /// A Protected server as the route makes one, the owner a member of it
    pub(crate) async fn protected_server(harness: &TestHarness, owner: &User) -> Server {
        let data = v0::DataCreateServer {
            name: "Protected".to_string(),
            protected_mode: Some(true),
            ..Default::default()
        };
        let (server, channels) = Server::create(&harness.db, data, owner, true)
            .await
            .expect("a Protected server");
        Member::create(&harness.db, &server, owner, Some(channels))
            .await
            .expect("the owner's membership");
        harness.db.fetch_server(&server.id).await.expect("server")
    }

    async fn post(harness: &TestHarness, token: &str, body: Value) -> (Status, Value) {
        let response = harness
            .client
            .post("/servers/create")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        let text = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or_default())
    }

    // The tests below need RabbitMQ and Redis, like every other route test.

    #[test]
    fn staff_create_a_protected_server() {
        rt().block_on(Box::pin(staff_create_a_protected_server_case()))
    }

    /// With the switches on, a staff account gets what it asked for and the
    /// answer says so; its one channel lets no outsider into a call. Any
    /// other account is refused with nothing stored, and still gets an
    /// ordinary server.
    ///
    /// Controls: the refusal dropped from the route and from
    /// `Server::create` (either alone refuses); `protected_mode` not carried
    /// into the answer
    async fn staff_create_a_protected_server_case() {
        servers_on().await;
        let harness = TestHarness::new().await;
        let (session, owner) = staff(&harness).await;
        let (_, other_session, other) = harness.new_user().await;
        let request = json!({ "name": "Server", "protected_mode": true });

        let (status, answer) = post(&harness, &session.token, request.clone()).await;
        assert_eq!(status, Status::Ok, "{}", answer);
        assert_eq!(answer["server"]["protected_mode"], true, "{}", answer);
        assert_eq!(answer["channels"].as_array().map(Vec::len), Some(1));
        let id = answer["server"]["_id"].as_str().expect("an id");
        let stored = harness.db.fetch_server(id).await.expect("the server");
        assert!(stored.protected_mode);
        assert_eq!(answer["server"]["channels"], json!(stored.channels));
        harness
            .db
            .fetch_member(id, &owner.id)
            .await
            .expect("the owner is a member");

        let channel = harness
            .db
            .fetch_channel(&stored.channels[0])
            .await
            .expect("the channel");
        assert!(channel.refuse_no_text().is_err(), "{:?}", channel);
        for (person, admitted) in [(&owner, true), (&other, false)] {
            let answer = refuse_call_outsider(&harness.db, person, &channel)
                .await
                .expect("every row can be read");
            assert_eq!(answer.is_ok(), admitted, "{}", person.id);
        }

        let (status, answer) = post(&harness, &other_session.token, request).await;
        assert_eq!(status, Status::Forbidden, "{}", answer);
        assert_eq!(answer["type"], "NotPrivileged");
        let owned = harness.db.fetch_owned_servers(&other.id).await;
        assert_eq!(owned.expect("servers"), vec![]);

        let (status, answer) =
            post(&harness, &other_session.token, json!({ "name": "Server" })).await;
        assert_eq!(status, Status::Ok, "{}", answer);
        assert!(answer["server"]["protected_mode"].is_null(), "{}", answer);
    }

    #[test]
    fn a_server_its_owner_cannot_join_goes_again() {
        rt().block_on(Box::pin(a_server_its_owner_cannot_join_case()))
    }

    /// The membership of the owner can't be made, here because there is one
    /// already: the error is the answer, and the server and its channels are
    /// gone. For either kind of server.
    ///
    /// Control: the delete dropped from `join_as_owner`
    async fn a_server_its_owner_cannot_join_case() {
        servers_on().await;
        let harness = TestHarness::new().await;
        let (_, owner) = staff(&harness).await;
        for protected_mode in [true, false] {
            let data = v0::DataCreateServer {
                name: "Server".to_string(),
                protected_mode: Some(protected_mode),
                ..Default::default()
            };
            let (server, channels) = Server::create(&harness.db, data, &owner, true)
                .await
                .expect("a server");
            harness.join_server(&server, &owner).await;

            let error = super::join_as_owner(&harness.db, &server, &owner, channels)
                .await
                .expect_err("a member already");
            assert!(
                matches!(error.error_type, ErrorType::AlreadyInServer),
                "{:?}",
                error
            );
            assert!(harness.db.fetch_server(&server.id).await.is_err());
            let owned = harness.db.fetch_owned_servers(&owner.id).await;
            assert_eq!(owned.expect("servers"), vec![]);
        }
    }

    #[test]
    fn staff_create_none_while_the_switches_are_off() {
        rt().block_on(Box::pin(staff_create_none_while_the_switches_are_off_case()))
    }

    /// The configuration of the tests, which is as shipped here.
    /// Control: `growth` not read
    async fn staff_create_none_while_the_switches_are_off_case() {
        let harness = TestHarness::new().await;
        let (session, owner) = staff(&harness).await;
        let request = json!({ "name": "Server", "protected_mode": true });
        let (status, answer) = post(&harness, &session.token, request).await;
        assert_eq!(status, Status::BadRequest, "{}", answer);
        assert_eq!(answer["type"], "FeatureDisabled");
        assert_eq!(answer["feature"], "protected_servers");
        let owned = harness.db.fetch_owned_servers(&owner.id).await;
        assert_eq!(owned.expect("servers"), vec![]);
    }
}
