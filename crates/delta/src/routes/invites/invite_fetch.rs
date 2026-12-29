use revolt_database::{util::reference::Reference, Channel, Database, Invite};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

use crate::{routes::servers::protected_state::owner_is_staff, util::guest};

/// # Fetch Invite
///
/// Fetch an invite by its id.
#[openapi(tag = "Invites")]
#[get("/<target>")]
pub async fn fetch(db: &State<Database>, target: Reference<'_>) -> Result<Json<v0::InviteResponse>> {
    Ok(Json(match target.as_invite(db).await? {
        Invite::Server {
            channel, creator, ..
        } => {
            let channel = db.fetch_channel(&channel).await?;
            let user = db.fetch_user(&creator).await?;

            // An invite is made on a text channel or a forum (a thread's
            // goes to its parent), and the id of a discoverable server
            // answers for its first channel, which can be a forum. Any other
            // kind is a row no route writes: not found, never a panic.
            match channel {
                Channel::TextChannel {
                    id,
                    server,
                    name,
                    description,
                    ..
                }
                | Channel::Forum {
                    id,
                    server,
                    name,
                    description,
                    ..
                } => {
                    let server = db.fetch_server(&server).await?;

                    // Whether a guest could come in through this invite
                    // right now. A look only: creating the guest still
                    // decides. Never true for the id of a discoverable
                    // server answered in place of an invite.
                    let guests_allowed = guest::guests_allowed(db, target.id, &server).await;

                    // Asked for a Protected server only: absent, an app
                    // can't tell and says that the owner may be staff
                    let server_owner_staff = if server.protected_mode {
                        owner_is_staff(db, &server).await?
                    } else {
                        None
                    };

                    v0::InviteResponse::Server {
                        code: target.id.to_string(),
                        member_count: db.fetch_member_count(&server.id).await? as i64,
                        server_id: server.id,
                        server_name: server.name,
                        server_icon: server.icon.map(|f| f.into()),
                        server_banner: server.banner.map(|f| f.into()),
                        server_flags: server.flags,
                        channel_id: id,
                        channel_name: name,
                        channel_description: description,
                        user_name: user.username,
                        user_avatar: user.avatar.map(|f| f.into()),
                        guests_allowed,
                        server_protected: server.protected_mode,
                        server_owner_staff,
                    }
                }
                _ => return Err(create_error!(NotFound)),
            }
        }
        Invite::Group {
            channel, creator, ..
        } => {
            let channel = db.fetch_channel(&channel).await?;
            let user = db.fetch_user(&creator).await?;

            match channel {
                Channel::Group {
                    id,
                    name,
                    description,
                    ..
                } => v0::InviteResponse::Group {
                    code: target.id.to_string(),
                    channel_id: id,
                    channel_name: name,
                    channel_description: description,
                    user_name: user.username,
                    user_avatar: user.avatar.map(|f| f.into()),
                },
                _ => return Err(create_error!(NotFound)),
            }
        }
    }))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{Channel, Server};
    use revolt_models::v0::{
        DataCreateGroup, DataCreateServerChannel, Invite, InviteResponse, LegacyServerChannelType,
    };
    use rocket::http::Status;

    #[test]
    fn success_fetch_group_invite() {
        crate::util::test::rt().block_on(success_fetch_group_invite_case())
    }

    async fn success_fetch_group_invite_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;

        let group = Channel::create_group(
            &harness.db,
            DataCreateGroup {
                ..Default::default()
            },
            user.id.clone(),
        )
        .await
        .expect("`Channel`");
        let create_response = TestHarness::with_session(
            session,
            harness
                .client
                .post(format!("/channels/{}/invites", group.id())),
        )
        .await;
        assert_eq!(create_response.status(), Status::Ok);
        let invite_from_create: Invite = create_response.into_json().await.expect("`Invite`");
        let invite_code = match invite_from_create {
            Invite::Group { code, .. } => code,
            _ => unreachable!(),
        };
        let response = harness
            .client
            .get(format!("/invites/{}", invite_code))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let invite_response: InviteResponse = response.into_json().await.expect("`FetchInvite`");
        match invite_response {
            InviteResponse::Group {
                code,
                channel_id,
                user_name,
                ..
            } => {
                assert_eq!(code, invite_code);
                assert_eq!(channel_id, group.id());
                assert_eq!(user_name, user.username);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn fail_fetch_missing_invite() {
        crate::util::test::rt().block_on(fail_fetch_missing_invite_case())
    }

    async fn fail_fetch_missing_invite_case() {
        let harness = TestHarness::new().await;
        let response = harness
            .client
            .get(format!("/invites/{}", TestHarness::rand_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NotFound);
    }

    #[test]
    fn success_fetch_text_channel_invite() {
        crate::util::test::rt().block_on(success_fetch_text_channel_invite_case())
    }

    async fn success_fetch_text_channel_invite_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (_, channels) = harness.new_server(&user).await;
        let channel = channels.first().expect("Server Channel");
        let create_response = TestHarness::with_session(
            session,
            harness
                .client
                .post(format!("/channels/{}/invites", channel.id())),
        )
        .await;
        assert_eq!(create_response.status(), Status::Ok);
        let invite_from_create: Invite = create_response.into_json().await.expect("`Invite`");
        let invite_code = match invite_from_create {
            Invite::Server { code, .. } => code,
            _ => unreachable!(),
        };
        let response = harness
            .client
            .get(format!("/invites/{}", invite_code))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let invite_response: InviteResponse = response.into_json().await.expect("`FetchInvite`");
        match invite_response {
            InviteResponse::Server {
                code,
                channel_id,
                user_name,
                ..
            } => {
                assert_eq!(code, invite_code);
                assert_eq!(channel_id, channel.id());
                assert_eq!(user_name, user.username);
            }
            _ => unreachable!(),
        };
    }

    #[test]
    fn success_fetch_voice_channel_invite() {
        crate::util::test::rt().block_on(success_fetch_voice_channel_invite_case())
    }

    async fn success_fetch_voice_channel_invite_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let server_mut: &mut Server = &mut server.clone();

        let channel = Channel::create_server_channel(
            &harness.db,
            server_mut,
            DataCreateServerChannel {
                channel_type: LegacyServerChannelType::Voice,
                name: "Voice Channel".to_string(),
                description: None,
                nsfw: Some(false),
                spoiler: None,
                voice: None,
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("Failed to make new channel");
        let create_response = TestHarness::with_session(
            session,
            harness
                .client
                .post(format!("/channels/{}/invites", channel.id())),
        )
        .await;
        assert_eq!(create_response.status(), Status::Ok);
        let invite_from_create: Invite = create_response.into_json().await.expect("`Invite`");
        let invite_code = match invite_from_create {
            Invite::Server { code, .. } => code,
            _ => unreachable!(),
        };
        let response = harness
            .client
            .get(format!("/invites/{}", invite_code))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let invite_response: InviteResponse = response.into_json().await.expect("`FetchInvite`");
        match invite_response {
            InviteResponse::Server {
                code,
                channel_id,
                user_name,
                ..
            } => {
                assert_eq!(code, invite_code);
                assert_eq!(channel_id, channel.id());
                assert_eq!(user_name, user.username);
            }
            _ => unreachable!(),
        };
    }

    /// An invite to a Protected server says so, and whether its owner has a
    /// staff account, whoever made the invite. One to an ordinary server
    /// names neither, also when staff own it. When the owner's account is
    /// gone nothing is said about staff.
    ///
    /// Controls: the maker of the invite asked instead of the owner (the
    /// invite of a staff member who is not the owner); `server_owner_staff`
    /// left out when it is false; `protected_mode` not asked; `false` for an
    /// owner without an account.
    #[test]
    fn an_invite_says_what_kind_of_server_it_leads_to() {
        crate::util::test::rt().block_on(Box::pin(
            an_invite_says_what_kind_of_server_it_leads_to_case(),
        ))
    }

    async fn an_invite_says_what_kind_of_server_it_leads_to_case() {
        use crate::routes::servers::protected_state::fixture::{forget_user, store_server};
        use revolt_database::{Invite as StoredInvite, PartialUser, User};

        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, _, staff) = harness.new_user().await;
        let privileged = PartialUser {
            privileged: Some(true),
            ..Default::default()
        };
        harness
            .db
            .update_user(&staff.id, &privileged, vec![])
            .await
            .expect("the staff flag");

        // The keys of the answer that say so
        let answer = |channel: Channel, maker: User| {
            let harness = &harness;
            async move {
                let code = TestHarness::rand_string();
                harness
                    .db
                    .insert_invite(&StoredInvite::Server {
                        code: code.clone(),
                        server: channel.server().expect("a server").to_string(),
                        creator: maker.id,
                        channel: channel.id().to_string(),
                    })
                    .await
                    .expect("the invite");
                let response = harness
                    .client
                    .get(format!("/invites/{}", code))
                    .dispatch()
                    .await;
                assert_eq!(response.status(), Status::Ok);
                let body: serde_json::Value = response.into_json().await.expect("JSON");
                (
                    body.get("server_protected").cloned(),
                    body.get("server_owner_staff").cloned(),
                )
            }
        };
        let (yes, no) = (
            Some(serde_json::json!(true)),
            Some(serde_json::json!(false)),
        );

        let (_, lounge) = store_server(&harness, &owner).await;
        for maker in [&owner, &staff] {
            assert_eq!(
                answer(lounge.clone(), maker.clone()).await,
                (yes.clone(), no.clone()),
                "owned by an ordinary account"
            );
        }

        // An owner whose account is gone: nobody can tell
        let (_, _, gone) = harness.new_user().await;
        let (_, orphaned) = store_server(&harness, &gone).await;
        forget_user(&harness.db, &gone.id).await;
        assert_eq!(
            answer(orphaned, staff.clone()).await,
            (yes.clone(), None),
            "owned by nobody any more"
        );

        let (_, lounge) = store_server(&harness, &staff).await;
        for maker in [&owner, &staff] {
            assert_eq!(
                answer(lounge.clone(), maker.clone()).await,
                (yes.clone(), yes.clone()),
                "owned by a staff account"
            );
        }
        for owner in [&owner, &staff] {
            let (_, channels) = harness.new_server(owner).await;
            assert_eq!(
                answer(channels[0].clone(), owner.clone()).await,
                (None, None),
                "an ordinary server"
            );
        }
    }

    mod forum_and_thread {
        //! Invites made on a forum or a thread (cactusstreaming, 2026-12-06:
        //! both were refused with `InvalidOperation`), and the preview of a
        //! server invite whose channel is a forum (a panic before).
        use revolt_database::{Channel, PartialServer, Server, Session, User};
        use revolt_models::v0::{
            DataCreateServerChannel, DataCreateThread, Invite, InviteResponse,
            LegacyServerChannelType,
        };
        use rocket::http::Status;

        use crate::util::test::{rt, TestHarness};

        async fn new_forum(harness: &TestHarness, server: &Server) -> Channel {
            Channel::create_server_channel(
                &harness.db,
                &mut server.clone(),
                DataCreateServerChannel {
                    channel_type: LegacyServerChannelType::Forum,
                    name: "help forum".to_string(),
                    description: Some("ask here".to_string()),
                    ..Default::default()
                },
                true,
            )
            .await
            .expect("a forum")
        }

        /// `POST /channels/<channel>/invites`: the status, and the channel
        /// the invite points to when one was made
        async fn create(
            harness: &TestHarness,
            session: &Session,
            channel: &str,
        ) -> (Status, Option<(String, String)>) {
            let response = TestHarness::with_session(
                session.clone(),
                harness.client.post(format!("/channels/{channel}/invites")),
            )
            .await;
            let status = response.status();
            if status != Status::Ok {
                return (status, None);
            }

            match response.into_json::<Invite>().await.expect("`Invite`") {
                Invite::Server { code, channel, .. } => (status, Some((code, channel))),
                Invite::Group { .. } => panic!("a group invite for a server channel"),
            }
        }

        /// `GET /invites/<target>`: the status, and the channel id and name
        /// a server invite preview shows
        async fn preview(
            harness: &TestHarness,
            target: &str,
        ) -> (Status, Option<(String, String, Option<String>)>) {
            let response = harness
                .client
                .get(format!("/invites/{target}"))
                .dispatch()
                .await;
            let status = response.status();
            if status != Status::Ok {
                return (status, None);
            }

            match response
                .into_json::<InviteResponse>()
                .await
                .expect("`InviteResponse`")
            {
                InviteResponse::Server {
                    channel_id,
                    channel_name,
                    channel_description,
                    ..
                } => (
                    status,
                    Some((channel_id, channel_name, channel_description)),
                ),
                InviteResponse::Group { .. } => panic!("a group preview for a server invite"),
            }
        }

        async fn owner_with_server(harness: &TestHarness) -> (Session, User, Server) {
            let (_, session, user) = harness.new_user().await;
            let (server, _) = harness.new_server(&user).await;
            (session, user, server)
        }

        #[test]
        fn forum_invites_to_itself() {
            rt().block_on(forum_invites_to_itself_case())
        }

        async fn forum_invites_to_itself_case() {
            let harness = TestHarness::new().await;
            let (session, _, server) = owner_with_server(&harness).await;
            let forum = new_forum(&harness, &server).await;

            let (status, made) = create(&harness, &session, forum.id()).await;
            assert_eq!(status, Status::Ok, "an invite on a forum");
            let (code, channel) = made.expect("an invite");
            assert_eq!(channel, forum.id());

            assert_eq!(
                preview(&harness, &code).await,
                (
                    Status::Ok,
                    Some((
                        forum.id().to_string(),
                        "help forum".to_string(),
                        Some("ask here".to_string())
                    ))
                )
            );
        }

        #[test]
        fn thread_invites_to_its_text_channel() {
            rt().block_on(thread_invites_to_its_text_channel_case())
        }

        async fn thread_invites_to_its_text_channel_case() {
            let harness = TestHarness::new().await;
            let (session, user, server) = owner_with_server(&harness).await;
            let parent = harness.new_channel(&server).await;
            let thread = Channel::create_thread(
                &harness.db,
                &parent,
                &user,
                None,
                DataCreateThread {
                    name: "a thread".to_string(),
                    auto_archive_minutes: None,
                },
            )
            .await
            .expect("a thread");

            let (status, made) = create(&harness, &session, thread.id()).await;
            assert_eq!(status, Status::Ok, "an invite on a thread");
            let (code, channel) = made.expect("an invite");
            assert_eq!(channel, parent.id(), "the thread's parent");

            let (status, shown) = preview(&harness, &code).await;
            assert_eq!(status, Status::Ok);
            assert_eq!(shown.expect("a preview").0, parent.id());
        }

        #[test]
        fn forum_post_invites_to_its_forum() {
            rt().block_on(forum_post_invites_to_its_forum_case())
        }

        async fn forum_post_invites_to_its_forum_case() {
            let harness = TestHarness::new().await;
            let (session, user, server) = owner_with_server(&harness).await;
            let forum = new_forum(&harness, &server).await;
            let post = Channel::create_forum_post(
                &harness.db,
                &forum,
                &user,
                "a post".to_string(),
                vec![],
                None,
            )
            .await
            .expect("a forum post");

            let (status, made) = create(&harness, &session, post.id()).await;
            assert_eq!(status, Status::Ok, "an invite on a forum post");
            let (code, channel) = made.expect("an invite");
            assert_eq!(channel, forum.id(), "the post's forum");

            let (status, shown) = preview(&harness, &code).await;
            assert_eq!(status, Status::Ok);
            assert_eq!(shown.expect("a preview").0, forum.id());
        }

        #[test]
        fn discoverable_server_led_by_a_forum_previews() {
            rt().block_on(discoverable_server_led_by_a_forum_previews_case())
        }

        /// The id of a discoverable server answers as an invite to its first
        /// channel; with a forum first that preview panicked
        async fn discoverable_server_led_by_a_forum_previews_case() {
            let harness = TestHarness::new().await;
            let (_, _, server) = owner_with_server(&harness).await;
            let forum = new_forum(&harness, &server).await;

            let mut channels = vec![forum.id().to_string()];
            channels.extend(
                server
                    .channels
                    .iter()
                    .filter(|id| id.as_str() != forum.id())
                    .cloned(),
            );
            harness
                .db
                .update_server(
                    &server.id,
                    &PartialServer {
                        discoverable: Some(true),
                        channels: Some(channels),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the server row");

            let (status, shown) = preview(&harness, &server.id).await;
            assert_eq!(status, Status::Ok, "the discoverable server's preview");
            assert_eq!(shown.expect("a preview").0, forum.id());
        }
    }

    mod guests_allowed {
        //! `guests_allowed` on a server invite: whether a guest could come
        //! in through it right now. The key is left out when it is false.
        //!
        //! The config is set once per process (`guests_on_with`), so each
        //! test here needs a process of its own (nextest).
        use revolt_database::{Channel, Invite, PartialServer, Server, User};
        use revolt_models::v0::DataCreateGroup;
        use rocket::http::Status;
        use serde_json::Value;

        use crate::routes::onboard::complete::welcome_fixtures::{
            new_welcome_id, store_server_as,
        };
        use crate::util::test::{guests_on_with, new_guest, rt, TestHarness};

        /// The invite response for `target`, as JSON
        async fn fetched(harness: &TestHarness, target: &str) -> Value {
            let response = harness
                .client
                .get(format!("/invites/{}", target))
                .dispatch()
                .await;
            assert_eq!(response.status(), Status::Ok, "GET /invites/{}", target);
            response.into_json().await.expect("an invite response")
        }

        /// What the response says about guests: None when the key is absent
        fn advert(invite: &Value) -> Option<bool> {
            invite.get("guests_allowed").and_then(Value::as_bool)
        }

        async fn set_server(harness: &TestHarness, server_id: &str, partial: PartialServer) {
            harness
                .db
                .update_server(server_id, &partial, vec![])
                .await
                .expect("the server row");
        }

        async fn allow_guests(harness: &TestHarness, server_id: &str) {
            set_server(
                harness,
                server_id,
                PartialServer {
                    allow_guests: Some(true),
                    ..Default::default()
                },
            )
            .await;
        }

        async fn invite_to(harness: &TestHarness, creator: &User, channel: &Channel) -> String {
            Invite::create_channel_invite(&harness.db, creator, channel)
                .await
                .expect("`Invite`")
                .code()
                .to_string()
        }

        /// A server with one channel and an invite to it. Guests are not
        /// turned on.
        async fn server_with_invite(harness: &TestHarness, owner: &User) -> (Server, String) {
            let (server, channels) = harness.new_server(owner).await;
            let code = invite_to(harness, owner, &channels[0]).await;
            (server, code)
        }

        #[test]
        fn absent_while_guest_access_is_off() {
            rt().block_on(absent_while_guest_access_is_off_case())
        }

        /// The default config. The server has guests turned on in its row,
        /// so the switch is the only thing in the way.
        ///
        /// Fails if: an invite advertises guests while guest access is off,
        /// or the response loses anything it had before.
        async fn absent_while_guest_access_is_off_case() {
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, code) = server_with_invite(&harness, &owner).await;
            allow_guests(&harness, &server.id).await;

            let invite = fetched(&harness, &code).await;
            assert_eq!(advert(&invite), None, "{}", invite);
            assert_eq!(invite["type"], "Server", "{}", invite);
            assert_eq!(invite["code"], code.as_str(), "{}", invite);
            assert_eq!(invite["server_id"], server.id.as_str(), "{}", invite);
        }

        #[test]
        fn follows_the_server_and_the_invite() {
            rt().block_on(follows_the_server_and_the_invite_case())
        }

        /// Guest access on, one live guest allowed per server, and a Welcome
        /// server.
        ///
        /// Fails if: a server that takes guests and has room does not
        /// advertise it; or one that has not turned guests on, the id of a
        /// discoverable server used in place of an invite, a group invite,
        /// the Welcome server or a full server does.
        async fn follows_the_server_and_the_invite_case() {
            let welcome_id = new_welcome_id();
            let configured = welcome_id.clone();
            guests_on_with(move |settings| {
                settings.features.welcome_server = Some(configured);
                settings.features.guests.per_server_alive = 1;
            })
            .await;
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;

            // Not turned on by the server
            let (server, code) = server_with_invite(&harness, &owner).await;
            let invite = fetched(&harness, &code).await;
            assert_eq!(advert(&invite), None, "not turned on: {}", invite);

            // Turned on, with room
            allow_guests(&harness, &server.id).await;
            let invite = fetched(&harness, &code).await;
            assert_eq!(advert(&invite), Some(true), "turned on: {}", invite);

            // The id of a discoverable server answers like an invite, and is
            // never a way in for a guest
            set_server(
                &harness,
                &server.id,
                PartialServer {
                    discoverable: Some(true),
                    ..Default::default()
                },
            )
            .await;
            let by_id = fetched(&harness, &server.id).await;
            assert_eq!(by_id["server_id"], server.id.as_str(), "{}", by_id);
            assert_eq!(advert(&by_id), None, "a server id: {}", by_id);
            // The control: its real invite still says yes
            assert_eq!(advert(&fetched(&harness, &code).await), Some(true));

            // A group invite has no such key at all
            let group = Channel::create_group(
                &harness.db,
                DataCreateGroup {
                    name: "Group".to_string(),
                    ..Default::default()
                },
                owner.id.clone(),
            )
            .await
            .expect("`Channel`");
            let group_code = invite_to(&harness, &owner, &group).await;
            let invite = fetched(&harness, &group_code).await;
            assert_eq!(invite["type"], "Group", "{}", invite);
            assert_eq!(advert(&invite), None, "a group: {}", invite);

            // The Welcome server, even with guests turned on in its row
            let welcome = store_server_as(&harness, &owner, &welcome_id, false).await;
            let welcome_channel = harness.new_channel(&welcome).await;
            allow_guests(&harness, &welcome_id).await;
            let welcome_code = invite_to(&harness, &owner, &welcome_channel).await;
            let invite = fetched(&harness, &welcome_code).await;
            assert_eq!(invite["server_id"], welcome_id.as_str(), "{}", invite);
            assert_eq!(advert(&invite), None, "Welcome: {}", invite);

            // Full: one live guest is all this config allows a server
            let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
            new_guest(&harness.db, &server).await;
            let invite = fetched(&harness, &code).await;
            assert_eq!(advert(&invite), None, "a full server: {}", invite);

            // Another server is not held back by it
            let (other, other_code) = server_with_invite(&harness, &owner).await;
            allow_guests(&harness, &other.id).await;
            assert_eq!(advert(&fetched(&harness, &other_code).await), Some(true));
        }

        #[test]
        fn absent_when_the_captcha_cannot_be_checked() {
            rt().block_on(absent_when_the_captcha_cannot_be_checked_case())
        }

        /// Guest access on, a captcha required and no captcha key: creation
        /// refuses everyone, so no invite may offer it.
        ///
        /// Fails if: an invite advertises guests while creation is shut.
        async fn absent_when_the_captcha_cannot_be_checked_case() {
            guests_on_with(|settings| settings.features.guests.require_captcha = true).await;
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, code) = server_with_invite(&harness, &owner).await;
            allow_guests(&harness, &server.id).await;

            let invite = fetched(&harness, &code).await;
            assert_eq!(advert(&invite), None, "{}", invite);
        }
    }
}
