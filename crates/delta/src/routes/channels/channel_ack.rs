use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Channel, Database, Referral, ReferralActivity, User, AMQP,
};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

use crate::util::dm_status;

/// # Acknowledge Message
///
/// Lets the server and all other clients know that we've seen this message id in this channel.
#[openapi(tag = "Messaging")]
#[put("/<target>/ack/<message>")]
pub async fn ack(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    target: Reference<'_>,
    message: Reference<'_>,
) -> Result<EmptyResponse> {
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let channel = target.as_channel(db).await?;
    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    calculate_channel_permissions(&mut query)
        .await
        .throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;

    channel.ack(&user.id, message.id, amqp).await?;

    // Message status (rule D6): in a 1:1 DM an ack also moves the reader's
    // opened_to forward, after the ack and from this route only (the
    // implicit acks of a send or a forum post never do). Never fails the
    // ack: a refused id or status off between the two skips the pointer.
    // CLIENT-CLAIMED: opened_to is the reader's own report, bounded but not
    // verifiable; it gates nothing and is only relayed to the other person.
    if matches!(channel, Channel::DirectMessage { .. }) {
        dm_status::on_ack(db, dm_status::feature_on().await, &user, &channel, message.id).await;
    }

    if !matches!(channel, Channel::SavedMessages { .. }) {
        Referral::record_activity(db, &user, ReferralActivity::Ack).await;
    }

    Ok(EmptyResponse)
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{events::client::EventV1, Channel};
    use revolt_models::v0::DataCreateGroup;
    use rocket::http::{Header, Status};

    #[test]
    fn success_ack_channel() {
        crate::util::test::rt().block_on(success_ack_channel_case())
    }

    async fn success_ack_channel_case() {
        let mut harness = TestHarness::new().await;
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

        let message_id = ulid::Ulid::new().to_string();
        let response = harness
            .client
            .put(format!("/channels/{}/ack/{}", group.id(), message_id))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);
        drop(response);

        let event = harness
            .wait_for_event(&format!("{}!", user.id), |event| match event {
                EventV1::ChannelAck { id, .. } => id == group.id(),
                _ => false,
            })
            .await;

        match event {
            EventV1::ChannelAck {
                message_id: m_id, ..
            } => assert_eq!(m_id, message_id),
            _ => unreachable!(),
        };
    }

    mod message_status {
        use revolt_database::{events::client::EventV1, Member};
        use revolt_models::v0;
        use rocket::http::{ContentType, Header, Status};

        use crate::util::dm_status::testing::*;
        use crate::util::test::TestHarness;

        /// An ack in a DM moves the reader's opened_to (and delivered_to
        /// with it) and tells the other person only.
        ///
        /// Controls: the hook removed from the route; the event sent to the
        /// reader.
        #[test]
        fn ack_in_a_dm_moves_opened_to_and_tells_the_partner_only() {
            crate::util::test::rt().block_on(async {
                let mut harness = TestHarness::new().await;
                let (_, _, sender) = harness.new_user().await;
                let (_, session, reader) = harness.new_user().await;
                let (_, _, third) = harness.new_user().await;
                let dm = new_dm(&harness, &sender, &reader, Some(M2)).await;

                assert_eq!(ack(&harness, &session.token, &dm, M2).await, Status::NoContent);
                assert_eq!(pointers(&harness, &reader, &dm).await, (some(M2), some(M2)));

                let event = harness
                    .wait_for_event(&format!("{}!", sender.id), |e| {
                        is_status_of(e, &dm, &reader.id)
                    })
                    .await;
                match event {
                    EventV1::ChannelStatus {
                        enabled,
                        delivered_to,
                        opened_to,
                        ..
                    } => assert_eq!((enabled, delivered_to, opened_to), (true, some(M2), some(M2))),
                    other => panic!("{:?}", other),
                }

                flush(&mut harness, &reader.id).await;
                harness.assert_no_buffered_event(&format!("{}!", reader.id), |e| {
                    is_any_status_of(e, &dm)
                });
                harness.assert_no_buffered_event(&format!("{}!", third.id), |e| {
                    is_any_status_of(e, &dm)
                });
            })
        }

        /// Mark unread (an ack with an older id) never moves opened_to back.
        ///
        /// Control: `$max` swapped for `$set` / the Reference guard dropped.
        #[test]
        fn mark_unread_never_moves_opened_to_back() {
            crate::util::test::rt().block_on(async {
                let harness = TestHarness::new().await;
                let (_, _, sender) = harness.new_user().await;
                let (_, session, reader) = harness.new_user().await;
                let dm = new_dm(&harness, &sender, &reader, Some(M3)).await;

                assert_eq!(ack(&harness, &session.token, &dm, M3).await, Status::NoContent);
                assert_eq!(ack(&harness, &session.token, &dm, M1).await, Status::NoContent);
                assert_eq!(pointers(&harness, &reader, &dm).await, (some(M3), some(M3)));
            })
        }

        /// Rule D6 on the ack: an id past the newest message, or not a
        /// message id, skips the pointer and the ack still succeeds.
        ///
        /// Control: `pointer_allowed` always true.
        #[test]
        fn ack_past_the_newest_message_skips_the_pointer_only() {
            crate::util::test::rt().block_on(async {
                let mut harness = TestHarness::new().await;
                let (_, _, sender) = harness.new_user().await;
                let (_, session, reader) = harness.new_user().await;
                let dm = new_dm(&harness, &sender, &reader, Some(M1)).await;

                let future = ulid::Ulid::new().to_string();
                for id in [M2, future.as_str(), "garbage"] {
                    assert_eq!(ack(&harness, &session.token, &dm, id).await, Status::NoContent, "{id}");
                    // The ack itself went through
                    harness
                        .wait_for_event(&format!("{}!", reader.id), |e| {
                            matches!(e, EventV1::ChannelAck { id: c, message_id, .. }
                                if c == &dm && message_id == id)
                        })
                        .await;
                }
                assert_eq!(pointers(&harness, &reader, &dm).await, (None, None));

                flush(&mut harness, &sender.id).await;
                harness.assert_no_buffered_event(&format!("{}!", sender.id), |e| {
                    is_any_status_of(e, &dm)
                });
            })
        }

        /// No pointer while status is off between the two (audit A-m1), and
        /// none while the feature is off; the ack itself still succeeds.
        ///
        /// Controls: the `partner_if_on` gate dropped; the flag check in
        /// `on_ack` dropped.
        #[test]
        fn ack_writes_no_pointer_while_status_is_off() {
            crate::util::test::rt().block_on(async {
                let mut harness = TestHarness::new().await;
                let (_, _, mut sender) = harness.new_user().await;
                let (_, session, reader) = harness.new_user().await;
                let dm = new_dm(&harness, &sender, &reader, Some(M3)).await;

                set_status(&harness.db, &mut sender, false).await;
                assert_eq!(ack(&harness, &session.token, &dm, M3).await, Status::NoContent);
                assert_eq!(pointers(&harness, &reader, &dm).await, (None, None));

                // The kill switch off: the hook writes nothing
                set_status(&harness.db, &mut sender, true).await;
                let channel = harness.db.fetch_channel(&dm).await.expect("dm");
                crate::util::dm_status::on_ack(&harness.db, false, &reader, &channel, M3).await;
                assert_eq!(pointers(&harness, &reader, &dm).await, (None, None));

                flush(&mut harness, &sender.id).await;
                harness.assert_no_buffered_event(&format!("{}!", sender.id), |e| {
                    is_any_status_of(e, &dm)
                });
            })
        }

        /// A group ack moves no pointer: status is for 1:1 DMs only.
        ///
        /// Control: the DM check in the route dropped and `dm_partner`
        /// accepting a group.
        #[test]
        fn group_ack_writes_no_pointer() {
            crate::util::test::rt().block_on(async {
                let harness = TestHarness::new().await;
                let (_, session, owner) = harness.new_user().await;
                let (_, _, member) = harness.new_user().await;
                let group = new_group(&harness, &owner, &member).await;

                assert_eq!(ack(&harness, &session.token, &group, M3).await, Status::NoContent);
                assert_eq!(pointers(&harness, &owner, &group).await, (None, None));
            })
        }

        /// The implicit ack of a message send never moves opened_to: only
        /// the ack route does.
        ///
        /// Control: `advance_dm_status(.., Some(message))` called from
        /// `Channel::ack`.
        #[test]
        fn a_send_does_not_move_opened_to() {
            crate::util::test::rt().block_on(async {
                let harness = TestHarness::new().await;
                let (_, _, sender) = harness.new_user().await;
                let (_, session, reader) = harness.new_user().await;
                let dm = new_dm(&harness, &sender, &reader, None).await;
                // A shared server, so the DM send is allowed
                let (server, _) = harness.new_server(&sender).await;
                Member::create(&harness.db, &server, &reader, None)
                    .await
                    .expect("member");

                let response = harness
                    .client
                    .post(format!("/channels/{dm}/messages"))
                    .header(session_header(&session.token))
                    .header(ContentType::JSON)
                    .body(json!({ "content": "a reply" }).to_string())
                    .dispatch()
                    .await;
                assert_eq!(response.status(), Status::Ok);
                drop(response);

                assert_eq!(pointers(&harness, &reader, &dm).await, (None, None));
            })
        }

        /// The implicit ack of a forum post never moves a pointer on the
        /// forum or the post.
        ///
        /// Control: as `a_send_does_not_move_opened_to`.
        #[test]
        fn a_forum_post_does_not_move_opened_to() {
            crate::util::test::rt().block_on(async {
                let harness = TestHarness::new().await;
                let (_, session, user) = harness.new_user().await;
                let (mut server, _) = harness.new_server(&user).await;
                let forum = revolt_database::Channel::create_server_channel(
                    &harness.db,
                    &mut server,
                    v0::DataCreateServerChannel {
                        channel_type: v0::LegacyServerChannelType::Forum,
                        name: "forum".to_string(),
                        ..Default::default()
                    },
                    true,
                )
                .await
                .expect("forum");

                let response = harness
                    .client
                    .post(format!("/channels/{}/posts", forum.id()))
                    .header(session_header(&session.token))
                    .header(ContentType::JSON)
                    .body(json!({ "title": "post", "message": { "content": "hi" } }).to_string())
                    .dispatch()
                    .await;
                assert_eq!(response.status(), Status::Ok);
                let body: v0::ForumPostResponse = response.into_json().await.expect("post");

                assert_eq!(pointers(&harness, &user, forum.id()).await, (None, None));
                assert_eq!(pointers(&harness, &user, &body.message.id).await, (None, None));
            })
        }

        fn session_header(token: &str) -> Header<'static> {
            Header::new("x-session-token", token.to_string())
        }
    }
}
