use revolt_database::{util::reference::Reference, Channel, Database, User};
use revolt_result::Result;
use rocket::State;
use rocket_empty::EmptyResponse;

use crate::util::dm_status;

/// # Mark Opened
///
/// Report that this account opened a 1:1 direct message up to `message`,
/// for the other person's opened marks. Also lifts the delivered pointer to
/// at least `message`: an opened message was delivered.
///
/// Answers 204 whether or not a pointer moved: nothing is stored while
/// message status is off between the two people, and an id that is not a
/// message id at or before the channel's newest message is skipped. The
/// id may be one of the caller's own messages. Pointers never move back.
///
/// The only way `opened_to` moves: acknowledging a channel never does.
///
/// CLIENT-CLAIMED: the pointer is the reader's own report of what they
/// opened. The server bounds it (this DM, not past its newest message,
/// forward only) but cannot verify it, and it gates nothing: it is only
/// relayed to the other person as their opened mark.
#[openapi(tag = "Messaging")]
#[put("/<target>/opened/<message>")]
pub async fn opened(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
    message: Reference<'_>,
) -> Result<EmptyResponse> {
    let enabled = dm_status::feature_on().await;
    // The flag first, as for the other switched-off features: off, nothing
    // else is read
    dm_status::require_feature(enabled)?;

    let channel = target.as_channel(db).await?;
    put_opened(db, enabled, &user, &channel, message.id).await?;
    Ok(EmptyResponse)
}

/// The route's body, with the kill switch passed in so tests can turn it off
pub(crate) async fn put_opened(
    db: &Database,
    enabled: bool,
    user: &User,
    channel: &Channel,
    message: &str,
) -> Result<()> {
    dm_status::require_feature(enabled)?;
    let partner = dm_status::authorize(db, user, channel).await?;
    // `advance_dm_status` lifts delivered_to to the opened pointer
    dm_status::advance(db, enabled, user, channel.id(), &partner, None, Some(message)).await?;
    Ok(())
}

#[cfg(test)]
mod test {
    use revolt_database::{events::client::EventV1, Bot, Message, User};
    use rocket::http::{Header, Status};

    use crate::util::dm_status::testing::*;
    use crate::util::test::TestHarness;

    /// `ChannelStatus` of `channel` naming `user` with exactly these pointers
    fn is_status(event: &EventV1, channel: &str, user: &str, d: Option<&str>, o: Option<&str>) -> bool {
        matches!(event, EventV1::ChannelStatus { channel: c, user: u, enabled: true, delivered_to, opened_to }
            if c == channel && u == user && delivered_to.as_deref() == d && opened_to.as_deref() == o)
    }

    /// The reader's opened pointer moves, delivered is lifted with it, and
    /// only the other person hears of it: not the reader's own sessions,
    /// not a third party, not the channel topic.
    ///
    /// Controls: the route not lifting delivered_to; the event published
    /// to the reader instead of the partner.
    #[test]
    fn opened_moves_both_pointers_and_tells_the_partner_only() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            let (_, _, sender) = harness.new_user().await;
            let (_, session, reader) = harness.new_user().await;
            let (_, _, third) = harness.new_user().await;
            let dm = new_dm(&harness, &sender, &reader, Some(M2)).await;

            assert_eq!(put_opened(&harness, &session.token, &dm, M2).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (some(M2), some(M2)));

            let event = harness
                .wait_for_event(&format!("{}!", sender.id), |e| is_status_of(e, &dm, &reader.id))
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
            harness.assert_no_buffered_event(&format!("{}!", reader.id), |e| is_any_status_of(e, &dm));
            harness.assert_no_buffered_event(&format!("{}!", third.id), |e| is_any_status_of(e, &dm));
            harness.assert_no_buffered_event(&dm, |e| is_any_status_of(e, &dm));
        })
    }

    /// Forward only: an older or repeated id answers 204, moves nothing and
    /// publishes nothing, and an opened report never pulls a delivered
    /// pointer that is already ahead back down.
    ///
    /// Control: the "nothing moved" check in `advance` dropped. (Delivered
    /// never moving down is the drivers' forward-only write, controlled in
    /// revolt-database.)
    #[test]
    fn opened_never_moves_back_and_repeats_are_silent() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            let (_, _, sender) = harness.new_user().await;
            let (_, session, reader) = harness.new_user().await;
            let dm = new_dm(&harness, &sender, &reader, Some(M3)).await;
            let topic = format!("{}!", sender.id);

            assert_eq!(put_opened(&harness, &session.token, &dm, M2).await, Status::NoContent);
            harness
                .wait_for_event(&topic, |e| is_status(e, &dm, &reader.id, Some(M2), Some(M2)))
                .await;
            assert_eq!(put_delivered(&harness, &session.token, &dm, M3).await, Status::NoContent);
            harness
                .wait_for_event(&topic, |e| is_status(e, &dm, &reader.id, Some(M3), Some(M2)))
                .await;

            // A second harness only listens: its subscription starts now, so
            // it sees nothing of the events above
            let mut listener = TestHarness::new().await;

            assert_eq!(put_opened(&harness, &session.token, &dm, M1).await, Status::NoContent);
            assert_eq!(put_opened(&harness, &session.token, &dm, M2).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (some(M3), some(M2)));

            flush(&mut listener, &sender.id).await;
            listener.assert_no_buffered_event(&topic, |e| is_any_status_of(e, &dm));
        })
    }

    /// Rule D6: an id past the channel's newest message, or not shaped like
    /// a message id, is skipped (204, nothing stored, nothing published); a
    /// real message of the channel newer than the debounced
    /// `last_message_id` is accepted.
    ///
    /// Controls: `pointer_allowed` always true; the message fallback
    /// accepting a message of another channel.
    #[test]
    fn opened_past_the_newest_message_is_skipped() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            let (_, _, sender) = harness.new_user().await;
            let (_, session, reader) = harness.new_user().await;
            let (_, _, third) = harness.new_user().await;
            let dm = new_dm(&harness, &sender, &reader, Some(M1)).await;
            let elsewhere = new_dm(&harness, &sender, &third, None).await;

            let lower = M2.to_lowercase();
            let future = ulid::Ulid::new().to_string();
            for id in [M2, "not-a-message-id", lower.as_str(), future.as_str()] {
                assert_eq!(put_opened(&harness, &session.token, &dm, id).await, Status::NoContent, "{id}");
            }
            assert_eq!(pointers(&harness, &reader, &dm).await, (None, None));

            // A message of ANOTHER channel newer than last_message_id: refused
            let foreign = message_in(&harness, &elsewhere, &sender).await;
            assert_eq!(put_opened(&harness, &session.token, &dm, &foreign).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (None, None));

            flush(&mut harness, &sender.id).await;
            harness.assert_no_buffered_event(&format!("{}!", sender.id), |e| is_any_status_of(e, &dm));

            // A message of this channel the debounced last_message_id has not
            // caught up with yet: accepted
            let fresh = message_in(&harness, &dm, &sender).await;
            assert_eq!(put_opened(&harness, &session.token, &dm, &fresh).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (Some(fresh.clone()), Some(fresh.clone())));

            // An older id answers 204 and the pointers stay where they were
            assert_eq!(put_opened(&harness, &session.token, &dm, M1).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (Some(fresh.clone()), Some(fresh)));
        })
    }

    /// The caller's own message is accepted: the app reports the channel's
    /// newest message, which is often the reader's own reply. Both as the
    /// channel's `last_message_id` and as a stored message newer than it.
    ///
    /// Control: the route refusing a message the caller wrote.
    #[test]
    fn opened_accepts_the_callers_own_message() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            let (_, _, sender) = harness.new_user().await;
            let (_, session, reader) = harness.new_user().await;

            // The reader's own message is the DM's last_message_id
            let own = ulid::Ulid::new().to_string();
            let dm = new_dm(&harness, &sender, &reader, Some(&own)).await;
            harness
                .insert_raw_message(&Message {
                    id: own.clone(),
                    channel: dm.clone(),
                    author: reader.id.clone(),
                    content: Some("my reply".to_string()),
                    ..Default::default()
                })
                .await;
            assert_eq!(put_opened(&harness, &session.token, &dm, &own).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (Some(own.clone()), Some(own.clone())));
            harness
                .wait_for_event(&format!("{}!", sender.id), |e| {
                    is_status(e, &dm, &reader.id, Some(own.as_str()), Some(own.as_str()))
                })
                .await;

            // The reader's own message newer than the debounced last_message_id
            let dm_b = new_dm(&harness, &sender, &reader, Some(M1)).await;
            let own_b = message_in(&harness, &dm_b, &reader).await;
            assert_eq!(put_opened(&harness, &session.token, &dm_b, &own_b).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm_b).await, (Some(own_b.clone()), Some(own_b)));
        })
    }

    /// A third party, a group, a server channel and a bot are refused, and
    /// none of them stores anything.
    ///
    /// Controls: the ViewChannel check dropped; the DM-only check dropped;
    /// the bot check dropped.
    #[test]
    fn opened_outside_ones_own_dm_is_refused() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, owner_session, owner) = harness.new_user().await;
            let (_, _, member) = harness.new_user().await;
            let (_, third_session, third) = harness.new_user().await;

            let dm = new_dm(&harness, &owner, &member, Some(M3)).await;
            assert_eq!(put_opened(&harness, &third_session.token, &dm, M1).await, Status::Forbidden);
            assert_eq!(pointers(&harness, &third, &dm).await, (None, None));

            let group = new_group(&harness, &owner, &member).await;
            assert_eq!(put_opened(&harness, &owner_session.token, &group, M1).await, Status::BadRequest);
            assert_eq!(pointers(&harness, &owner, &group).await, (None, None));

            let (_, channels) = harness.new_server(&owner).await;
            let text = channels[0].id().to_string();
            assert_eq!(put_opened(&harness, &owner_session.token, &text, M1).await, Status::BadRequest);
            assert_eq!(pointers(&harness, &owner, &text).await, (None, None));

            // A bot in a DM, with its bot token
            let (bot, bot_user) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
                .await
                .expect("`Bot`");
            let bot_dm = new_dm(&harness, &bot_user, &member, Some(M3)).await;
            let response = harness
                .client
                .put(format!("/channels/{bot_dm}/opened/{M1}"))
                .header(Header::new("x-bot-token", bot.token.to_string()))
                .dispatch()
                .await;
            assert_eq!(response.status(), Status::BadRequest);
            drop(response);
            assert_eq!(pointers(&harness, &bot_user, &bot_dm).await, (None, None));
        })
    }

    /// Nothing is stored or published while the combined answer is off
    /// (audit A-m1), and the answer is still 204: either side's setting
    /// off, a block either way, a bot partner. The switched-off feature
    /// refuses with `FeatureDisabled`, a 400.
    ///
    /// Controls: the `partner_if_on` gate in `advance` dropped; the flag
    /// check in `put_opened` dropped.
    #[test]
    fn opened_writes_nothing_while_status_is_off() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;

            // The reader's own setting off
            let (_, _, sender) = harness.new_user().await;
            let (_, session, mut reader) = harness.new_user().await;
            let dm_reader_off = new_dm(&harness, &sender, &reader, Some(M3)).await;
            set_status(&harness.db, &mut reader, false).await;
            assert_eq!(put_opened(&harness, &session.token, &dm_reader_off, M1).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm_reader_off).await, (None, None));

            // The sender's setting off
            let (_, _, mut quiet) = harness.new_user().await;
            let (_, session_b, reader_b) = harness.new_user().await;
            let dm_sender_off = new_dm(&harness, &quiet, &reader_b, Some(M3)).await;
            set_status(&harness.db, &mut quiet, false).await;
            assert_eq!(put_opened(&harness, &session_b.token, &dm_sender_off, M1).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader_b, &dm_sender_off).await, (None, None));

            // A block, by either side
            let (_, _, mut blocker) = harness.new_user().await;
            let (_, session_c, mut reader_c) = harness.new_user().await;
            let dm_blocked = new_dm(&harness, &blocker, &reader_c, Some(M3)).await;
            blocker.block_user(&harness.db, &mut reader_c).await.expect("block");
            let reader_c = harness.db.fetch_user(&reader_c.id).await.expect("user");
            assert_eq!(put_opened(&harness, &session_c.token, &dm_blocked, M1).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader_c, &dm_blocked).await, (None, None));

            // A bot partner
            let (_, _, owner) = harness.new_user().await;
            let (_, bot_user) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
                .await
                .expect("`Bot`");
            let (_, session_d, reader_d) = harness.new_user().await;
            let dm_bot = new_dm(&harness, &bot_user, &reader_d, Some(M3)).await;
            assert_eq!(put_opened(&harness, &session_d.token, &dm_bot, M1).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader_d, &dm_bot).await, (None, None));

            // The kill switch off: refused as a 400 FeatureDisabled, nothing
            // stored
            let (_, _, sender_e) = harness.new_user().await;
            let (_, _, reader_e) = harness.new_user().await;
            let dm_flag = new_dm(&harness, &sender_e, &reader_e, Some(M3)).await;
            let channel = harness.db.fetch_channel(&dm_flag).await.expect("dm");
            let refused = super::put_opened(&harness.db, false, &reader_e, &channel, M1)
                .await
                .expect_err("refused");
            assert_eq!(
                serde_json::to_value(&refused.error_type).unwrap(),
                serde_json::json!({ "type": "FeatureDisabled", "feature": "message_status" })
            );
            let probe = harness.client.get("/");
            assert_eq!(
                rocket::response::Responder::respond_to(refused, probe.inner())
                    .expect("response")
                    .status(),
                Status::BadRequest
            );
            drop(probe);
            assert_eq!(pointers(&harness, &reader_e, &dm_flag).await, (None, None));

            flush(&mut harness, &sender.id).await;
            for (user, dm) in [
                (&sender, &dm_reader_off),
                (&quiet, &dm_sender_off),
                (&blocker, &dm_blocked),
                (&bot_user, &dm_bot),
                (&sender_e, &dm_flag),
            ] {
                harness.assert_no_buffered_event(&format!("{}!", user.id), |e| is_any_status_of(e, dm));
            }
        })
    }

    /// A stored message in `channel`, newer than every `M*` id
    async fn message_in(harness: &TestHarness, channel: &str, author: &User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .insert_raw_message(&Message {
                id: id.clone(),
                channel: channel.to_string(),
                author: author.id.clone(),
                content: Some("hello".to_string()),
                ..Default::default()
            })
            .await;
        id
    }
}
