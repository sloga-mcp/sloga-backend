use revolt_database::{util::reference::Reference, Channel, Database, User};
use revolt_models::v0;
use revolt_result::Result;
use rocket::{serde::json::Json, State};

use crate::util::dm_status;

/// # Fetch Message Status
///
/// Whether message status is on in this 1:1 direct message (both people
/// have it on, neither is a bot, neither blocked the other) and, only while
/// it is on, how far the other person's apps received and opened it.
#[openapi(tag = "Messaging")]
#[get("/<target>/status")]
pub async fn status(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
) -> Result<Json<v0::ChannelStatus>> {
    let enabled = dm_status::feature_on().await;
    dm_status::require_feature(enabled)?;

    let channel = target.as_channel(db).await?;
    fetch_status(db, enabled, &user, &channel).await.map(Json)
}

/// The route's body, with the kill switch passed in so tests can turn it off
pub(crate) async fn fetch_status(
    db: &Database,
    enabled: bool,
    user: &User,
    channel: &Channel,
) -> Result<v0::ChannelStatus> {
    dm_status::require_feature(enabled)?;
    let partner = dm_status::authorize(db, user, channel).await?;
    dm_status::status(db, enabled, user, channel.id(), &partner).await
}

#[cfg(test)]
mod test {
    use revolt_database::Bot;
    use rocket::http::{Header, Status};

    use crate::util::dm_status::testing::*;
    use crate::util::test::TestHarness;

    /// Each person reads the OTHER person's pointers, never their own.
    ///
    /// Control: `status` reading the caller's row instead of the partner's.
    #[test]
    fn status_answers_the_other_persons_pointers() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, sender_session, sender) = harness.new_user().await;
            let (_, reader_session, reader) = harness.new_user().await;
            let dm = new_dm(&harness, &sender, &reader, Some(M3)).await;

            assert_eq!(put_delivered(&harness, &reader_session.token, &dm, M3).await, Status::NoContent);
            assert_eq!(put_opened(&harness, &reader_session.token, &dm, M2).await, Status::NoContent);

            let (status, body) = get_status(&harness, session(&sender_session.token), &dm).await;
            assert_eq!(status, Status::Ok);
            assert_eq!(body, json!({ "enabled": true, "delivered_to": M3, "opened_to": M2 }));

            let (status, body) = get_status(&harness, session(&reader_session.token), &dm).await;
            assert_eq!(status, Status::Ok);
            assert_eq!(body, json!({ "enabled": true }), "the sender stored nothing");
        })
    }

    /// While the combined answer is off the route says so and leaves the
    /// pointers out, even when some are stored.
    ///
    /// Control: the pointers sent whatever the answer.
    #[test]
    fn status_off_carries_no_pointers() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, sender_session, mut sender) = harness.new_user().await;
            let (_, reader_session, mut reader) = harness.new_user().await;
            let dm = new_dm(&harness, &sender, &reader, Some(M3)).await;
            assert_eq!(put_delivered(&harness, &reader_session.token, &dm, M3).await, Status::NoContent);
            assert_eq!(pointers(&harness, &reader, &dm).await, (some(M3), None));

            // The reader turns it off: the sender sees it off
            set_status(&harness.db, &mut reader, false).await;
            let (status, body) = get_status(&harness, session(&sender_session.token), &dm).await;
            assert_eq!(status, Status::Ok);
            assert_eq!(body, json!({ "enabled": false }));

            // Back on for the reader, a block by the sender: off both ways
            set_status(&harness.db, &mut reader, true).await;
            let (status, body) = get_status(&harness, session(&sender_session.token), &dm).await;
            assert_eq!((status, body["enabled"].clone()), (Status::Ok, json!(true)));
            sender.block_user(&harness.db, &mut reader).await.expect("block");
            for token in [&sender_session.token, &reader_session.token] {
                let (status, body) = get_status(&harness, session(token), &dm).await;
                assert_eq!(status, Status::Ok);
                assert_eq!(body, json!({ "enabled": false }));
            }
        })
    }

    /// A third party, a group, a server channel and a bot are refused, and
    /// the switched-off feature answers FeatureDisabled.
    ///
    /// Controls: the ViewChannel check, the DM-only check, the bot check and
    /// the flag check dropped in turn.
    #[test]
    fn status_outside_ones_own_dm_is_refused() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, owner_session, owner) = harness.new_user().await;
            let (_, _, member) = harness.new_user().await;
            let (_, third_session, _) = harness.new_user().await;

            let dm = new_dm(&harness, &owner, &member, Some(M3)).await;
            let (status, _) = get_status(&harness, session(&third_session.token), &dm).await;
            assert_eq!(status, Status::Forbidden);

            let group = new_group(&harness, &owner, &member).await;
            let (status, _) = get_status(&harness, session(&owner_session.token), &group).await;
            assert_eq!(status, Status::BadRequest);

            let (_, channels) = harness.new_server(&owner).await;
            let (status, _) =
                get_status(&harness, session(&owner_session.token), channels[0].id()).await;
            assert_eq!(status, Status::BadRequest);

            let (bot, bot_user) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
                .await
                .expect("`Bot`");
            let bot_dm = new_dm(&harness, &bot_user, &member, Some(M3)).await;
            let (status, body) = get_status(
                &harness,
                Header::new("x-bot-token", bot.token.to_string()),
                &bot_dm,
            )
            .await;
            assert_eq!(status, Status::BadRequest);
            assert_eq!(body["type"], json!("IsBot"));

            let channel = harness.db.fetch_channel(&dm).await.expect("dm");
            let refused = super::fetch_status(&harness.db, false, &owner, &channel).await;
            assert_eq!(
                serde_json::to_value(refused.expect_err("refused").error_type).unwrap(),
                json!({ "type": "FeatureDisabled", "feature": "message_status" })
            );
        })
    }
}
