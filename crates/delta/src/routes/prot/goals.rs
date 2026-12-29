use revolt_database::{now_ms, Database, User};
use revolt_models::v0;
use revolt_payments::engine;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

use super::{read_rules, refuse_bots, validate, write_rules};

/// # Create Upgrade Goal
///
/// The server owner opens a goal to move the channel's tank to a bigger
/// slot tier. The server prices it from the tank's balance and the cost
/// table; members pledge towards it and the tier moves once it is funded.
#[openapi(tag = "Prot")]
#[post("/channels/<channel_id>/goals", data = "<data>")]
pub async fn create_prot_upgrade_goal(
    db: &State<Database>,
    user: User,
    channel_id: &str,
    data: Json<v0::DataProtUpgradeGoal>,
) -> Result<Json<v0::ProtGoalView>> {
    refuse_bots(&user)?;
    let rules = write_rules().await?;
    let data = data.into_inner();
    validate(&data)?;

    // Visibility, self-serve, the owner, the tier and the price: engine
    Ok(Json(
        engine::tank::create_prot_upgrade_goal(db, &user, channel_id, data, &rules, now_ms())
            .await?,
    ))
}

/// # Fetch Server Launch Goals
///
/// The server's open launch goals: what they would buy, how far they are
/// funded, their contributors (hidden ones as Anonymous) and the caller's
/// own pledges. Members who can see the server; readable while Prot is
/// switched off.
#[openapi(tag = "Prot")]
#[get("/servers/<server_id>/goals")]
pub async fn fetch_prot_server_goals(
    db: &State<Database>,
    user: User,
    server_id: &str,
) -> Result<Json<Vec<v0::ProtGoalView>>> {
    refuse_bots(&user)?;
    let rules = read_rules().await?;

    Ok(Json(
        engine::tank::fetch_prot_server_goals(db, &user, server_id, &rules, now_ms()).await?,
    ))
}

/// # Create Launch Goal
///
/// The server owner opens a goal to fund a new Protected channel for a
/// number of slots and days. The server prices it from the cost table. One
/// open launch goal per server; the same `nonce` answers with the goal it
/// created.
#[openapi(tag = "Prot")]
#[post("/servers/<server_id>/goals", data = "<data>")]
pub async fn create_prot_launch_goal(
    db: &State<Database>,
    user: User,
    server_id: &str,
    data: Json<v0::DataProtLaunchGoal>,
) -> Result<Json<v0::ProtGoalView>> {
    refuse_bots(&user)?;
    let rules = write_rules().await?;
    let data = data.into_inner();
    validate(&data)?;

    // Visibility, self-serve, the owner, slots, days and the price: engine
    Ok(Json(
        engine::tank::create_prot_launch_goal(db, &user, server_id, data, &rules, now_ms()).await?,
    ))
}

/// # Fetch Goal
///
/// One launch or upgrade goal, for anyone who can see its channel (or, for
/// a launch goal not launched yet, its server). Readable while Prot is
/// switched off.
#[openapi(tag = "Prot")]
#[get("/goals/<goal_id>")]
pub async fn fetch_prot_goal(
    db: &State<Database>,
    user: User,
    goal_id: &str,
) -> Result<Json<v0::ProtGoalView>> {
    refuse_bots(&user)?;
    let rules = read_rules().await?;

    Ok(Json(
        engine::tank::fetch_prot_goal(db, &user, goal_id, &rules, now_ms()).await?,
    ))
}

/// # Pledge to Goal
///
/// Hold Prot from the caller's wallet for a goal. A pledge never reserves a
/// seat. It is capped at what the goal still needs; it can be withdrawn
/// until shortly before the deadline and goes back in full if the goal does
/// not happen. The `nonce` makes a retry safe.
#[openapi(tag = "Prot")]
#[post("/goals/<goal_id>/pledges", data = "<data>")]
pub async fn pledge_prot(
    db: &State<Database>,
    user: User,
    goal_id: &str,
    data: Json<v0::DataProtContribute>,
) -> Result<Json<v0::ProtPledgeResponse>> {
    refuse_bots(&user)?;
    let rules = write_rules().await?;
    let data = data.into_inner();
    validate(&data)?;

    // Visibility, D6 eligibility, the goal's state and deadline, the amount
    // and the purchase hold: engine
    Ok(Json(
        engine::tank::pledge_prot(db, &user, goal_id, data, &rules, now_ms()).await?,
    ))
}

/// # Withdraw Pledge
///
/// The pledger takes a held pledge back into their wallet, while the goal
/// is still funding and before the withdraw cutoff. Another user's pledge,
/// and a pledge of another goal, are `NotFound`.
#[openapi(tag = "Prot")]
#[delete("/goals/<goal_id>/pledges/<pledge_id>")]
pub async fn withdraw_prot_pledge(
    db: &State<Database>,
    user: User,
    goal_id: &str,
    pledge_id: &str,
) -> Result<Json<v0::ProtPledgeView>> {
    refuse_bots(&user)?;
    let rules = write_rules().await?;

    Ok(Json(
        engine::tank::withdraw_prot_pledge(db, &user, goal_id, pledge_id, &rules, now_ms()).await?,
    ))
}

/// # Cancel Goal
///
/// The server owner cancels an open goal. Every held pledge goes back to
/// its pledger.
#[openapi(tag = "Prot")]
#[post("/goals/<goal_id>/cancel")]
pub async fn cancel_prot_goal(
    db: &State<Database>,
    user: User,
    goal_id: &str,
) -> Result<Json<v0::ProtGoalView>> {
    refuse_bots(&user)?;
    let rules = write_rules().await?;

    Ok(Json(
        engine::tank::cancel_prot_goal(db, &user, goal_id, &rules, now_ms()).await?,
    ))
}

/// # Launch Goal
///
/// The server owner puts a funded launch goal onto an unprotected text
/// channel of the same server. The channel may already have messages while
/// the server's history setting is on, as for a direct protect. The channel
/// gets its tank; the pledges move into it once the owner's device protects
/// the channel. A channel with threads is refused: it could never be
/// protected.
#[openapi(tag = "Prot")]
#[post("/goals/<goal_id>/launch", data = "<data>")]
pub async fn launch_prot_goal(
    db: &State<Database>,
    user: User,
    goal_id: &str,
    data: Json<v0::DataProtGoalLaunch>,
) -> Result<Json<v0::ProtGoalView>> {
    refuse_bots(&user)?;
    let rules = write_rules().await?;
    // A launch the owner's device could not protect would only time out. And
    // without `formats_v2` it would protect with the old group ids, which
    // anyone can compute from the channel id (R24).
    let flags = revolt_config::config().await.features.protected_channels;
    if !flags.enabled || !flags.formats_v2 {
        return Err(create_error!(ProtDisabled));
    }
    let data = data.into_inner();
    validate(&data)?;

    // Visibility, self-serve, the owner, the goal's state and the channel
    // (an unprotected text channel of the goal's server): engine
    Ok(Json(
        engine::tank::launch_prot_goal(db, &user, goal_id, data, &rules, now_ms()).await?,
    ))
}

#[cfg(test)]
mod tests {
    use revolt_database::prot_tank_account;
    use revolt_models::v0::{self, PROT_SEAT_NOTICE};
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::super::tests::{
        balance, call, db_pledge, goal, launch_flags, new_launch_goal, ok_json, refused, tank,
        wallet, Caller, World, FUNDS, TARGET,
    };

    fn goal_view(body: Value) -> v0::ProtGoalView {
        serde_json::from_value(body).expect("`ProtGoalView`")
    }

    /// A launch goal end to end through the routes: only the owner creates
    /// it, priced by the server (forged price fields are not read) within
    /// the configured days; the same nonce is a retry and a second open goal
    /// is refused. Members list it, pledge (capped at the target, the notice
    /// on every answer), read it and withdraw their own pledge only. The
    /// owner launches it only onto an unprotected text channel of the same
    /// server (one with history too: see
    /// `a_launch_takes_a_text_channel_with_history`) and can cancel it
    /// again, which returns every pledge.
    #[test]
    fn launch_goal_through_the_routes() {
        crate::util::test::rt().block_on(launch_goal_through_the_routes_case())
    }

    async fn launch_goal_through_the_routes_case() {
        launch_flags(true, false).await;
        let w = World::new().await;
        let h = &w.harness;
        let goals = w.server_path("goals");
        let nonce = Ulid::new().to_string();
        let create = json!({
            "slots": 10,
            "days": 30,
            "nonce": nonce,
            // Forged: never read
            "target_prot": 1,
            "daily_cost": 1
        });

        let response = call(h, &w.member, Method::Post, &goals, Some(create.clone())).await;
        refused(response, Status::Forbidden, "NotOwner").await;
        for (slots, days) in [(30, 30), (10, 29), (10, 366)] {
            let body = json!({ "slots": slots, "days": days, "nonce": Ulid::new().to_string() });
            let response = call(h, &w.owner, Method::Post, &goals, Some(body)).await;
            refused(response, Status::BadRequest, "FailedValidation").await;
        }

        let created = goal_view(
            ok_json(call(h, &w.owner, Method::Post, &goals, Some(create.clone())).await).await,
        );
        assert_eq!(created.kind, v0::ProtGoalKind::Launch);
        assert_eq!(created.server_id, w.server.id);
        assert_eq!(created.state, v0::ProtGoalState::Funding);
        assert_eq!(created.slots, 10);
        assert_eq!(created.days, Some(30));
        assert_eq!(created.daily_cost, 40);
        assert_eq!(created.target_prot, TARGET);
        assert_eq!(created.pledged_total, 0);
        assert_eq!(created.channel_id, None);
        assert_eq!(created.notice, PROT_SEAT_NOTICE);

        // A retry answers with the same goal; another goal is refused while
        // this one is open (one open launch goal per server)
        let retried =
            goal_view(ok_json(call(h, &w.owner, Method::Post, &goals, Some(create)).await).await);
        assert_eq!(retried.id, created.id);
        let other = json!({ "slots": 25, "days": 30, "nonce": Ulid::new().to_string() });
        let response = call(h, &w.owner, Method::Post, &goals, Some(other)).await;
        refused(response, Status::Conflict, "ProtGoalClosed").await;

        let listed = ok_json(call(h, &w.member, Method::Get, &goals, None).await).await;
        let listed: Vec<v0::ProtGoalView> =
            serde_json::from_value(listed).expect("`Vec<ProtGoalView>`");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        // A pledge
        let pledges = format!("/prot/goals/{}/pledges", created.id);
        let body = json!({ "amount": 100, "nonce": Ulid::new().to_string() });
        let pledged = ok_json(call(h, &w.member, Method::Post, &pledges, Some(body)).await).await;
        let pledged: v0::ProtPledgeResponse =
            serde_json::from_value(pledged).expect("`ProtPledgeResponse`");
        assert!(!pledged.already_applied);
        assert_eq!(pledged.pledge.amount, 100);
        assert_eq!(pledged.pledge.state, v0::ProtPledgeState::Held);
        assert_eq!(pledged.goal.pledged_total, 100);
        assert_eq!(pledged.balance, FUNDS - 100);
        assert_eq!(pledged.notice, PROT_SEAT_NOTICE);
        assert_eq!(pledged.goal.notice, PROT_SEAT_NOTICE);

        let path = format!("/prot/goals/{}", created.id);
        let read = goal_view(ok_json(call(h, &w.member, Method::Get, &path, None).await).await);
        assert_eq!(read.your_pledges.len(), 1);
        assert_eq!(read.your_pledges[0].id, pledged.pledge.id);
        assert_eq!(read.contributors.len(), 1);
        assert!(read.contributors[0].you);
        assert_eq!(read.contributors[0].amount, 100);

        // Only the pledger withdraws a pledge
        let withdraw = format!("/prot/goals/{}/pledges/{}", created.id, pledged.pledge.id);
        let response = call(h, &w.backer, Method::Delete, &withdraw, None).await;
        refused(response, Status::NotFound, "NotFound").await;
        assert_eq!(wallet(h, &w.member.user.id).await, FUNDS - 100);
        let withdrawn = ok_json(call(h, &w.member, Method::Delete, &withdraw, None).await).await;
        let withdrawn: v0::ProtPledgeView =
            serde_json::from_value(withdrawn).expect("`ProtPledgeView`");
        assert_eq!(withdrawn.state, v0::ProtPledgeState::Withdrawn);
        assert_eq!(wallet(h, &w.member.user.id).await, FUNDS);
        assert_eq!(goal(h, &created.id).await.pledged_total, 0);

        // More than the goal needs is capped at the target and funds it
        let body = json!({ "amount": TARGET + 300, "nonce": Ulid::new().to_string() });
        let funded = ok_json(call(h, &w.member, Method::Post, &pledges, Some(body)).await).await;
        let funded: v0::ProtPledgeResponse =
            serde_json::from_value(funded).expect("`ProtPledgeResponse`");
        assert_eq!(funded.pledge.amount, TARGET);
        assert_eq!(funded.goal.state, v0::ProtGoalState::Funded);
        assert_eq!(wallet(h, &w.member.user.id).await, FUNDS - TARGET);

        // Launch: not by a member, not onto another server's channel, not
        // onto a protected channel
        let launch = format!("/prot/goals/{}/launch", created.id);
        let body = json!({ "channel_id": w.empty.id() });
        let response = call(h, &w.member, Method::Post, &launch, Some(body)).await;
        refused(response, Status::Forbidden, "NotOwner").await;
        let elsewhere = Caller::new(h).await;
        let (_, foreign) = h.new_protectable_channel(&elsewhere.user).await;
        let body = json!({ "channel_id": foreign.id() });
        let response = call(h, &w.owner, Method::Post, &launch, Some(body)).await;
        refused(response, Status::NotFound, "NotFound").await;
        let body = json!({ "channel_id": w.channel.id() });
        let response = call(h, &w.owner, Method::Post, &launch, Some(body)).await;
        refused(response, Status::BadRequest, "InvalidOperation").await;
        assert_eq!(goal(h, &created.id).await.state, v0::ProtGoalState::Funded);
        assert!(h
            .db
            .fetch_prot_tank_by_channel(foreign.id())
            .await
            .expect("tank read")
            .is_none());

        let body = json!({ "channel_id": w.empty.id() });
        let launched =
            goal_view(ok_json(call(h, &w.owner, Method::Post, &launch, Some(body)).await).await);
        assert_eq!(launched.state, v0::ProtGoalState::Launching);
        assert_eq!(launched.channel_id.as_deref(), Some(w.empty.id()));
        let new_tank =
            h.db.fetch_prot_tank_by_channel(w.empty.id())
                .await
                .expect("tank read")
                .expect("the Launching tank");
        assert_eq!(new_tank.stage, v0::ProtTankStage::Launching);

        // Cancelled before the protect landed: the launch is abandoned and
        // every pledge goes back
        let cancel = format!("/prot/goals/{}/cancel", created.id);
        let response = call(h, &w.member, Method::Post, &cancel, None).await;
        refused(response, Status::Forbidden, "NotOwner").await;
        let cancelled =
            goal_view(ok_json(call(h, &w.owner, Method::Post, &cancel, None).await).await);
        assert_eq!(cancelled.state, v0::ProtGoalState::Cancelled);
        assert_eq!(wallet(h, &w.member.user.id).await, FUNDS);
        assert!(h
            .db
            .fetch_prot_tank_by_channel(w.empty.id())
            .await
            .expect("tank read")
            .is_none());
        let path = format!("/prot/channels/{}/tank", w.empty.id());
        let response = call(h, &w.member, Method::Get, &path, None).await;
        refused(response, Status::NotFound, "NotFound").await;
    }

    /// With `formats_v2` off nothing launches: the channel would be protected
    /// with the old, guessable group ids (R24). The owner's POST launch of a
    /// funded goal onto an empty channel answers `ProtDisabled`, the goal
    /// stays Funded and the channel gets no tank. Control: the check removed
    /// from the route (the launch answers 200).
    #[test]
    fn a_launch_needs_formats_v2() {
        crate::util::test::rt().block_on(async {
            launch_flags(false, false).await;
            let w = World::new().await;
            let h = &w.harness;
            let created = new_launch_goal(h, &w.server, &w.owner.user, 10).await;
            db_pledge(h, &w.member.user.id, &created.id, TARGET).await;
            let launch = format!("/prot/goals/{}/launch", created.id);
            let body = json!({ "channel_id": w.empty.id() });
            let response = call(h, &w.owner, Method::Post, &launch, Some(body)).await;
            refused(response, Status::BadRequest, "ProtDisabled").await;
            assert_eq!(goal(h, &created.id).await.state, v0::ProtGoalState::Funded);
            assert!(h
                .db
                .fetch_prot_tank_by_channel(w.empty.id())
                .await
                .expect("tank read")
                .is_none());
        })
    }

    /// A server text channel of `w` with one message, posted by the owner
    /// through the send route; a launch goal of the server funded in full
    /// (Funded). The channel, the message's id and the goal's id.
    async fn busy_channel_and_funded_goal(w: &World) -> (revolt_database::Channel, String, String) {
        let h = &w.harness;
        let channel = h.new_channel(&w.server).await;
        let messages = format!("/channels/{}/messages", channel.id());
        let body = json!({ "content": "Before the launch" });
        let sent = ok_json(call(h, &w.owner, Method::Post, &messages, Some(body)).await).await;
        let message_id = sent["_id"].as_str().expect("the message id").to_string();

        let created = new_launch_goal(h, &w.server, &w.owner.user, 10).await;
        db_pledge(h, &w.member.user.id, &created.id, TARGET).await;
        assert_eq!(goal(h, &created.id).await.state, v0::ProtGoalState::Funded);
        (channel, message_id, created.id)
    }

    /// Owner decision 2026-11-26: with `history_setting` on, the owner's
    /// launch takes a text channel that already has history (S5b 8.6
    /// refused it); the boundary and the keep/delete choice belong to the
    /// later protect (7.2 "S4"). A message is posted through the send route,
    /// then a funded launch goal is POSTed onto that channel: the goal and
    /// its new tank are Launching and the message is still stored. Control:
    /// restore the launch's empty-channel rule in both drivers
    /// (`launch_prot_goal` refuses a channel with a stored message): the
    /// launch answers 400 `InvalidOperation`.
    #[test]
    fn a_launch_takes_a_text_channel_with_history() {
        crate::util::test::rt()
            .block_on(async { a_launch_takes_a_text_channel_with_history_case().await })
    }

    async fn a_launch_takes_a_text_channel_with_history_case() {
        launch_flags(true, true).await;
        let w = World::new().await;
        let h = &w.harness;
        let (channel, message_id, goal_id) = busy_channel_and_funded_goal(&w).await;
        let channel_id = channel.id();

        let launch = format!("/prot/goals/{goal_id}/launch");
        let body = json!({ "channel_id": channel_id });
        let launched =
            goal_view(ok_json(call(h, &w.owner, Method::Post, &launch, Some(body)).await).await);
        assert_eq!(launched.state, v0::ProtGoalState::Launching);
        assert_eq!(launched.channel_id.as_deref(), Some(channel_id));
        let new_tank =
            h.db.fetch_prot_tank_by_channel(channel_id)
                .await
                .expect("tank read")
                .expect("the Launching tank");
        assert_eq!(new_tank.stage, v0::ProtTankStage::Launching);

        let kept = h.db.fetch_message(&message_id).await.expect("the message");
        assert_eq!(kept.channel, channel_id);
        assert!(!h
            .db
            .fetch_channel(channel_id)
            .await
            .expect("the channel")
            .is_protected());
    }

    /// With `history_setting` off (the default, set explicitly here) a
    /// launch keeps S1's empty-channel rule, as a direct protect does: the
    /// owner's POST launch onto a text channel with a message answers 400
    /// `InvalidOperation`, the goal stays Funded and the channel gets no
    /// tank and no entitlement. Control: launch ignores history_setting:
    /// this goes red.
    #[test]
    fn with_history_setting_off_a_launch_refuses_a_channel_with_history() {
        crate::util::test::rt().block_on(async { with_history_setting_off_case().await })
    }

    async fn with_history_setting_off_case() {
        launch_flags(true, false).await;
        let w = World::new().await;
        let h = &w.harness;
        let (channel, message_id, goal_id) = busy_channel_and_funded_goal(&w).await;
        let channel_id = channel.id();

        let launch = format!("/prot/goals/{goal_id}/launch");
        let body = json!({ "channel_id": channel_id });
        let response = call(h, &w.owner, Method::Post, &launch, Some(body)).await;
        refused(response, Status::BadRequest, "InvalidOperation").await;

        assert_eq!(goal(h, &goal_id).await.state, v0::ProtGoalState::Funded);
        assert!(h
            .db
            .fetch_prot_tank_by_channel(channel_id)
            .await
            .expect("tank read")
            .is_none());
        assert!(h
            .db
            .fetch_channel_entitlement(channel_id)
            .await
            .expect("entitlement read")
            .is_none());
        let kept = h.db.fetch_message(&message_id).await.expect("the message");
        assert_eq!(kept.channel, channel_id);
    }

    /// An upgrade goal: only the owner opens it, priced by the server from
    /// the tank's balance ((90 - 40) x 30 days = 1,500); the tank view lists
    /// it; the tier is locked while it is open; members pledge; the owner
    /// cancels it and the pledges go back with the tier unchanged.
    #[test]
    fn upgrade_goal_through_the_routes() {
        crate::util::test::rt().block_on(upgrade_goal_through_the_routes_case())
    }

    async fn upgrade_goal_through_the_routes_case() {
        let w = World::new().await;
        let h = &w.harness;
        let path = w.tank_path("goals");
        let create = json!({ "slots": 25, "nonce": Ulid::new().to_string(), "target_prot": 1 });

        let response = call(h, &w.member, Method::Post, &path, Some(create.clone())).await;
        refused(response, Status::Forbidden, "NotOwner").await;
        let body = json!({ "slots": 10, "nonce": Ulid::new().to_string() });
        let response = call(h, &w.owner, Method::Post, &path, Some(body)).await;
        refused(response, Status::BadRequest, "InvalidOperation").await;

        let created =
            goal_view(ok_json(call(h, &w.owner, Method::Post, &path, Some(create)).await).await);
        assert_eq!(created.kind, v0::ProtGoalKind::Upgrade);
        assert_eq!(created.channel_id.as_deref(), Some(w.channel.id()));
        assert_eq!(created.tank_id.as_deref(), Some(w.tank.id.as_str()));
        assert_eq!(created.slots, 25);
        assert_eq!(created.days, None);
        assert_eq!(created.daily_cost, 90);
        assert_eq!(created.target_prot, 1_500);
        assert_eq!(created.state, v0::ProtGoalState::Funding);
        assert_eq!(created.notice, PROT_SEAT_NOTICE);

        let view = ok_json(call(h, &w.member, Method::Get, &w.tank_path("tank"), None).await).await;
        let view: v0::ProtTankView = serde_json::from_value(view).expect("`ProtTankView`");
        assert_eq!(view.goals.len(), 1);
        assert_eq!(view.goals[0].id, created.id);

        // The tier cannot move under an open upgrade goal
        let body = json!({ "slots": 50, "nonce": Ulid::new().to_string() });
        let response = call(h, &w.owner, Method::Put, &w.tank_path("tier"), Some(body)).await;
        refused(response, Status::BadRequest, "InvalidOperation").await;
        assert_eq!(tank(h, &w.tank.id).await.slot_tier, 10);

        let pledges = format!("/prot/goals/{}/pledges", created.id);
        let body = json!({ "amount": 100, "nonce": Ulid::new().to_string() });
        let pledged = ok_json(call(h, &w.member, Method::Post, &pledges, Some(body)).await).await;
        let pledged: v0::ProtPledgeResponse =
            serde_json::from_value(pledged).expect("`ProtPledgeResponse`");
        assert_eq!(pledged.goal.pledged_total, 100);
        assert_eq!(pledged.notice, PROT_SEAT_NOTICE);
        assert_eq!(wallet(h, &w.member.user.id).await, FUNDS - 100);

        let cancel = format!("/prot/goals/{}/cancel", created.id);
        let response = call(h, &w.member, Method::Post, &cancel, None).await;
        refused(response, Status::Forbidden, "NotOwner").await;
        let cancelled =
            goal_view(ok_json(call(h, &w.owner, Method::Post, &cancel, None).await).await);
        assert_eq!(cancelled.state, v0::ProtGoalState::Cancelled);
        assert_eq!(wallet(h, &w.member.user.id).await, FUNDS);
        let after = tank(h, &w.tank.id).await;
        assert_eq!(after.slot_tier, 10);
        assert_eq!(after.daily_cost, 40);
        assert_eq!(balance(h, &prot_tank_account(&w.tank.id)).await, TARGET);
    }

    /// Make the server Protected or ordinary; no driver method does
    async fn set_protected(w: &World, protected: bool) {
        use revolt_database::{mongodb::bson::doc, Database, Server};

        match &w.harness.db {
            Database::Reference(reference) => {
                reference
                    .servers
                    .lock()
                    .await
                    .get_mut(&w.server.id)
                    .expect("the server")
                    .protected_mode = protected;
            }
            Database::MongoDb(mongo) => {
                let written = mongo
                    .col::<Server>("servers")
                    .update_one(
                        doc! { "_id": &w.server.id },
                        doc! { "$set": { "protected_mode": protected } },
                    )
                    .await
                    .expect("the raw write");
                assert_eq!(written.matched_count, 1);
            }
        }
    }

    /// A Protected server is paid for as a whole: none of its channels gets
    /// a bigger tank or a launch, and it gets no launch goal. The same
    /// requests go through once the server is an ordinary one, so nothing
    /// else refused them. A pledge there is refused too, which the engine's
    /// own test holds.
    ///
    /// Control: `refuse_protected_server` dropped from
    /// `create_prot_upgrade_goal` or `launch_prot_goal` of the engine. For
    /// the new launch goal the open one would answer `ProtGoalClosed`.
    #[test]
    fn a_protected_server_takes_no_goal_for_one_channel() {
        crate::util::test::rt().block_on(Box::pin(
            a_protected_server_takes_no_goal_for_one_channel_case(),
        ))
    }

    async fn a_protected_server_takes_no_goal_for_one_channel_case() {
        launch_flags(true, false).await;
        let w = World::new().await;
        let h = &w.harness;
        let created = new_launch_goal(h, &w.server, &w.owner.user, 10).await;
        db_pledge(h, &w.member.user.id, &created.id, TARGET).await;
        let nonce = || Ulid::new().to_string();
        let upgrade = format!("/prot/channels/{}/goals", w.channel.id());
        let bigger = json!({ "slots": 25, "nonce": nonce() });
        let launch = format!("/prot/goals/{}/launch", created.id);
        let onto = json!({ "channel_id": w.empty.id() });
        let another = json!({ "slots": 10, "days": 30, "nonce": nonce() });

        set_protected(&w, true).await;
        for (path, body) in [
            (&upgrade, &bigger),
            (&launch, &onto),
            (&w.server_path("goals"), &another),
        ] {
            let response = call(h, &w.owner, Method::Post, path, Some(body.clone())).await;
            refused(response, Status::BadRequest, "InvalidOperation").await;
        }
        assert_eq!(goal(h, &created.id).await.state, v0::ProtGoalState::Funded);

        set_protected(&w, false).await;
        for (path, body) in [(&upgrade, &bigger), (&launch, &onto)] {
            ok_json(call(h, &w.owner, Method::Post, path, Some(body.clone())).await).await;
        }
    }
}
