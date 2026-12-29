use iso8601_timestamp::Timestamp;
use revolt_database::{
    seat_list_channel_server,
    util::{protected_access::barred_privileged, reference::Reference},
    ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState, Database, User,
    ValidatedTicket,
};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use ulid::Ulid;
use validator::Validate;

use rocket::{serde::json::Json, State};

use crate::routes::mls::require_protected_growth;

/// # Grant Channel Entitlement
///
/// Grant (or update) the entitlement that lets a server channel be
/// protected. Requires a privileged account, and a validated MFA ticket
/// unless the caller owns the channel's server and created it.
#[openapi(tag = "E2EE")]
#[put("/<target>/protected_entitlement", data = "<data>")]
pub async fn grant_entitlement(
    db: &State<Database>,
    user: User,
    validated_ticket: Option<ValidatedTicket>,
    target: Reference<'_>,
    data: Json<v0::DataGrantChannelEntitlement>,
) -> Result<Json<v0::ChannelEntitlement>> {
    // Staff only (design 7.2), checked before anything else is read: every
    // other caller gets this one answer whatever the target and the flags,
    // so the route says nothing about whether a channel exists, is visible
    // or is protected (decision 18). S1 has no non-admin grant.
    if !user.privileged {
        return Err(create_error!(NotPrivileged));
    }

    // A grant is growth (decision 5): refused with E2EE or the protected
    // channels flag off
    require_protected_growth().await?;

    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    let channel = target.as_channel(db).await?;
    let Some(server_id) = seat_list_channel_server(&channel) else {
        // Only a server TextChannel can be protected (2.1)
        return Err(create_error!(InvalidOperation));
    };

    // S1 amendment 2026-11 ("staff owner", O2): the in-app one-click grant
    // is a staff account's grant into a server it owns AND created, the
    // only servers where it can then protect and be seated
    // (`barred_privileged`), and needs no ticket. Every other grant (into
    // another owner's server, or a server the staff owner did not create)
    // is staff support work through the API and needs a validated MFA
    // ticket of the caller's own account, refused before anything is
    // written, so no free row is left behind for a protect that would be
    // refused anyway.
    let server = db.fetch_server(server_id).await?;
    if barred_privileged(&user, &server) && validated_ticket.is_none() {
        return Err(create_error!(InvalidCredentials));
    }

    // A Protected server is granted as a whole, never one channel at a time.
    // The driver asks again inside the write.
    if server.protected_mode {
        return Err(create_error!(InvalidOperation));
    }

    // An existing row keeps its id, server, source, state and `created_at`
    // and takes the new caps and `granted_by`: a Grace, Frozen or Deleted
    // row is not revived, so a client reads `state` from this answer
    // before it signs anything. A `Prot` or `Crowdfund` row is refused
    // with `InvalidOperation` inside the driver and left as it is (D4).
    // The driver re-checks the
    // `1..=100` range (`FailedValidation`) and refuses a `slot_cap` below
    // the seats in use (`SeatCapReached`) under the same lock or
    // transaction as the write, so a racing seat claim cannot slip between
    // the count and the cap.
    let now = Timestamp::now_utc();
    let stored = db
        .upsert_channel_entitlement(
            &ChannelEntitlement {
                id: Ulid::new().to_string(),
                channel_id: channel.id().to_string(),
                server_id: server_id.to_string(),
                source: ChannelEntitlementSource::AdminGrant,
                slot_cap: data.slot_cap,
                device_cap: data.device_cap,
                state: ChannelEntitlementState::Active,
                granted_by: user.id.clone(),
                created_at: now,
                server_scope: false,
            },
            now,
        )
        .await?;

    log::info!(
        "AUDIT protected_entitlement_grant: actor={} channel={} server={} entitlement={} slot_cap={} device_cap={:?}",
        user.id,
        stored.channel_id,
        stored.server_id,
        stored.id,
        stored.slot_cap,
        stored.device_cap
    );

    // Final audit 1 (S1 amendment 2026-12): a ticketless grant re-reads the
    // server after its write. A transfer that wrote the new owner before
    // this read may have deleted the old owner's unused grants before this
    // row existed; the row is deleted here instead, and the grant gets the
    // answer it would have got had the transfer come first.
    if validated_ticket.is_none() {
        undo_if_no_longer_creator(db, &user, server_id).await?;
    }

    Ok(Json(stored.into()))
}

/// The ticketless grant's re-check after its write (final audit 1): while
/// `user` still owns the server and created it, nothing happens; otherwise
/// `user`'s unused grants of the server are deleted
/// (`delete_unused_admin_grants`) and the grant is refused with
/// `InvalidCredentials`
async fn undo_if_no_longer_creator(db: &Database, user: &User, server_id: &str) -> Result<()> {
    let server = db.fetch_server(server_id).await?;
    if !barred_privileged(user, &server) {
        return Ok(());
    }

    let channels = db.delete_unused_admin_grants(server_id, &user.id).await?;
    log::info!(
        "AUDIT protected_entitlement_end: server={} granted_by={} channels={:?} cause=grant_after_owner_change",
        server_id,
        user.id,
        channels
    );
    Err(create_error!(InvalidCredentials))
}

#[cfg(test)]
mod test {
    use crate::util::test::{TestHarness, FIXTURE_SLOT_CAP};
    use revolt_database::{BotInformation, Channel, ChannelEntitlement, PartialUser};
    use revolt_database::{Server, Session, User};
    use revolt_models::v0;
    use rocket::http::{ContentType, Status};
    use serde_json::{json, Value};

    struct Caller {
        class: &'static str,
        session: Session,
        user: User,
    }

    struct World {
        harness: TestHarness,
        owner: Caller,
        member: Caller,
        staff: Caller,
        server: Server,
        /// An unprotected server TextChannel with no entitlement
        channel: Channel,
    }

    /// A server owned by a plain user, a plain member, and a privileged
    /// (staff) account that is not a member
    async fn world() -> World {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        let (_, member_session, member) = harness.new_user().await;
        harness.join_server(&server, &member).await;
        let (_, staff_session, staff) = harness.new_user().await;
        let staff = make_staff(&harness, &staff).await;

        World {
            harness,
            owner: Caller {
                class: "owner",
                session: owner_session,
                user: owner,
            },
            member: Caller {
                class: "member",
                session: member_session,
                user: member,
            },
            staff: Caller {
                class: "staff",
                session: staff_session,
                user: staff,
            },
            server,
            channel,
        }
    }

    async fn make_staff(harness: &TestHarness, user: &User) -> User {
        harness
            .db
            .update_user(
                &user.id,
                &PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("make staff");
        let staff = harness.db.fetch_user(&user.id).await.expect("the staff");
        assert!(staff.privileged);
        staff
    }

    /// A member of the world's server that is a bot
    async fn bot(world: &World) -> Caller {
        let (_, session, bot) = world.harness.new_user().await;
        world.harness.join_server(&world.server, &bot).await;
        world
            .harness
            .db
            .update_user(
                &bot.id,
                &PartialUser {
                    bot: Some(BotInformation {
                        owner: world.owner.user.id.clone(),
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("make the bot a bot");
        let bot = world.harness.db.fetch_user(&bot.id).await.expect("the bot");
        assert!(bot.bot.is_some());
        Caller {
            class: "bot",
            session,
            user: bot,
        }
    }

    async fn new_forum(world: &World) -> Channel {
        Channel::create_server_channel(
            &world.harness.db,
            &mut world.server.clone(),
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Forum,
                name: "Forum".to_string(),
                ..Default::default()
            },
            true,
        )
        .await
        .expect("a forum")
    }

    /// PUT as `session`, with a fresh validated MFA ticket of the
    /// session's own account (a grant outside a server the caller created
    /// needs one, S1 amendment 2026-11)
    async fn grant(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        body: Value,
    ) -> (Status, Value) {
        let ticket = revolt_database::MFATicket::new(session.user_id.clone(), true);
        ticket.save(&harness.db).await.expect("`MFATicket`");
        grant_with(harness, session, channel_id, body, Some(&ticket.token)).await
    }

    async fn grant_with(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        body: Value,
        ticket: Option<&str>,
    ) -> (Status, Value) {
        let mut request = harness
            .client
            .put(format!("/channels/{channel_id}/protected_entitlement"))
            .header(ContentType::JSON)
            .body(body.to_string());
        if let Some(ticket) = ticket {
            request = request.header(rocket::http::Header::new(
                "x-mfa-ticket",
                ticket.to_string(),
            ));
        }
        let response = TestHarness::with_session(session.clone(), request).await;
        let status = response.status();
        let body = response.into_json::<Value>().await.expect("a JSON body");
        (status, body)
    }

    async fn set_creator(harness: &TestHarness, server_id: &str, flag: bool) {
        harness
            .db
            .update_server(
                server_id,
                &revolt_database::PartialServer {
                    owner_is_creator: Some(flag),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the creator flag");
    }

    /// S1 amendment 2026-11 (O2, audit M3): only a staff owner of a server
    /// it created grants without an MFA ticket. Staff granting into another
    /// owner's server, and a staff owner of a server it did not create, get
    /// 401 `InvalidCredentials` and nothing is written. Controls: the
    /// ticket rule dropped (every ticketless arm lands); the rule keyed on
    /// ownership alone (the not-creator owner lands).
    #[test]
    fn only_a_creator_owner_grants_without_a_ticket() {
        crate::util::test::rt()
            .block_on(Box::pin(only_a_creator_owner_grants_without_a_ticket_case()))
    }

    async fn only_a_creator_owner_grants_without_a_ticket_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;

        let answer = grant_with(
            harness,
            &world.staff.session,
            world.channel.id(),
            json!({ "slot_cap": 100 }),
            None,
        )
        .await;
        assert_refused(
            &answer,
            Status::Unauthorized,
            "InvalidCredentials",
            "another owner's server, no ticket",
        );
        assert!(stored(harness, world.channel.id()).await.is_none());

        let (_, staff_session, staff) = harness.new_user().await;
        let staff = make_staff(harness, &staff).await;
        let (server, channel) = harness.new_protectable_channel(&staff).await;
        assert_eq!(server.owner_is_creator, Some(true));

        set_creator(harness, &server.id, false).await;
        let answer = grant_with(
            harness,
            &staff_session,
            channel.id(),
            json!({ "slot_cap": 100 }),
            None,
        )
        .await;
        assert_refused(
            &answer,
            Status::Unauthorized,
            "InvalidCredentials",
            "a staff owner of a server it did not create, no ticket",
        );
        assert!(stored(harness, channel.id()).await.is_none());

        set_creator(harness, &server.id, true).await;
        let answer = grant_with(
            harness,
            &staff_session,
            channel.id(),
            json!({ "slot_cap": 100 }),
            None,
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(answer.1["source"], "AdminGrant");
        assert_eq!(answer.1["state"], "Active");
        assert_eq!(answer.1["slot_cap"], 100);
        assert_eq!(answer.1["granted_by"], staff.id);
        assert_eq!(answer.1, stored_json(harness, channel.id()).await);
    }

    /// D4: a grant over a `Prot` or `Crowdfund` row is `InvalidOperation`
    /// and the row is left as it is (the drivers enforce it; this pins the
    /// route's answer). Control: the driver's source check dropped (the
    /// grant overwrites the caps).
    #[test]
    fn a_grant_over_a_paid_entitlement_is_refused() {
        crate::util::test::rt()
            .block_on(Box::pin(a_grant_over_a_paid_entitlement_is_refused_case()))
    }

    async fn a_grant_over_a_paid_entitlement_is_refused_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        for source in [
            revolt_database::ChannelEntitlementSource::Prot,
            revolt_database::ChannelEntitlementSource::Crowdfund,
        ] {
            let channel = harness.new_channel(&world.server).await;
            let now = iso8601_timestamp::Timestamp::now_utc();
            harness
                .db
                .upsert_channel_entitlement(
                    &ChannelEntitlement {
                        id: ulid::Ulid::new().to_string(),
                        channel_id: channel.id().to_string(),
                        server_id: world.server.id.clone(),
                        source,
                        slot_cap: 5,
                        device_cap: None,
                        state: revolt_database::ChannelEntitlementState::Active,
                        granted_by: "sys:tank".to_string(),
                        created_at: now,
                        server_scope: false,
                    },
                    now,
                )
                .await
                .expect("a paid entitlement");
            let before = stored_json(harness, channel.id()).await;

            let answer = grant(
                harness,
                &world.staff.session,
                channel.id(),
                json!({ "slot_cap": 100 }),
            )
            .await;
            assert_refused(&answer, Status::BadRequest, "InvalidOperation", "paid row");
            assert_eq!(stored_json(harness, channel.id()).await, before);
        }
    }

    /// A Protected server is granted as a whole: staff with a ticket get
    /// `InvalidOperation` for one of its channels and nothing is written,
    /// though the channel itself says nothing about its server. Everyone
    /// else is told only what any other channel tells them. Control: drop
    /// the `protected_mode` check here and the driver's read of the server
    /// row (either one alone still refuses).
    #[test]
    fn a_channel_of_a_protected_server_gets_no_grant() {
        crate::util::test::rt().block_on(Box::pin(
            a_channel_of_a_protected_server_gets_no_grant_case(),
        ))
    }

    async fn a_channel_of_a_protected_server_gets_no_grant_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        match &harness.db {
            revolt_database::Database::Reference(reference) => {
                reference
                    .servers
                    .lock()
                    .await
                    .get_mut(&world.server.id)
                    .expect("the server")
                    .protected_mode = true;
            }
            revolt_database::Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let written = mongo
                    .col::<Document>("servers")
                    .update_one(
                        doc! { "_id": &world.server.id },
                        doc! { "$set": { "protected_mode": true } },
                    )
                    .await
                    .expect("raw write");
                assert_eq!(written.matched_count, 1);
            }
        }

        let grant_body = || json!({ "slot_cap": 100 });
        let staff = &world.staff.session;
        let answer = grant(harness, staff, world.channel.id(), grant_body()).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", "staff");
        let answer = grant_with(harness, staff, world.channel.id(), grant_body(), None).await;
        assert_refused(
            &answer,
            Status::Unauthorized,
            "InvalidCredentials",
            "staff without a ticket",
        );
        let owner = &world.owner.session;
        let answer = grant(harness, owner, world.channel.id(), grant_body()).await;
        assert_refused(&answer, Status::Forbidden, "NotPrivileged", "the owner");
        assert!(stored(harness, world.channel.id()).await.is_none());
    }

    /// Audit M2: a re-grant keeps an existing row's state, so a Frozen row
    /// stays Frozen with the new caps, and the client must read `state`
    /// from the answer before it signs. Control: the driver reviving the
    /// row (`state: Active`).
    #[test]
    fn a_regrant_keeps_the_rows_state() {
        crate::util::test::rt().block_on(Box::pin(a_regrant_keeps_the_rows_state_case()))
    }

    async fn a_regrant_keeps_the_rows_state_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        let now = iso8601_timestamp::Timestamp::now_utc();
        harness
            .db
            .upsert_channel_entitlement(
                &ChannelEntitlement {
                    id: ulid::Ulid::new().to_string(),
                    channel_id: world.channel.id().to_string(),
                    server_id: world.server.id.clone(),
                    source: revolt_database::ChannelEntitlementSource::AdminGrant,
                    slot_cap: 5,
                    device_cap: None,
                    state: revolt_database::ChannelEntitlementState::Frozen,
                    granted_by: "admin".to_string(),
                    created_at: now,
                    server_scope: false,
                },
                now,
            )
            .await
            .expect("a frozen grant");

        let answer = grant(
            harness,
            &world.staff.session,
            world.channel.id(),
            json!({ "slot_cap": 100 }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(answer.1["state"], "Frozen");
        assert_eq!(answer.1["slot_cap"], 100);
    }

    async fn stored(harness: &TestHarness, channel_id: &str) -> Option<ChannelEntitlement> {
        harness
            .db
            .fetch_channel_entitlement(channel_id)
            .await
            .expect("fetch the entitlement")
    }

    /// The stored row as the route serializes it
    async fn stored_json(harness: &TestHarness, channel_id: &str) -> Value {
        let row = stored(harness, channel_id).await.expect("an entitlement");
        serde_json::to_value(v0::ChannelEntitlement::from(row)).expect("serialize")
    }

    fn assert_refused(answer: &(Status, Value), status: Status, error: &str, case: &str) {
        assert_eq!(answer.0, status, "{case}: {:?}", answer);
        assert_eq!(answer.1["type"], error, "{case}: {:?}", answer);
    }

    /// Every caller that is not privileged (the server owner, a member, a
    /// bot, an outsider) gets the same `NotPrivileged`, from this route, for
    /// every target (a missing channel, the visible unprotected channel, a
    /// protected channel, a forum) and every body (valid or out of range).
    /// Nothing is written. Run under each flag state: the answer does not
    /// change with the flags either
    async fn non_privileged_callers_are_refused_identically() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        let bot = bot(&world).await;
        let (_, outsider_session, outsider) = harness.new_user().await;
        let outsider = Caller {
            class: "outsider",
            session: outsider_session,
            user: outsider,
        };

        // The owner's own protected channel (seating the member), with its
        // Active entitlement
        let protected = harness
            .new_protected_channel(
                &world.owner.user,
                &world.owner.session,
                &[&world.member.user],
            )
            .await;
        let protected_entitlement = stored_json(harness, protected.channel.id()).await;
        let forum = new_forum(&world).await;
        let missing_id = ulid::Ulid::new().to_string();

        // The plain case first: a member's valid grant on a channel it can
        // see is refused and writes nothing
        let answer = grant(
            harness,
            &world.member.session,
            world.channel.id(),
            json!({ "slot_cap": 5 }),
        )
        .await;
        assert_refused(&answer, Status::Forbidden, "NotPrivileged", "member grant");
        assert!(stored(harness, world.channel.id()).await.is_none());

        for caller in [&world.owner, &world.member, &bot, &outsider] {
            assert!(!caller.user.privileged, "{}", caller.class);
            for body in [
                json!({ "slot_cap": 5 }),
                json!({ "slot_cap": 5, "device_cap": 0 }),
                json!({ "slot_cap": 0 }),
                json!({ "slot_cap": 101 }),
            ] {
                let missing = grant(harness, &caller.session, &missing_id, body.clone()).await;
                assert_refused(&missing, Status::Forbidden, "NotPrivileged", caller.class);
                assert!(
                    missing.1.get("location").is_none(),
                    "{}: the body must not carry the error location: {:?}",
                    caller.class,
                    missing
                );
                for (target, channel_id) in [
                    ("unprotected", world.channel.id()),
                    ("protected", protected.channel.id()),
                    ("forum", forum.id()),
                ] {
                    let answer = grant(harness, &caller.session, channel_id, body.clone()).await;
                    assert_eq!(answer, missing, "{} {} {}", caller.class, target, body);
                }
            }
        }

        assert!(stored(harness, world.channel.id()).await.is_none());
        assert!(stored(harness, forum.id()).await.is_none());
        assert_eq!(
            stored_json(harness, protected.channel.id()).await,
            protected_entitlement
        );
    }

    #[test]
    fn non_privileged_callers_are_refused_identically_with_every_flag_on() {
        crate::util::test::rt().block_on(Box::pin(non_privileged_callers_are_refused_identically()))
    }

    #[test]
    fn non_privileged_callers_are_refused_identically_with_growth_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            Box::pin(non_privileged_callers_are_refused_identically()).await
        })
    }

    #[test]
    fn non_privileged_callers_are_refused_identically_with_e2ee_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            Box::pin(non_privileged_callers_are_refused_identically()).await
        })
    }

    #[test]
    fn staff_grant_creates_then_updates_the_entitlement() {
        crate::util::test::rt().block_on(Box::pin(staff_grant_creates_then_updates_case()))
    }

    async fn staff_grant_creates_then_updates_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        let channel_id = world.channel.id();
        assert!(stored(harness, channel_id).await.is_none());

        // Created: an Active admin grant by this staff account, on the
        // channel's server, with the configured default device cap
        let created = grant(
            harness,
            &world.staff.session,
            channel_id,
            json!({ "slot_cap": 3 }),
        )
        .await;
        assert_eq!(created.0, Status::Ok, "{:?}", created);
        let value = &created.1;
        assert!(value["_id"].as_str().is_some_and(|id| !id.is_empty()));
        assert_eq!(value["channel_id"], channel_id);
        assert_eq!(value["server_id"], world.server.id);
        assert_eq!(value["source"], "AdminGrant");
        assert_eq!(value["slot_cap"], 3);
        assert!(value.get("device_cap").is_none(), "{}", value);
        assert_eq!(value["state"], "Active");
        assert_eq!(value["granted_by"], world.staff.user.id);
        assert!(value["created_at"].is_string());
        assert_eq!(*value, stored_json(harness, channel_id).await);

        // Updated by another staff account: the same row (id, server,
        // source, state, created_at) with the new caps and grantor
        let (_, other_session, other) = harness.new_user().await;
        let other = make_staff(harness, &other).await;
        let updated = grant(
            harness,
            &other_session,
            channel_id,
            json!({ "slot_cap": 100, "device_cap": 0 }),
        )
        .await;
        assert_eq!(updated.0, Status::Ok, "{:?}", updated);
        let mut expected = created.1.clone();
        expected["slot_cap"] = json!(100);
        expected["device_cap"] = json!(0);
        expected["granted_by"] = json!(other.id);
        assert_eq!(updated.1, expected);
        assert_eq!(updated.1, stored_json(harness, channel_id).await);

        // An absent device cap goes back to the configured default
        let reset = grant(
            harness,
            &world.staff.session,
            channel_id,
            json!({ "slot_cap": 1 }),
        )
        .await;
        assert_eq!(reset.0, Status::Ok, "{:?}", reset);
        let mut expected = created.1.clone();
        expected["slot_cap"] = json!(1);
        assert_eq!(reset.1, expected);
        assert_eq!(reset.1, stored_json(harness, channel_id).await);
    }

    #[test]
    fn staff_grant_refuses_a_slot_cap_outside_1_to_100() {
        crate::util::test::rt().block_on(Box::pin(staff_grant_refuses_a_slot_cap_case()))
    }

    async fn staff_grant_refuses_a_slot_cap_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        let channel_id = world.channel.id();

        for slot_cap in [0, 101, u64::from(u32::MAX)] {
            let answer = grant(
                harness,
                &world.staff.session,
                channel_id,
                json!({ "slot_cap": slot_cap }),
            )
            .await;
            assert_refused(
                &answer,
                Status::BadRequest,
                "FailedValidation",
                &format!("slot_cap {slot_cap}"),
            );
            assert!(stored(harness, channel_id).await.is_none());
        }

        // An existing entitlement is left as it was
        let created = grant(
            harness,
            &world.staff.session,
            channel_id,
            json!({ "slot_cap": 4 }),
        )
        .await;
        assert_eq!(created.0, Status::Ok, "{:?}", created);
        for slot_cap in [0, 101] {
            let answer = grant(
                harness,
                &world.staff.session,
                channel_id,
                json!({ "slot_cap": slot_cap, "device_cap": 2 }),
            )
            .await;
            assert_refused(
                &answer,
                Status::BadRequest,
                "FailedValidation",
                &format!("update to slot_cap {slot_cap}"),
            );
            assert_eq!(stored_json(harness, channel_id).await, created.1);
        }
    }

    #[test]
    fn staff_grant_refuses_a_slot_cap_below_the_seats_in_use() {
        crate::util::test::rt().block_on(Box::pin(staff_grant_refuses_below_seats_case()))
    }

    async fn staff_grant_refuses_below_seats_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;

        // Two seats in use: the owner and the member
        let protected = harness
            .new_protected_channel(
                &world.owner.user,
                &world.owner.session,
                &[&world.member.user],
            )
            .await;
        let channel_id = protected.channel.id();
        let before = stored_json(harness, channel_id).await;
        assert_eq!(before["slot_cap"], FIXTURE_SLOT_CAP);

        let answer = grant(
            harness,
            &world.staff.session,
            channel_id,
            json!({ "slot_cap": 1 }),
        )
        .await;
        assert_refused(&answer, Status::BadRequest, "SeatCapReached", "slot_cap 1");
        assert_eq!(answer.1["max"], 1);
        assert_eq!(stored_json(harness, channel_id).await, before);

        // Exactly the seats in use is allowed
        let answer = grant(
            harness,
            &world.staff.session,
            channel_id,
            json!({ "slot_cap": 2 }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(answer.1["_id"], before["_id"]);
        assert_eq!(answer.1["slot_cap"], 2);
        assert_eq!(answer.1, stored_json(harness, channel_id).await);
    }

    #[test]
    fn staff_grant_refuses_a_channel_that_is_not_a_server_text_channel() {
        crate::util::test::rt().block_on(Box::pin(staff_grant_refuses_other_channels_case()))
    }

    async fn staff_grant_refuses_other_channels_case() {
        let world = Box::pin(world()).await;
        let harness = &world.harness;

        let forum = new_forum(&world).await;
        let group = Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "Group".to_string(),
                users: std::iter::once(world.member.user.id.clone()).collect(),
                ..Default::default()
            },
            world.owner.user.id.clone(),
        )
        .await
        .expect("a group");
        let dm = Channel::create_dm(&harness.db, &world.owner.user, &world.member.user)
            .await
            .expect("a DM");

        for (class, channel) in [("forum", &forum), ("group", &group), ("dm", &dm)] {
            let answer = grant(
                harness,
                &world.staff.session,
                channel.id(),
                json!({ "slot_cap": 5 }),
            )
            .await;
            assert_refused(&answer, Status::BadRequest, "InvalidOperation", class);
            assert!(stored(harness, channel.id()).await.is_none(), "{}", class);
        }

        let missing_id = ulid::Ulid::new().to_string();
        let answer = grant(
            harness,
            &world.staff.session,
            &missing_id,
            json!({ "slot_cap": 5 }),
        )
        .await;
        assert_refused(&answer, Status::NotFound, "NotFound", "missing");
        assert!(stored(harness, &missing_id).await.is_none());
    }

    /// With the growth flag (or E2EE) off, a staff grant is refused before
    /// anything is written, a new grant and an update alike
    async fn staff_grant_is_refused_by_the_growth_gate(feature: &str) {
        let world = Box::pin(world()).await;
        let harness = &world.harness;
        let protected = harness
            .new_protected_channel(&world.owner.user, &world.owner.session, &[])
            .await;
        let before = stored_json(harness, protected.channel.id()).await;

        let answer = grant(
            harness,
            &world.staff.session,
            world.channel.id(),
            json!({ "slot_cap": 5 }),
        )
        .await;
        assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "new grant");
        assert_eq!(answer.1["feature"], feature);
        assert!(stored(harness, world.channel.id()).await.is_none());

        let answer = grant(
            harness,
            &world.staff.session,
            protected.channel.id(),
            json!({ "slot_cap": 20, "device_cap": 1 }),
        )
        .await;
        assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "update");
        assert_eq!(answer.1["feature"], feature);
        assert_eq!(stored_json(harness, protected.channel.id()).await, before);
    }

    #[test]
    fn staff_grant_is_refused_with_growth_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            Box::pin(staff_grant_is_refused_by_the_growth_gate(
                "protected_channels",
            ))
            .await
        })
    }

    /// Final audit 1 (S1 amendment 2026-12): the ticketless grant's
    /// re-check after its write. While the staff account still owns the
    /// server it created, its row stays; once the server has another owner
    /// (a transfer whose owner write came before the re-read), its unused
    /// grants there are deleted and the grant is refused with
    /// `InvalidCredentials`, the answer a transfer that lands first gives.
    /// Control: the delete dropped from `undo_if_no_longer_creator` (the row
    /// survives).
    #[test]
    fn a_grant_that_loses_the_race_with_a_transfer_is_undone() {
        crate::util::test::rt().block_on(Box::pin(
            a_grant_that_loses_the_race_with_a_transfer_is_undone_case(),
        ))
    }

    async fn a_grant_that_loses_the_race_with_a_transfer_is_undone_case() {
        let harness = TestHarness::new().await;
        let (_, _, staff) = harness.new_user().await;
        let staff = make_staff(&harness, &staff).await;
        let (server, channel) = harness.new_protectable_channel(&staff).await;
        assert_eq!(server.owner_is_creator, Some(true));
        let (_, _, heir) = harness.new_user().await;
        harness.join_server(&server, &heir).await;

        let now = iso8601_timestamp::Timestamp::now_utc();
        harness
            .db
            .upsert_channel_entitlement(
                &ChannelEntitlement {
                    id: ulid::Ulid::new().to_string(),
                    channel_id: channel.id().to_string(),
                    server_id: server.id.clone(),
                    source: revolt_database::ChannelEntitlementSource::AdminGrant,
                    slot_cap: FIXTURE_SLOT_CAP,
                    device_cap: None,
                    state: revolt_database::ChannelEntitlementState::Active,
                    granted_by: staff.id.clone(),
                    created_at: now,
                    server_scope: false,
                },
                now,
            )
            .await
            .expect("the staff owner's grant");

        super::undo_if_no_longer_creator(&harness.db, &staff, &server.id)
            .await
            .expect("the creator owner keeps its grant");
        assert!(harness
            .db
            .fetch_channel_entitlement(channel.id())
            .await
            .unwrap()
            .is_some());

        harness
            .db
            .update_server(
                &server.id,
                &revolt_database::PartialServer {
                    owner: Some(heir.id.clone()),
                    owner_is_creator: Some(false),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the transfer's owner write");
        let error = super::undo_if_no_longer_creator(&harness.db, &staff, &server.id)
            .await
            .expect_err("no longer the creator owner");
        assert!(
            matches!(
                error.error_type,
                revolt_result::ErrorType::InvalidCredentials
            ),
            "{error:?}"
        );
        assert!(harness
            .db
            .fetch_channel_entitlement(channel.id())
            .await
            .unwrap()
            .is_none());
    }

    /// Where the re-check sits in the route: after the upsert, for a
    /// ticketless grant only, its error returned. Controls: the call
    /// dropped, moved above the upsert, or run for every grant.
    #[test]
    fn the_route_rechecks_a_ticketless_grant_after_its_write() {
        const SOURCE: &str = include_str!("protected_entitlement_grant.rs");
        const RECHECK: &str = concat!(
            "if validated_ticket.is_none() { ",
            "undo_if_no_longer_creator(db, &user, server_id).await?; }"
        );
        let route = &SOURCE[SOURCE
            .find("pub async fn grant_entitlement(")
            .expect("the route")
            ..SOURCE
                .find("async fn undo_if_no_longer_creator(")
                .expect("the re-check")];
        let body = route
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            body.matches("undo_if_no_longer_creator(").count(),
            1,
            "{body}"
        );
        let recheck = body.find(RECHECK).unwrap_or_else(|| panic!("{body}"));
        let upsert = body
            .find(".upsert_channel_entitlement(")
            .expect("the upsert");
        assert!(upsert < recheck, "the re-check follows the write: {body}");
    }

    #[test]
    fn staff_grant_is_refused_with_e2ee_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            Box::pin(staff_grant_is_refused_by_the_growth_gate("e2ee")).await
        })
    }
}
