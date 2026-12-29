use iso8601_timestamp::Timestamp;
use revolt_config::ProtectedServerSize;
use revolt_database::{
    events::client::EventV1, util::protected_access::barred_privileged, Database, ServerProtection,
    User,
};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

use super::protected_state::{has_seat, server_as_member, top_level};
use crate::routes::channels::protected_seat_validation::require_protected_server_growth;

/// # Grant Protected Server
///
/// Give a Protected server its seats, or change how many it has, to one of
/// the sizes on offer. The first grant also fixes how many devices each
/// person may use; a size with another number of devices is refused later.
/// Never below the seats in use.
///
/// Staff only, for a server they own and created. A missing server and one
/// the caller is not in get the same 404; an ordinary server is refused.
#[openapi(tag = "E2EE")]
#[put("/<target>/protected_entitlement", data = "<data>")]
pub async fn put_grant(
    db: &State<Database>,
    user: User,
    target: String,
    data: Json<v0::DataGrantServerEntitlement>,
) -> Result<Json<v0::ResponseProtectedServerState>> {
    let (server, _) = server_as_member(db, &user, &target).await?;
    if !server.protected_mode {
        return Err(create_error!(InvalidOperation));
    }
    if user.id != server.owner {
        return Err(create_error!(NotOwner));
    }
    if !user.privileged || barred_privileged(&user, &server) {
        return Err(create_error!(NotPrivileged));
    }
    require_protected_server_growth().await?;

    let sizes = revolt_config::config()
        .await
        .features
        .protected_channels
        .server_sizes;
    let stored = db.fetch_server_protection(&server.id).await?;
    let devices = devices_of(&sizes, stored.as_ref(), data.seats)?;

    // The kind of server, its state, its devices per person and the seats in
    // use are decided again in the write: of two first grants at the same
    // moment, one with other devices is refused
    let row = db
        .upsert_server_grant(
            &server.id,
            data.seats,
            devices,
            &user.id,
            Timestamp::now_utc(),
        )
        .await?;
    log::info!(
        "AUDIT protected_server_grant: actor={} server={} slot_cap={} device_cap={}",
        user.id,
        row.id,
        row.slot_cap,
        row.device_cap
    );

    // Also when nothing changed: the same request sent again makes up for an
    // event that was lost
    EventV1::ServerProtectionChanged {
        server_id: server.id.clone(),
    }
    .p(server.id.clone())
    .await;

    let self_seated = has_seat(db, &user, &server).await?;
    Ok(Json(top_level(db, &server, self_seated).await?))
}

/// Devices per person for `seats` seats: those of the size on offer, which
/// must be the ones the server was first granted with. The size a server
/// already has stays good for it when it is no longer on offer.
fn devices_of(
    sizes: &[ProtectedServerSize],
    stored: Option<&ServerProtection>,
    seats: u32,
) -> Result<u32> {
    let granted = stored.filter(|row| row.device_cap > 0);
    if let Some(row) = granted.filter(|row| row.slot_cap == seats) {
        return Ok(row.device_cap);
    }

    let offered = sizes
        .iter()
        .find(|size| size.seats == seats)
        .ok_or_else(|| invalid("this number of seats is not on offer"))?
        .devices;
    if granted.is_some_and(|row| row.device_cap != offered) {
        return Err(invalid(
            "this size has another number of devices per person",
        ));
    }
    Ok(offered)
}

fn invalid(error: &str) -> revolt_result::Error {
    create_error!(FailedValidation {
        error: error.to_string()
    })
}

#[cfg(test)]
mod tests {
    //! Run under nextest (one process per test): the tests that send requests
    //! overwrite the config. On whichever driver `TEST_DB` names.

    use iso8601_timestamp::Timestamp;
    use revolt_config::ProtectedServerSize;
    use revolt_database::{
        events::client::EventV1, ChannelEntitlementSource, Database, PartialServer,
        ServerProtection, ServerProtectionState, ServerSlot,
    };
    use revolt_result::ErrorType;
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};

    use super::devices_of;
    use crate::routes::servers::protected_state::fixture::{
        assert_refused, store_server, switches_on, world, Lists, World,
    };
    use crate::util::test::rt;

    fn row(slot_cap: u32, device_cap: u32) -> ServerProtection {
        ServerProtection {
            id: "01SERVER".to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            tank_id: None,
            slot_cap,
            device_cap,
            state: ServerProtectionState::Active,
            granted_by: "01STAFF".to_string(),
            txn_serial: 0,
            created_at: Timestamp::UNIX_EPOCH,
            ending_from: None,
            ending_is_final: false,
            ending_since: None,
            termination: None,
            messages_delete_after: None,
            messages_deleted_at: None,
        }
    }

    /// Which sizes are taken and with how many devices.
    ///
    /// Controls: the comparison with the granted devices dropped (25 seats
    /// are taken by a server with 3 devices); the early return dropped (a
    /// server can't keep a size that is no longer on offer).
    #[test]
    fn a_size_must_be_on_offer_and_keep_the_devices() {
        let sizes =
            [(10, 3), (25, 4)].map(|(seats, devices)| ProtectedServerSize { seats, devices });
        let ungranted = row(0, 0);
        for stored in [None, Some(&ungranted)] {
            assert_eq!(devices_of(&sizes, stored, 10).ok(), Some(3));
            assert_eq!(devices_of(&sizes, stored, 25).ok(), Some(4));
            assert!(devices_of(&sizes, stored, 11).is_err());
            assert!(devices_of(&sizes, stored, 0).is_err());
        }

        let granted = row(10, 3);
        assert_eq!(devices_of(&sizes, Some(&granted), 10).ok(), Some(3));
        assert!(devices_of(&sizes, Some(&granted), 25).is_err());
        assert_eq!(devices_of(&sizes[1..], Some(&granted), 10).ok(), Some(3));

        let same = row(10, 4);
        assert_eq!(devices_of(&sizes, Some(&same), 25).ok(), Some(4));
    }

    async fn grant(world: &World, server_id: &str, seats: u32) -> (Status, Value) {
        let path = format!("/servers/{}/protected_entitlement", server_id);
        let body = json!({ "seats": seats });
        world.ask(&world.owner, Method::Put, &path, &body).await
    }

    /// A first grant, a larger one, back again, and never below the seats in
    /// use. The answer is the server's state without its channels, and
    /// everyone in the server is told that something changed.
    ///
    /// Controls: the event dropped; `slot_cap` of the request ignored; the
    /// driver's count of the seats in use dropped (the last grant is taken).
    #[test]
    fn a_grant_is_stored_and_never_below_the_seats_in_use() {
        rt().block_on(Box::pin(
            a_grant_is_stored_and_never_below_the_seats_in_use_case(),
        ))
    }

    async fn a_grant_is_stored_and_never_below_the_seats_in_use_case() {
        switches_on(|_| {}).await;
        let mut world = world(Lists::Second).await;
        let (server, _) = store_server(&world.harness, &world.owner.user).await;

        let answer = grant(&world, &server.id, 10).await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(
            answer.1,
            json!({
                "server_id": server.id,
                "mode": "protected",
                "state": "active",
                "slot_cap": 10,
                "slots_used": 0,
                "device_cap": 4,
                "self_seated": false,
                "owner_staff": true,
            })
        );
        world
            .harness
            .wait_for_event(&server.id, |event| {
                matches!(
                    event,
                    EventV1::ServerProtectionChanged { server_id } if *server_id == server.id
                )
            })
            .await;

        assert_eq!(grant(&world, &server.id, 25).await.1["slot_cap"], 25);
        assert_eq!(grant(&world, &server.id, 10).await.1["slot_cap"], 10);
        assert_eq!(grant(&world, &server.id, 25).await.1["slot_cap"], 25);

        for n in 0..11 {
            let mut slot = ServerSlot::new(&server.id, &format!("01USER{}", n));
            slot.channels = vec!["01CHANNEL".to_string()];
            match world.db() {
                Database::Reference(reference) => {
                    reference
                        .server_slots
                        .lock()
                        .await
                        .insert(slot.id.clone(), slot);
                }
                Database::MongoDb(mongo) => {
                    mongo
                        .col::<ServerSlot>("server_slots")
                        .insert_one(&slot)
                        .await
                        .expect("the slot");
                }
            }
        }
        let answer = grant(&world, &server.id, 10).await;
        assert_refused(&answer, "SeatCapReached", "eleven seats in use");
        let stored = world
            .db()
            .fetch_server_protection(&server.id)
            .await
            .expect("read")
            .expect("the grant");
        assert_eq!((stored.slot_cap, stored.device_cap), (25, 4));
    }

    /// What the owner is refused: a size that is not on offer, one with
    /// other devices, a server that is over, and, for staff who own a server
    /// somebody else created or an owner who isn't staff, everything.
    ///
    /// Controls: `devices_of` answering the offered devices without looking
    /// at the grant; each half of the staff check dropped.
    #[test]
    fn a_grant_is_refused() {
        rt().block_on(Box::pin(a_grant_is_refused_case()))
    }

    async fn a_grant_is_refused_case() {
        let sizes =
            [(10, 4), (25, 3)].map(|(seats, devices)| ProtectedServerSize { seats, devices });
        switches_on(|settings| {
            settings.features.protected_channels.server_sizes = sizes.to_vec();
        })
        .await;
        // Its server has 10 seats and 4 devices
        let world = world(Lists::Second).await;
        let answer = grant(&world, &world.server.id, 25).await;
        assert_refused(&answer, "FailedValidation", "other devices");
        let answer = grant(&world, &world.server.id, 11).await;
        assert_refused(&answer, "FailedValidation", "not on offer");
        let answer = grant(&world, &world.server.id, 10).await;
        assert_eq!(answer.1["device_cap"], 4, "its own size: {:?}", answer);

        let (over, _) = store_server(&world.harness, &world.owner.user).await;
        world
            .db()
            .terminate_server_protection(&over.id, "staff", "abuse", Timestamp::now_utc())
            .await
            .expect("ended");
        let answer = grant(&world, &over.id, 10).await;
        assert_refused(&answer, "InvalidOperation", "a server that was ended");

        let (theirs, _) = store_server(&world.harness, &world.owner.user).await;
        world
            .db()
            .update_server(
                &theirs.id,
                &PartialServer {
                    owner_is_creator: Some(false),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("not the creator");
        let answer = grant(&world, &theirs.id, 10).await;
        assert_refused(&answer, "NotPrivileged", "created by somebody else");

        let (plain, _) = store_server(&world.harness, &world.member.user).await;
        let path = format!("/servers/{}/protected_entitlement", plain.id);
        let body = json!({ "seats": 10 });
        let answer = world.ask(&world.member, Method::Put, &path, &body).await;
        assert_refused(&answer, "NotPrivileged", "an owner who isn't staff");
        for id in [&theirs.id, &plain.id] {
            let stored = world.db().fetch_server_protection(id).await.expect("read");
            assert!(stored.is_none(), "{:?}", stored);
        }
    }

    /// With the switch off nothing is granted, also not more seats to a
    /// server that has some.
    ///
    /// Control: `require_protected_server_growth` dropped.
    #[test]
    fn a_grant_needs_the_switch() {
        rt().block_on(Box::pin(a_grant_needs_the_switch_case()))
    }

    async fn a_grant_needs_the_switch_case() {
        switches_on(|settings| settings.features.protected_channels.servers = false).await;
        let world = world(Lists::Second).await;
        let answer = grant(&world, &world.server.id, 10).await;
        assert_refused(&answer, "FeatureDisabled", "a granted server");
        let (server, _) = store_server(&world.harness, &world.owner.user).await;
        let answer = grant(&world, &server.id, 10).await;
        assert_refused(&answer, "FeatureDisabled", "a new server");
        let stored = world.db().fetch_server_protection(&server.id).await;
        assert!(stored.expect("read").is_none());
    }

    /// Two first grants at the same moment, of sizes with different devices:
    /// one is stored whole and the other is refused, never the seats of one
    /// with the devices of the other. Each of them wins some rounds: in turn
    /// they start together and one well before the other. The same devices
    /// twice are no conflict.
    ///
    /// Control: the comparison of the devices dropped from
    /// `plan_server_grant` (the second grant is taken and changes the
    /// seats).
    #[test]
    fn two_first_grants_at_once_are_not_mixed() {
        rt().block_on(Box::pin(two_first_grants_at_once_are_not_mixed_case()))
    }

    async fn two_first_grants_at_once_are_not_mixed_case() {
        use rocket::tokio::{self, time::sleep};
        use std::time::Duration;

        let world = world(Lists::First).await;
        let sizes = [(10, 4), (25, 3)];
        let mut won = [0, 0];
        for round in 0..9 {
            let (server, _) = store_server(&world.harness, &world.owner.user).await;
            let grants: Vec<_> = sizes
                .iter()
                .enumerate()
                .map(|(which, &(seats, devices))| {
                    let (db, id) = (world.db().clone(), server.id.clone());
                    let late = round % 3 == which + 1;
                    tokio::spawn(async move {
                        sleep(Duration::from_millis(if late { 60 } else { 0 })).await;
                        db.upsert_server_grant(&id, seats, devices, "staff", Timestamp::now_utc())
                            .await
                    })
                })
                .collect();
            let mut taken = Vec::new();
            for (which, grant) in grants.into_iter().enumerate() {
                match grant.await.expect("the grant's task") {
                    Ok(_) => taken.push(which),
                    Err(error) => assert!(
                        matches!(error.error_type, ErrorType::InvalidOperation),
                        "{:?}",
                        error
                    ),
                }
            }
            assert_eq!(taken.len(), 1, "round {}: {:?}", round, taken);
            won[taken[0]] += 1;

            let stored = world.db().fetch_server_protection(&server.id).await;
            let stored = stored.expect("read").expect("the grant");
            assert_eq!((stored.slot_cap, stored.device_cap), sizes[taken[0]]);
            let (_, devices) = sizes[taken[0]];
            let more = world
                .db()
                .upsert_server_grant(&server.id, 20, devices, "staff", Timestamp::now_utc())
                .await
                .expect("the same devices");
            assert_eq!((more.slot_cap, more.device_cap), (20, devices));
        }
        assert!(won.iter().all(|won| *won > 0), "{:?}", won);
    }
}
