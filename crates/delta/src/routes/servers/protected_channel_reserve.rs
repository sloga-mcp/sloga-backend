use iso8601_timestamp::Timestamp;
use revolt_database::{
    util::{protected_access::barred_privileged, reference::Reference},
    Database, Server, User,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::{serde::json::Json, State};

use crate::routes::channels::protected_seat_validation::require_protected_server_growth;

/// # Reserve Protected Channel
///
/// Reserve the id of a protected channel the owner of a Protected server is
/// about to create. The first seat list of the channel names this id and is
/// signed before the channel exists. A reservation lapses after 15 minutes,
/// and a server holds at most five at a time.
///
/// The server owner only. A missing server and one the caller is not in get
/// the same 404.
#[openapi(tag = "E2EE")]
#[post("/<target>/protected_channels/reserve")]
pub async fn reserve_channel(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
) -> Result<Json<v0::ResponseChannelReservation>> {
    let server = owned_protected_server(db, &user, target.id).await?;
    require_protected_server_growth().await?;
    // Such an owner can't be seated, so no list could be signed for it
    if barred_privileged(&user, &server) {
        return Err(create_error!(InvalidOperation));
    }

    // The owner, the grant and the number held are checked again there
    let held = db
        .reserve_channel(&server.id, &user.id, Timestamp::now_utc())
        .await?;
    Ok(Json(v0::ResponseChannelReservation {
        channel_id: held.id,
        expires_at: held.expires_at,
    }))
}

/// The Protected server `server_id`, for its owner. A missing server and one
/// the caller is not a member of are the same 404, staff included; a member
/// who does not own it is `NotOwner`; an ordinary server is
/// `InvalidOperation`. The owner is told by id: a staff account passes every
/// permission check.
pub(super) async fn owned_protected_server(
    db: &Database,
    user: &User,
    server_id: &str,
) -> Result<Server> {
    let server = found(db.fetch_server(server_id).await)?;
    let member = match &server {
        Some(server) => found(db.fetch_member(&server.id, &user.id).await)?,
        None => None,
    };
    let (Some(server), Some(_)) = (server, member) else {
        return Err(no_server());
    };

    if server.owner != user.id {
        return Err(create_error!(NotOwner));
    }
    if !server.protected_mode {
        return Err(create_error!(InvalidOperation));
    }
    Ok(server)
}

/// `None` for a row that is not there; a failed read stays an error
fn found<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(row) => Ok(Some(row)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The one answer for a missing server and one the caller is not in: one
/// source site, so the body's `location` never tells them apart
fn no_server() -> Error {
    create_error!(NotFound)
}

/// A Protected server for the tests of the two channel routes, stored
/// directly and without its voice channel
#[cfg(test)]
pub(super) mod fixture {
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        Database, PartialServer, PartialUser, SeatListPreHistory, Server, ServerProtectionState,
        Session, User,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::{json, Value};

    use crate::routes::channels::protected_seat_validation::v2_fixtures::{
        authority, V2List, SALT,
    };
    use crate::util::test::{TestE2EEDevice, TestHarness, OWNER_DEVICE_SEED};

    pub(crate) const DEVICE_CAP: u32 = 4;
    pub(crate) const SEATS: u32 = 10;

    /// Every switch a Protected server needs, and then `edit`. Before the
    /// harness, once per process.
    pub(crate) async fn switches(edit: impl FnOnce(&mut revolt_config::Settings)) {
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee_enabled = true;
            settings.features.media_e2ee_enabled = true;
            let protected = &mut settings.features.protected_channels;
            protected.enabled = true;
            protected.formats_v2 = true;
            protected.history_setting = true;
            protected.servers = true;
            edit(settings);
        })
        .await;
    }

    /// Make the server ordinary or Protected; no driver method does
    pub(crate) async fn set_protected(db: &Database, server_id: &str, protected: bool) {
        match db {
            Database::Reference(reference) => {
                reference
                    .servers
                    .lock()
                    .await
                    .get_mut(server_id)
                    .expect("the server")
                    .protected_mode = protected;
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let written = mongo
                    .col::<Document>("servers")
                    .update_one(
                        doc! { "_id": server_id },
                        doc! { "$set": { "protected_mode": protected } },
                    )
                    .await
                    .expect("the raw write");
                assert_eq!(written.matched_count, 1);
            }
        }
    }

    /// A Protected server without channels: its owner with a device, a
    /// member, and a stranger
    pub(crate) struct Protected {
        pub(crate) harness: TestHarness,
        pub(crate) server: Server,
        pub(crate) owner: User,
        pub(crate) owner_session: Session,
        pub(crate) owner_device: TestE2EEDevice,
        pub(crate) member: User,
        pub(crate) member_session: Session,
        pub(crate) stranger: User,
        pub(crate) stranger_session: Session,
    }

    /// [`Protected`] with a grant of `SEATS` seats
    pub(crate) async fn protected() -> Protected {
        let world = protected_without_grant().await;
        world.grant().await;
        world
    }

    pub(crate) async fn protected_without_grant() -> Protected {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, stranger_session, stranger) = harness.new_user().await;
        let server = Server {
            id: ulid::Ulid::new().to_string(),
            channels: vec![],
            categories: None,
            // Theirs name a channel of the other server
            system_messages: None,
            protected_mode: true,
            ..harness.new_server(&owner).await.0
        };
        harness.db.insert_server(&server).await.expect("`Server`");
        for user in [&owner, &member] {
            harness.join_server(&server, user).await;
        }
        let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(server.protected_mode && server.channels.is_empty());
        let owner_device = harness
            .new_e2ee_device(&owner, &owner_session.id, OWNER_DEVICE_SEED)
            .await;

        Protected {
            harness,
            server,
            owner,
            owner_session,
            owner_device,
            member,
            member_session,
            stranger,
            stranger_session,
        }
    }

    impl Protected {
        pub(crate) fn db(&self) -> &Database {
            &self.harness.db
        }

        pub(crate) async fn grant(&self) {
            let row = self
                .db()
                .upsert_server_grant(
                    &self.server.id,
                    SEATS,
                    DEVICE_CAP,
                    "staff",
                    Timestamp::now_utc(),
                )
                .await
                .expect("the grant");
            assert_eq!(row.state, ServerProtectionState::Active);
        }

        pub(crate) async fn set_state(
            &self,
            from: ServerProtectionState,
            to: ServerProtectionState,
        ) {
            assert!(self
                .db()
                .set_server_protection_state(&self.server.id, from, to, Timestamp::now_utc())
                .await
                .expect("the state"));
        }

        /// Whether the owner made the server, as an owner change clears it
        pub(crate) async fn set_owner_is_creator(&self, flag: bool) {
            self.db()
                .update_server(
                    &self.server.id,
                    &PartialServer {
                        owner_is_creator: Some(flag),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the server");
        }

        pub(crate) async fn make_staff(&self, user: &User) {
            self.db()
                .update_user(
                    &user.id,
                    &PartialUser {
                        privileged: Some(true),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the staff flag");
        }

        /// `POST /servers/{server_id}/{path}` as `session`
        pub(crate) async fn post(
            &self,
            session: &Session,
            server_id: &str,
            path: &str,
            body: &Value,
        ) -> (Status, Value) {
            let response = self
                .harness
                .client
                .post(format!("/servers/{server_id}/{path}"))
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", session.token.clone()))
                .body(body.to_string())
                .dispatch()
                .await;
            let status = response.status();
            let body = response
                .into_string()
                .await
                .and_then(|body| serde_json::from_str(&body).ok())
                .unwrap_or(Value::Null);
            (status, body)
        }

        pub(crate) async fn reserve_as(
            &self,
            session: &Session,
            server_id: &str,
        ) -> (Status, Value) {
            self.post(
                session,
                server_id,
                "protected_channels/reserve",
                &Value::Null,
            )
            .await
        }

        pub(crate) async fn reserve(&self) -> (Status, Value) {
            self.reserve_as(&self.owner_session, &self.server.id).await
        }

        /// A reserved channel id, straight from the store
        pub(crate) async fn reserved(&self) -> String {
            self.db()
                .reserve_channel(&self.server.id, &self.owner.id, Timestamp::now_utc())
                .await
                .expect("a reservation")
                .id
        }

        /// The owner device's first list of `channel_id`, seating the owner
        /// and `more`
        pub(crate) fn first_list(&self, channel_id: &str, more: &[&User]) -> v0::DataSeatList {
            self.first_list_with(channel_id, more, DEVICE_CAP, None, SeatListPreHistory::Kept)
        }

        pub(crate) fn first_list_with(
            &self,
            channel_id: &str,
            more: &[&User],
            device_cap: u32,
            boundary: Option<&str>,
            pre_history: SeatListPreHistory,
        ) -> v0::DataSeatList {
            let device = &self.owner_device;
            let first = authority(
                channel_id,
                &self.owner.id,
                &device.device_id,
                &[(device.device_id.as_str(), &device.signing_key)],
                None,
                &device.signing_key,
            );
            let mut seats = vec![self.owner.id.as_str()];
            seats.extend(more.iter().map(|user| user.id.as_str()));
            V2List {
                channel_id,
                version: 1,
                signer_user_id: &self.owner.id,
                signer_device_id: &device.device_id,
                key: &device.signing_key,
                seats: &seats,
                salt: SALT,
                authority: &first,
            }
            .signed_with(device_cap, boundary, pre_history)
        }

        /// The body that creates `channel_id` with `list`
        pub(crate) fn request(&self, channel_id: &str, list: &v0::DataSeatList) -> Value {
            json!({
                "channel_id": channel_id,
                "name": "plans",
                "protect": { "seat_list": list },
            })
        }
    }

    #[track_caller]
    pub(crate) fn assert_error(answer: &(Status, Value), error: &str, case: &str) {
        assert_ne!(answer.0, Status::Ok, "{}: {}", case, answer.1);
        assert_eq!(answer.1["type"], error, "{}: {}", case, answer.1);
    }
}

#[cfg(test)]
mod tests {
    //! Run under nextest (one process per test): every test overwrites the
    //! config. On whichever driver `TEST_DB` names.

    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{Database, ServerProtectionState};
    use rocket::http::Status;

    use super::fixture::{
        assert_error, protected, protected_without_grant, set_protected, switches,
    };
    use crate::util::test::rt;

    const MISSING: &str = "01MISSINGSERVER00000000000";

    async fn reservations(db: &Database, server_id: &str) -> usize {
        match db {
            Database::Reference(reference) => reference
                .channel_reservations
                .lock()
                .await
                .values()
                .filter(|held| held.server_id == server_id)
                .count(),
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                mongo
                    .col::<Document>("channel_reservations")
                    .count_documents(doc! { "server_id": server_id })
                    .await
                    .expect("a count") as usize
            }
        }
    }

    /// The owner gets an id for a quarter of an hour; the sixth at a time is
    /// refused. Controls: answer the server's id; drop the driver's count.
    #[test]
    fn the_owner_reserves_five_ids_at_a_time() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            let mut ids = std::collections::BTreeSet::new();
            for case in 0..5 {
                let before = Timestamp::now_utc();
                let answer = world.reserve().await;
                assert_eq!(answer.0, Status::Ok, "{case}: {}", answer.1);
                let expires: Timestamp = serde_json::from_value(answer.1["expires_at"].clone())
                    .expect("a point in time");
                assert!(expires > before + Duration::minutes(14));
                assert!(expires < before + Duration::minutes(16));
                ids.insert(answer.1["channel_id"].as_str().expect("an id").to_string());
            }
            assert_eq!(ids.len(), 5);
            assert_eq!(reservations(world.db(), &world.server.id).await, 5);

            assert_error(&world.reserve().await, "InvalidOperation", "the sixth");
            assert_eq!(reservations(world.db(), &world.server.id).await, 5);
        }))
    }

    /// A stranger, a staff account that is no member and a missing server
    /// all get one 404, `location` included; a member and a staff member are
    /// not the owner. None of them learns that the server is ordinary, or
    /// that nothing was granted. Controls: answer `NotFound` from the server
    /// read itself; check the owner through the permissions (the staff member
    /// gets an id); check the kind first.
    #[test]
    fn only_the_owner_reserves_and_a_stranger_learns_nothing() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            let server_id = world.server.id.as_str();
            let stranger = &world.stranger_session;
            let member = &world.member_session;

            for protected in [true, false] {
                set_protected(world.db(), server_id, protected).await;
                let missing = world.reserve_as(stranger, MISSING).await;
                assert_eq!(missing.0, Status::NotFound);
                assert_error(&missing, "NotFound", "a missing server");
                assert_eq!(world.reserve_as(stranger, server_id).await, missing);
                assert_error(
                    &world.reserve_as(member, server_id).await,
                    "NotOwner",
                    "a member",
                );
            }
            set_protected(world.db(), server_id, true).await;

            let missing = world.reserve_as(stranger, MISSING).await;
            world.make_staff(&world.stranger).await;
            assert_eq!(world.reserve_as(stranger, server_id).await, missing);
            world.make_staff(&world.member).await;
            assert_error(
                &world.reserve_as(member, server_id).await,
                "NotOwner",
                "a staff member",
            );
            assert_eq!(reservations(world.db(), server_id).await, 0);
        }))
    }

    /// The kind of server is told before the switch. Control: ask for the
    /// switch first.
    #[test]
    fn an_ordinary_server_is_refused_before_the_switch() {
        rt().block_on(Box::pin(async {
            switches(|settings| settings.features.protected_channels.servers = false).await;
            let world = protected().await;
            assert_error(&world.reserve().await, "FeatureDisabled", "a Protected one");
            set_protected(world.db(), &world.server.id, false).await;
            assert_error(
                &world.reserve().await,
                "InvalidOperation",
                "an ordinary one",
            );
            assert_eq!(reservations(world.db(), &world.server.id).await, 0);
        }))
    }

    /// Without an active grant nothing is reserved. Control: drop the state
    /// check of the driver.
    #[test]
    fn a_server_without_an_active_grant_reserves_nothing() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected_without_grant().await;
            assert_error(&world.reserve().await, "InvalidOperation", "never granted");

            world.grant().await;
            assert_eq!(world.reserve().await.0, Status::Ok);
            world
                .set_state(ServerProtectionState::Active, ServerProtectionState::Grace)
                .await;
            assert_error(&world.reserve().await, "InvalidOperation", "in grace");
            assert_eq!(reservations(world.db(), &world.server.id).await, 1);
        }))
    }

    /// A staff account reserves only in a server it created. Control: drop
    /// `barred_privileged`.
    #[test]
    fn a_staff_owner_reserves_only_in_a_server_it_created() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            world.make_staff(&world.owner).await;
            assert_eq!(world.server.owner_is_creator, Some(true));
            assert_eq!(world.reserve().await.0, Status::Ok);

            world.set_owner_is_creator(false).await;
            assert_error(&world.reserve().await, "InvalidOperation", "a later owner");
        }))
    }
}
