use std::collections::HashMap;

use iso8601_timestamp::Timestamp;
use revolt_database::{
    events::client::EventV1,
    is_genesis_reprotect, mirrored_entitlement, seat_list_channel_server,
    util::{
        audit_reason::AuditLogReason, protected_access::barred_privileged, reference::Reference,
    },
    AuditLogAction, AuditLogChange, AuditLogDraft, AuditLogEntry, AuditValue, Channel, Database,
    SeatListSubmission, Server, Session, User,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use validator::Validate;

use super::protected_channel_reserve::owned_protected_server;
use crate::routes::channels::protected_seat_validation::{
    after_seat_list_write, protect_audit, require_protected_server_growth, validate_protect,
    EntitlementSource,
};

/// # Create Protected Channel
///
/// Create a protected text channel in a Protected server, under a reserved
/// id and together with its first seat list. The channel is protected from
/// the start, so the list carries no history boundary and no wipe.
///
/// The server owner only, signing from the device the session is bound to. A
/// missing server and one the caller is not in get the same 404. Sending the
/// same signed list again after it landed answers the stored channel.
#[openapi(tag = "E2EE")]
#[post("/<target>/protected_channels", data = "<data>")]
pub async fn create_channel(
    db: &State<Database>,
    user: User,
    session: Session,
    reason: AuditLogReason,
    target: Reference<'_>,
    data: Json<v0::DataCreateProtectedChannel>,
) -> Result<Json<v0::Channel>> {
    let data = data.into_inner();
    let server = owned_protected_server(db, &user, target.id).await?;

    // The retry of a create that landed. The switch, the limit and the
    // reservation are not asked again: each may have changed since, and the
    // first try may have died before its events.
    let landed = has_landed(db, &server, &data).await?;
    if !landed {
        require_protected_server_growth().await?;
    }

    let reason = reason.validated()?;
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;
    // There is nothing to wipe in a new channel. The driver refuses a signed
    // wipe and a signed boundary.
    if data.protect.wipe_history == Some(true) {
        return Err(create_error!(InvalidOperation));
    }

    let now = Timestamp::now_utc();
    let row = if landed {
        None
    } else {
        // Such an owner can't be seated, and the owner is on every list
        if barred_privileged(&user, &server) {
            return Err(create_error!(InvalidOperation));
        }
        let protection = db
            .fetch_server_protection(&server.id)
            .await?
            .ok_or_else(|| create_error!(InvalidOperation))?;
        Some(mirrored_entitlement(&protection, &data.channel_id, now)?)
    };

    let channel = new_channel(&server, &data);
    let validated = validate_protect(
        db,
        &channel,
        &server,
        &user,
        &session,
        &data.protect,
        row.as_ref()
            .map_or(EntitlementSource::Stored, EntitlementSource::Prospective),
    )
    .await?;

    // One transaction: the channel, its place in the server's list, its
    // entitlement, the first list and the seats. It decides everything again
    // on what it reads there: the owner, the grant, the limits, the
    // reservation, the retry.
    let outcome = db
        .create_protected_channel(&channel, &validated.submission, None, now)
        .await?;
    if !outcome.unchanged {
        log::info!(
            "AUDIT protected_channel_create: actor={} channel={} server={} seats={}",
            user.id,
            channel.id(),
            server.id,
            outcome.claimed.len()
        );
    }

    // From here on the channel exists: every step below runs whatever the one
    // before it answered, and the first error is answered at the end. The
    // same request sent again then repeats the events.
    //
    // The list of channels first: an app shows a channel only once its
    // server lists it
    let listed = Server::publish_stored_channels(db, &server.id).await;
    let stored = db.fetch_channel(channel.id()).await;
    if let Ok(stored) = &stored {
        EventV1::ChannelCreate(stored.clone().into())
            .p(server.id.clone())
            .await;
    }

    // Someone on the list may have lost their role meanwhile
    let after = after_seat_list_write(db, &server, &channel, &user, &outcome, None).await;
    if !outcome.unchanged {
        AuditLogEntry::record(db, create_audit(&server, &user, &data, reason)).await;
        AuditLogEntry::record(
            db,
            protect_audit(&server.id, channel.id(), &user.id, &validated.body),
        )
        .await;
    }

    listed?;
    after?;
    Ok(Json(stored?.into()))
}

/// Whether this very list already created `data.channel_id` in `server`. It
/// only decides which checks are skipped: the driver compares again before it
/// answers the stored list, and creates nothing for an id that is taken.
async fn has_landed(
    db: &Database,
    server: &Server,
    data: &v0::DataCreateProtectedChannel,
) -> Result<bool> {
    let submission: SeatListSubmission = data.protect.seat_list.clone().into();
    let same_list = db
        .fetch_seat_list(&data.channel_id)
        .await?
        .is_some_and(|stored| is_genesis_reprotect(&submission, &stored));
    if !same_list {
        return Ok(false);
    }
    match db.fetch_channel(&data.channel_id).await {
        Ok(channel) => Ok(seat_list_channel_server(&channel) == Some(server.id.as_str())),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The channel to create, named and described as an ordinary one. The driver
/// marks it protected
fn new_channel(server: &Server, data: &v0::DataCreateProtectedChannel) -> Channel {
    Channel::TextChannel {
        id: data.channel_id.clone(),
        server: server.id.clone(),
        name: data.name.clone(),
        description: data.description.clone(),
        icon: None,
        last_message_id: None,
        default_permissions: None,
        role_permissions: HashMap::new(),
        nsfw: data.nsfw.unwrap_or(false),
        spoiler: false,
        voice: None,
        slowmode: None,
        announcement: None,
        protected: false,
        protected_history: None,
        no_text: false,
    }
}

/// The same entry an ordinary text channel gets
fn create_audit(
    server: &Server,
    actor: &User,
    data: &v0::DataCreateProtectedChannel,
    reason: Option<String>,
) -> AuditLogDraft {
    AuditLogDraft {
        server: server.id.clone(),
        actor: Some(actor.id.clone()),
        action: AuditLogAction::ChannelCreate,
        target: Some(data.channel_id.clone()),
        changes: vec![
            AuditLogChange::new("name", None, Some(AuditValue::String(data.name.clone()))),
            AuditLogChange::new("type", None, Some(AuditValue::String("Text".to_string()))),
        ],
        reason,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    //! Run under nextest (one process per test): every test overwrites the
    //! config. On whichever driver `TEST_DB` names.

    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        events::client::EventV1, AuditLogAction, AuditLogEntry, Channel, Database,
        SeatListPreHistory, SeatListSubmission, ServerProtectionState, Session,
        PROTECTED_SCOPE_SEATS,
    };
    use revolt_models::v0;
    use rocket::http::Status;
    use serde_json::{json, Value};

    use super::super::protected_channel_reserve::fixture::{
        assert_error, protected, protected_without_grant, set_protected, switches, Protected,
        DEVICE_CAP,
    };
    use super::new_channel;
    use crate::routes::channels::protected_seat_validation::v2_fixtures::boundary_before_issue;
    use crate::util::test::rt;

    const PATH: &str = "protected_channels";

    async fn create_as(world: &Protected, session: &Session, body: &Value) -> (Status, Value) {
        world.post(session, &world.server.id, PATH, body).await
    }

    async fn create(world: &Protected, body: &Value) -> (Status, Value) {
        create_as(world, &world.owner_session, body).await
    }

    #[track_caller]
    fn assert_ok(answer: &(Status, Value), case: &str) {
        assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
    }

    /// The stored channel list of the server
    async fn listed(world: &Protected) -> Vec<String> {
        world
            .db()
            .fetch_server(&world.server.id)
            .await
            .expect("`Server`")
            .channels
    }

    /// Nothing of `channel_id` is stored
    async fn assert_nothing(world: &Protected, channel_id: &str, case: &str) {
        let db = world.db();
        assert!(db.fetch_channel(channel_id).await.is_err(), "{}", case);
        assert_eq!(
            db.fetch_seat_list(channel_id).await.unwrap(),
            None,
            "{case}"
        );
        assert_eq!(
            db.fetch_channel_seats(channel_id).await.unwrap(),
            vec![],
            "{case}"
        );
        assert!(
            db.fetch_channel_entitlement(channel_id)
                .await
                .unwrap()
                .is_none(),
            "{}",
            case
        );
        assert!(
            !listed(world).await.contains(&channel_id.to_string()),
            "{}",
            case
        );
    }

    async fn entries(db: &Database, server_id: &str, action: AuditLogAction) -> Vec<AuditLogEntry> {
        db.fetch_audit_log(server_id, None, 50, Some(action), None)
            .await
            .expect("the audit log")
    }

    /// The server's channel list, sent as an update of the server
    fn lists(server_id: &str, channels: Vec<String>) -> impl Fn(&EventV1) -> bool {
        let server_id = server_id.to_string();
        move |event| {
            matches!(event, EventV1::ServerUpdate { id, data, .. }
                if *id == server_id && data.channels.as_ref() == Some(&channels))
        }
    }

    /// `channel_id` announced, protected
    fn announces(channel_id: &str) -> impl Fn(&EventV1) -> bool {
        let channel_id = channel_id.to_string();
        move |event| {
            matches!(event, EventV1::ChannelCreate(v0::Channel::TextChannel {
                id, protected: true, ..
            }) if *id == channel_id)
        }
    }

    /// Store `channel_id` as the route would, past its checks and events
    async fn create_in_store(world: &Protected, channel_id: &str, list: &v0::DataSeatList) {
        let data: v0::DataCreateProtectedChannel =
            serde_json::from_value(world.request(channel_id, list)).expect("the request");
        let outcome = world
            .db()
            .create_protected_channel(
                &new_channel(&world.server, &data),
                &SeatListSubmission::from(list.clone()),
                None,
                Timestamp::now_utc(),
            )
            .await
            .expect("the channel");
        assert!(!outcome.unchanged);
    }

    /// The channel is stored protected with its settings, listed by its
    /// server, and its people are seated; the reservation is used up. The
    /// server's whole stored list goes out before the channel itself, then
    /// the seat event; the three audit entries are written once. A second
    /// channel's update lists both.
    ///
    /// Controls: announce the channel before the list; send the list the
    /// route read at the start; build the channel without `nsfw`; drop
    /// `after_seat_list_write`; drop either audit entry.
    #[test]
    fn a_channel_is_created_protected_listed_and_seated() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let mut world = protected().await;
            let server_id = world.server.id.clone();

            let id = world.reserve().await.1["channel_id"]
                .as_str()
                .expect("an id")
                .to_string();
            let mut body = world.request(&id, &world.first_list(&id, &[&world.member]));
            body["description"] = json!("what we do next");
            body["nsfw"] = json!(true);
            let answer = create(&world, &body).await;
            assert_ok(&answer, "the create");
            assert_eq!(answer.1["_id"], id.as_str());
            assert_eq!(answer.1["protected"], true);
            assert_eq!(answer.1["name"], "plans");
            assert_eq!(answer.1["description"], "what we do next");
            assert_eq!(answer.1["nsfw"], true);
            assert!(answer.1.get("protected_history").is_none());

            // In this order: a wait leaves whatever came before it in the
            // buffer
            world
                .harness
                .wait_for_event(&server_id, lists(&server_id, vec![id.clone()]))
                .await;
            world
                .harness
                .assert_no_buffered_event(&server_id, announces(&id));
            world
                .harness
                .wait_for_event(&server_id, announces(&id))
                .await;
            world
                .harness
                .wait_for_event(&id, |event| {
                    matches!(event, EventV1::ProtectedChannelChanged { scope, .. }
                        if *scope == [PROTECTED_SCOPE_SEATS.to_string()])
                })
                .await;

            let db = world.db();
            assert!(db.fetch_channel(&id).await.unwrap().is_protected());
            assert_eq!(listed(&world).await, [id.clone()]);
            let row = db.fetch_channel_entitlement(&id).await.unwrap().unwrap();
            assert!(row.server_scope && row.device_cap == Some(DEVICE_CAP));
            let mut seated: Vec<String> = db
                .fetch_channel_seats(&id)
                .await
                .unwrap()
                .into_iter()
                .filter(|seat| seat.is_active())
                .map(|seat| seat.user_id)
                .collect();
            seated.sort();
            let mut expected = vec![world.owner.id.clone(), world.member.id.clone()];
            expected.sort();
            assert_eq!(seated, expected);
            assert_eq!(db.fetch_server_slots(&server_id).await.unwrap().len(), 2);

            let created = entries(db, &server_id, AuditLogAction::ChannelCreate).await;
            assert_eq!(created.len(), 1);
            assert_eq!(created[0].target.as_deref(), Some(id.as_str()));
            assert_eq!(created[0].actor.as_deref(), Some(world.owner.id.as_str()));
            for action in [
                AuditLogAction::ChannelProtect,
                AuditLogAction::ProtectedSeatsUpdate,
            ] {
                let found = entries(db, &server_id, action).await;
                assert_eq!(found.len(), 1, "{action:?}");
                assert_eq!(found[0].channel.as_deref(), Some(id.as_str()));
            }

            // Used up: another list under the same id creates nothing
            assert_error(
                &create(&world, &world.request(&id, &world.first_list(&id, &[]))).await,
                "InvalidOperation",
                "another list for a channel that exists",
            );

            let second = world.reserved().await;
            assert_ok(
                &create(
                    &world,
                    &world.request(&second, &world.first_list(&second, &[])),
                )
                .await,
                "a second channel",
            );
            world
                .harness
                .wait_for_event(&server_id, lists(&server_id, vec![id, second]))
                .await;
        }))
    }

    /// The same request again, after a create whose events never went out:
    /// it answers the stored channel and sends both events, with the switch
    /// off, the server full, its grant in grace and the reservation used. It
    /// writes nothing and leaves no audit entry. Another list for the same id
    /// is no retry, and neither is the same list sent to another server.
    ///
    /// Controls: ask for the switch before `has_landed`; read the grant for a
    /// retry too; `return` the stored channel before the events; record the
    /// audit entries always; drop the server compare in `has_landed`.
    #[test]
    fn the_same_request_again_answers_and_announces_with_everything_off() {
        rt().block_on(Box::pin(async {
            switches(|settings| {
                settings.features.protected_channels.servers = false;
                settings
                    .features
                    .protected_channels
                    .server_max_text_channels = 1;
            })
            .await;
            let mut world = protected().await;
            let server_id = world.server.id.clone();
            let id = world.reserved().await;
            let list = world.first_list(&id, &[&world.member]);
            let body = world.request(&id, &list);

            assert_error(
                &create(&world, &body).await,
                "FeatureDisabled",
                "not a retry",
            );
            assert_nothing(&world, &id, "refused").await;

            create_in_store(&world, &id, &list).await;
            world
                .set_state(ServerProtectionState::Active, ServerProtectionState::Grace)
                .await;
            let stored = world.db().fetch_channel(&id).await.unwrap();
            let before = world.db().fetch_seat_list(&id).await.unwrap();

            let answer = create(&world, &body).await;
            assert_ok(&answer, "the same request again");
            assert_eq!(answer.1["_id"], id.as_str());
            assert_eq!(answer.1["protected"], true);
            world
                .harness
                .wait_for_event(&server_id, lists(&server_id, vec![id.clone()]))
                .await;
            world
                .harness
                .wait_for_event(&server_id, announces(&id))
                .await;

            let db = world.db();
            assert_eq!(db.fetch_channel(&id).await.unwrap(), stored);
            assert_eq!(db.fetch_seat_list(&id).await.unwrap(), before);
            assert_eq!(listed(&world).await, [id.clone()]);
            for action in [
                AuditLogAction::ChannelCreate,
                AuditLogAction::ChannelProtect,
                AuditLogAction::ProtectedSeatsUpdate,
            ] {
                assert!(entries(db, &server_id, action).await.is_empty());
            }

            assert_error(
                &create(&world, &world.request(&id, &world.first_list(&id, &[]))).await,
                "FeatureDisabled",
                "another list",
            );

            // Another Protected server of the same owner
            let other = revolt_database::Server {
                id: ulid::Ulid::new().to_string(),
                channels: vec![],
                ..world.server.clone()
            };
            db.insert_server(&other).await.expect("`Server`");
            world.harness.join_server(&other, &world.owner).await;
            assert_error(
                &world
                    .post(&world.owner_session, &other.id, PATH, &body)
                    .await,
                "FeatureDisabled",
                "the same list in another server",
            );
        }))
    }

    /// A stranger and a missing server get one 404 whatever the request says;
    /// a member, also with a staff account, is not the owner; and a member
    /// learns neither the kind of server nor what is wrong with the list.
    /// Controls: check the body first; tell the owner by permissions; answer
    /// the stranger from a site of its own.
    #[test]
    fn only_the_owner_creates_and_a_stranger_learns_nothing() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            let id = world.reserved().await;
            let good = world.request(&id, &world.first_list(&id, &[]));
            let mut bad = good.clone();
            bad["name"] = json!("");

            for body in [&good, &bad] {
                let missing = world
                    .post(
                        &world.stranger_session,
                        "01MISSINGSERVER00000000000",
                        PATH,
                        body,
                    )
                    .await;
                assert_eq!(missing.0, Status::NotFound);
                assert_error(&missing, "NotFound", "a missing server");
                assert_eq!(
                    create_as(&world, &world.stranger_session, body).await,
                    missing
                );
                assert_error(
                    &create_as(&world, &world.member_session, body).await,
                    "NotOwner",
                    "a member",
                );
            }

            world.make_staff(&world.member).await;
            assert_error(
                &create_as(&world, &world.member_session, &good).await,
                "NotOwner",
                "a staff member",
            );
            set_protected(world.db(), &world.server.id, false).await;
            assert_error(
                &create_as(&world, &world.member_session, &good).await,
                "NotOwner",
                "a member of an ordinary server",
            );
            assert_nothing(&world, &id, "nobody created it").await;
        }))
    }

    /// The order of the owner's own refusals: the kind of server, the switch,
    /// then the request. Controls: swap any two of them.
    #[test]
    fn the_kind_then_the_switch_then_the_request() {
        rt().block_on(Box::pin(async {
            switches(|settings| settings.features.protected_channels.servers = false).await;
            let world = protected().await;
            let id = world.reserved().await;
            let mut body = world.request(&id, &world.first_list(&id, &[]));
            body["name"] = json!("");
            body["protect"]["seat_list"]["body"] = json!("not a list");

            assert_error(
                &create(&world, &body).await,
                "FeatureDisabled",
                "switched off",
            );
            set_protected(world.db(), &world.server.id, false).await;
            assert_error(
                &create(&world, &body).await,
                "InvalidOperation",
                "an ordinary server",
            );
            assert_nothing(&world, &id, "refused").await;
        }))
    }

    /// What the owner can get wrong, each refused with nothing stored and the
    /// reservation still good for the right request. Controls: drop the
    /// `validate` call (the names); the `wipe_history` check; the
    /// `device_cap` equality; pass `Stored` to `validate_protect` (every
    /// create is refused); take the would-be entitlement's cap from the
    /// config (the lists with five devices pass).
    #[test]
    fn a_wrong_request_creates_nothing_and_keeps_the_reservation() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            let id = world.reserved().await;
            let good = world.first_list(&id, &[]);
            let boundary = boundary_before_issue(60_000);
            let list = |cap, boundary, pre| world.first_list_with(&id, &[], cap, boundary, pre);

            let mut cases: Vec<(&str, Value, &str)> = Vec::new();
            for (case, field, value) in [
                ("an empty name", "name", json!("")),
                ("a long name", "name", json!("x".repeat(33))),
                ("a long description", "description", json!("x".repeat(1025))),
            ] {
                let mut body = world.request(&id, &good);
                body[field] = value;
                cases.push((case, body, "FailedValidation"));
            }
            let mut wipe = world.request(&id, &good);
            wipe["protect"]["wipe_history"] = json!(true);
            cases.push(("a wipe", wipe, "InvalidOperation"));
            for (case, list, error) in [
                (
                    "a boundary",
                    list(
                        DEVICE_CAP,
                        Some(boundary.as_str()),
                        SeatListPreHistory::Kept,
                    ),
                    "InvalidOperation",
                ),
                (
                    "a signed wipe",
                    list(
                        DEVICE_CAP,
                        Some(boundary.as_str()),
                        SeatListPreHistory::Wiped,
                    ),
                    "InvalidOperation",
                ),
                (
                    "more devices",
                    list(DEVICE_CAP + 1, None, SeatListPreHistory::Kept),
                    "FailedValidation",
                ),
                (
                    "fewer devices",
                    list(DEVICE_CAP - 1, None, SeatListPreHistory::Kept),
                    "FailedValidation",
                ),
                (
                    "a stranger seated",
                    world.first_list(&id, &[&world.stranger]),
                    "FailedValidation",
                ),
                (
                    "a list without the v2 lines",
                    world
                        .owner_device
                        .seat_list(&id, 1, DEVICE_CAP, &[&world.owner.id]),
                    "FailedValidation",
                ),
            ] {
                cases.push((case, world.request(&id, &list), error));
            }

            for (case, body, error) in &cases {
                assert_error(&create(&world, body).await, error, case);
                assert_nothing(&world, &id, case).await;
            }
            assert_ok(
                &create(&world, &world.request(&id, &good)).await,
                "the right one",
            );
        }))
    }

    /// Only a reserved id, only under an active grant, only up to the limit.
    /// Controls: drop the driver's reservation check, its limit check; build
    /// the would-be entitlement whatever the state.
    #[test]
    fn a_channel_needs_a_reservation_a_grant_and_room() {
        rt().block_on(Box::pin(async {
            switches(|settings| {
                settings
                    .features
                    .protected_channels
                    .server_max_text_channels = 1
            })
            .await;
            let world = protected_without_grant().await;
            let free = ulid::Ulid::new().to_string();
            let request = |id: &str| world.request(id, &world.first_list(id, &[]));

            assert_error(
                &create(&world, &request(&free)).await,
                "InvalidOperation",
                "never granted",
            );
            world.grant().await;
            assert_error(
                &create(&world, &request(&free)).await,
                "InvalidOperation",
                "an id nobody reserved",
            );
            assert_nothing(&world, &free, "refused").await;

            let (first, second) = (world.reserved().await, world.reserved().await);
            world
                .set_state(ServerProtectionState::Active, ServerProtectionState::Frozen)
                .await;
            assert_error(
                &create(&world, &request(&first)).await,
                "InvalidOperation",
                "frozen",
            );
            world
                .set_state(ServerProtectionState::Frozen, ServerProtectionState::Active)
                .await;
            assert_ok(&create(&world, &request(&first)).await, "the first");
            assert_error(
                &create(&world, &request(&second)).await,
                "TooManyChannels",
                "one too many",
            );
            assert_nothing(&world, &second, "one too many").await;
            assert_ok(&create(&world, &request(&first)).await, "the first again");
            assert_eq!(listed(&world).await, [first]);
        }))
    }

    /// A staff account creates only in a server it created. Control: drop
    /// `barred_privileged` here and in the seat check of the list.
    #[test]
    fn a_staff_owner_creates_only_in_a_server_it_created() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            world.make_staff(&world.owner).await;
            let (first, second) = (world.reserved().await, world.reserved().await);
            let request = |id: &str| world.request(id, &world.first_list(id, &[]));

            assert_ok(&create(&world, &request(&first)).await, "its own server");
            world.set_owner_is_creator(false).await;
            assert_error(
                &create(&world, &request(&second)).await,
                "InvalidOperation",
                "a later owner",
            );
            assert_nothing(&world, &second, "a later owner").await;
        }))
    }

    /// The new row says what the request says and nothing else. Control:
    /// leave `description` out of `new_channel`.
    #[test]
    fn a_new_channel_is_a_plain_text_channel_until_the_driver_marks_it() {
        rt().block_on(Box::pin(async {
            switches(|_| {}).await;
            let world = protected().await;
            let channel_id = world.reserved().await;
            let mut body = world.request(&channel_id, &world.first_list(&channel_id, &[]));
            body["description"] = json!("about");
            let data: v0::DataCreateProtectedChannel =
                serde_json::from_value(body).expect("the request");
            let Channel::TextChannel {
                id,
                server,
                name,
                description,
                nsfw,
                voice,
                protected,
                no_text,
                ..
            } = new_channel(&world.server, &data)
            else {
                panic!("a text channel");
            };
            assert_eq!((id, server), (channel_id, world.server.id.clone()));
            assert_eq!(
                (name.as_str(), description.as_deref()),
                ("plans", Some("about"))
            );
            assert!(!nsfw && voice.is_none() && !protected && !no_text);
        }))
    }
}
