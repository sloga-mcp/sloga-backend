use std::convert::Infallible;

use iso8601_timestamp::Timestamp;
use revolt_database::{
    seat_list_channel_server,
    util::{audit_reason::AuditLogReason, reference::Reference},
    Database, SeatList, SeatListBody, SeatListSubmission, Server, Session, User,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};

use revolt_rocket_okapi::{
    r#gen::OpenApiGenerator,
    request::{OpenApiFromRequest, RequestHeaderInput},
};
use rocket::{
    request::{FromRequest, Outcome},
    serde::json::Json,
    Request, State,
};

use super::{
    protected_seat_validation::{
        after_seat_list_write, require_protected_server_growth, validate_seat_list_put,
    },
    seats_fetch::channel_seats_response,
};
use crate::routes::mls::{
    require_channel_access, require_protected_available, require_protected_growth,
};

/// Header an app that knows Protected servers sends with a seat list
pub const PROTECTED_SERVER_HEADER: &str = "X-Protected-Server";

/// Whether the request says its app knows Protected servers
/// (`X-Protected-Server: 1`). Never fails: any other value counts as absent.
pub struct ProtectedServerAware(bool);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ProtectedServerAware {
    type Error = Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(ProtectedServerAware(
            request.headers().get_one(PROTECTED_SERVER_HEADER) == Some("1"),
        ))
    }
}

impl OpenApiFromRequest<'_> for ProtectedServerAware {
    /// Documents nothing: the route's own text names the header
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        Ok(RequestHeaderInput::None)
    }
}

/// # Publish Seat List
///
/// Publish the next owner-signed seat list of a protected channel. Only the
/// server owner may publish, from the device that signed the list. A list
/// that unseats anyone needs an `X-Audit-Log-Reason`.
///
/// The next list of a channel must come from the device that signed the
/// stored one, a device its authority lists, or the device its last owner
/// handover names; another device of the owner may publish only while the
/// signing device is gone. Anything else is `NotOwner`.
///
/// In a Protected server a list that adds someone needs a free seat of the
/// server and is refused while Protected servers are switched off
/// (`FeatureDisabled` for `protected_servers`), and one that changes the
/// owner's devices needs the header `X-Protected-Server: 1`.
#[openapi(tag = "E2EE")]
#[put("/<target>/seats", data = "<data>")]
pub async fn put_seats(
    db: &State<Database>,
    user: User,
    session: Session,
    reason: AuditLogReason,
    aware: ProtectedServerAware,
    target: Reference<'_>,
    data: Json<v0::DataSeatList>,
) -> Result<Json<v0::ResponseChannelSeats>> {
    // Decision 18 (W2): a missing channel and a channel the caller cannot
    // view get the same answer, from one site, before any protected-specific
    // check, so a non-viewer learns nothing about the channel
    let channel = match target.as_channel(db).await {
        Ok(channel) => Some(channel),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => None,
        Err(error) => return Err(error),
    };
    let channel = match channel {
        Some(channel) if require_channel_access(db, &user, &channel).await.is_ok() => channel,
        _ => return Err(missing_channel()),
    };

    if !channel.is_protected() {
        return Err(create_error!(InvalidOperation));
    }
    let server_id =
        seat_list_channel_server(&channel).ok_or_else(|| create_error!(InvalidOperation))?;
    let server = db.fetch_server(server_id).await?;

    require_protected_available().await?;

    // 4.3 step 4d: the reason header, sanitized (an over-long one is refused
    // here, before anything is written). Whether the list needs one is the
    // planner's call, inside the write, once it knows what the list
    // releases; a retry of a list that landed needs none.
    let reason = reason.validated()?;

    // 4.3 steps 1 to 3, 3b, 4c, 5, 6 and 8; the signer is always seated
    // (4.1), so a privileged (staff) owner of a server it did not create is
    // refused at step 5 with `InvalidOperation` (`barred_privileged`, S1
    // amendment 2026-11 "staff owner")
    let validated = validate_seat_list_put(db, &channel, &server, &user, &session, &data).await?;
    let in_protected_server = follows_its_server(db, &server, channel.id()).await?;
    if in_protected_server && !aware.0 {
        refuse_unaware_device_change(db, channel.id(), &validated.submission).await?;
    }

    // Decisions 4 and 5 (W2): with the growth flag off the driver still
    // answers a byte-identical re-PUT and applies a list that claims nobody
    // (removals, a `device_cap` change); only a claim is refused. In a
    // Protected server the switch is that of Protected servers, which needs
    // the growth flag too, and it binds only a list that adds someone.
    let allow_claims = if in_protected_server {
        require_protected_server_growth().await.is_ok()
            || adds_nobody(db, channel.id(), &validated.body).await?
    } else {
        require_protected_growth().await.is_ok()
    };

    // The signer continuity rule is the driver's, decided on the stored row
    // inside its transaction from the directory facts read above
    let outcome = db
        .put_seat_list_as(
            channel.id(),
            &validated.submission,
            allow_claims,
            Timestamp::now_utc(),
            reason.as_deref(),
            Some(&validated.caller),
        )
        .await
        .map_err(|error| match error.error_type {
            // The driver is told only that nobody may be added, and names
            // the switch of protected channels
            ErrorType::FeatureDisabled { .. } if in_protected_server => {
                create_error!(FeatureDisabled {
                    feature: "protected_servers".to_string()
                })
            }
            _ => error,
        })?;

    // 4.3 "After the claim commits" (S2-D12, 7.5): the access recheck, then
    // the event and the audit entry when the list changed. A failed recheck
    // is answered after them; the list stays written.
    after_seat_list_write(db, &server, &channel, &user, &outcome, reason).await?;

    // The seat state `GET .../seats` serves, as the owner (the validated
    // caller) sees it, after the recheck
    channel_seats_response(db, &channel, &user).await.map(Json)
}

/// Whether the channel is one of a Protected server. Asked of the server and
/// of the channel's entitlement: either is enough
async fn follows_its_server(db: &Database, server: &Server, channel_id: &str) -> Result<bool> {
    Ok(server.protected_mode
        || db
            .fetch_channel_entitlement(channel_id)
            .await?
            .is_some_and(|entitlement| entitlement.server_scope))
}

/// Whether everyone on the list is on the stored one. The driver may still
/// have to give such a list a seat back: the signer's own, without which the
/// owner could publish nothing, not even a removal. It refuses anyone else
/// whose seat was released, and this list if a newer one landed since.
async fn adds_nobody(db: &Database, channel_id: &str, body: &SeatListBody) -> Result<bool> {
    let Some(stored) = db.fetch_seat_list(channel_id).await? else {
        return Ok(false);
    };
    let stored = SeatListBody::parse(&stored.body)?;
    Ok(body.seats.iter().all(|user| stored.seats.contains(user)))
}

/// `InvalidOperation` for a list without `X-Protected-Server: 1` that changes
/// the owner's devices in a channel of a Protected server, or hands its
/// signing over to another device: an app that does not know such servers
/// would do it in this channel alone. A list that carries what is stored as
/// it is, a retry of the stored list included, always passes. The read can
/// only be overtaken by a newer list, over which the driver refuses this one
/// as stale.
async fn refuse_unaware_device_change(
    db: &Database,
    channel_id: &str,
    submission: &SeatListSubmission,
) -> Result<()> {
    if submission.authority.is_none() && submission.handover.is_none() {
        return Ok(());
    }
    if changes_owner_devices(submission, db.fetch_seat_list(channel_id).await?.as_ref()) {
        return Err(create_error!(InvalidOperation));
    }
    Ok(())
}

/// Whether `submission` names owner devices, or carries a handover, that the
/// stored list does not have
fn changes_owner_devices(submission: &SeatListSubmission, stored: Option<&SeatList>) -> bool {
    let devices = submission.authority.as_ref().is_some_and(|submitted| {
        stored.and_then(|list| list.authority.as_ref()) != Some(submitted)
    });
    let handover = submission
        .handover
        .as_ref()
        .is_some_and(|submitted| !stored.is_some_and(|list| list.handovers.contains(submitted)));
    devices || handover
}

/// The one answer for a missing channel and a channel the caller cannot
/// view: one source site, so the body's `location` never tells them apart
fn missing_channel() -> Error {
    create_error!(NotFound)
}

#[cfg(test)]
mod test {
    //! Run under nextest (one process per test): the flag cases overwrite
    //! the config, which panics on a second call in one process.

    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        events::client::EventV1, AuditLogAction, AuditLogEntry, AuditValue, BotInformation,
        Channel, ChannelSeat, Database, HistoryWipe, MemberCompositeKey, PartialChannel,
        PartialMember, PartialUser, ProtectedHistory, RemovalIntention, SeatList,
        SeatListPreHistory, SeatListSubmission, SeatReleaseCause, Server, Session, SignedHandover,
        User, PROTECTED_SCOPE_SEATS,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use rocket::http::{ContentType, Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    use super::changes_owner_devices;
    use crate::routes::channels::protected_seat_validation::v2_fixtures::{
        authority, boundary_before_issue, store_history_genesis_raw, V2List, SALT,
    };
    use crate::routes::mls::require_channel_access;
    use crate::util::test::{
        TestE2EEDevice, TestHarness, FIXTURE_DEVICE_CAP, FIXTURE_SLOT_CAP, MEMBER_DEVICE_SEED,
        NEW_OWNER_DEVICE_SEED, OWNER_DEVICE_SEED,
    };

    /// A protected channel: the owner, a seated member who can view it, a
    /// seated member who lost ViewChannel after being seated, and a server
    /// member who is not seated yet
    struct World {
        harness: TestHarness,
        server: Server,
        channel: Channel,
        owner: User,
        owner_session: Session,
        owner_device: TestE2EEDevice,
        member: User,
        member_session: Session,
        blind: User,
        newcomer: User,
    }

    impl World {
        /// The genesis seats
        fn seated(&self) -> Vec<String> {
            let mut seats = vec![
                self.owner.id.clone(),
                self.member.id.clone(),
                self.blind.id.clone(),
            ];
            seats.sort();
            seats
        }

        /// `seats` signed by the owner device at `version`
        fn list(&self, version: i64, seats: &[&String]) -> v0::DataSeatList {
            self.owner_device
                .seat_list(self.channel.id(), version, FIXTURE_DEVICE_CAP, seats)
        }

        /// Version 2: the genesis seats plus the newcomer (one claim)
        fn growth(&self) -> v0::DataSeatList {
            self.list(
                2,
                &[
                    &self.owner.id,
                    &self.member.id,
                    &self.blind.id,
                    &self.newcomer.id,
                ],
            )
        }

        async fn stored(&self) -> SeatList {
            self.harness
                .db
                .fetch_seat_list(self.channel.id())
                .await
                .expect("read")
                .expect("a stored list")
        }

        /// Whether `user` holds an active seat
        async fn is_seated(&self, user: &User) -> bool {
            self.harness
                .db
                .fetch_channel_seats(self.channel.id())
                .await
                .expect("read")
                .iter()
                .any(|seat| seat.user_id == user.id && seat.is_active())
        }
    }

    async fn world() -> World {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, _, blind) = harness.new_user().await;
        let (_, _, newcomer) = harness.new_user().await;

        let (server, channel) = harness.new_protectable_channel(&owner).await;
        harness
            .grant_entitlement(&channel, FIXTURE_SLOT_CAP, None)
            .await;
        let owner_device = harness
            .new_e2ee_device(&owner, &owner_session.id, OWNER_DEVICE_SEED)
            .await;
        for user in [&member, &blind, &newcomer] {
            harness.join_server(&server, user).await;
        }
        let genesis = owner_device.protect_request(
            channel.id(),
            FIXTURE_DEVICE_CAP,
            &[&owner.id, &member.id, &blind.id],
        );
        harness.protect_with_db(&channel, &genesis).await;

        // The blind member loses ViewChannel after being seated (6.4)
        let blind_role = harness
            .new_role(
                &server,
                1,
                Some(OverrideField {
                    a: 0,
                    d: ChannelPermission::ViewChannel as i64,
                }),
            )
            .await;
        db.update_member(
            &MemberCompositeKey {
                server: server.id.clone(),
                user: blind.id.clone(),
            },
            &PartialMember {
                roles: Some(vec![blind_role.id.clone()]),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("give the blind role");

        let server = db.fetch_server(&server.id).await.expect("the server");
        let channel = db.fetch_channel(channel.id()).await.expect("the channel");
        assert!(channel.is_protected());
        assert!(require_channel_access(db, &member, &channel).await.is_ok());
        assert!(require_channel_access(db, &newcomer, &channel)
            .await
            .is_ok());
        assert!(require_channel_access(db, &blind, &channel).await.is_err());

        World {
            harness,
            server,
            channel,
            owner,
            owner_session,
            owner_device,
            member,
            member_session,
            blind,
            newcomer,
        }
    }

    /// The route's full answer: status and body (no `X-Audit-Log-Reason`)
    async fn put(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        data: &v0::DataSeatList,
    ) -> (Status, String) {
        put_with_reason(harness, session, channel_id, data, None).await
    }

    /// [`put`] with `reason` as the `X-Audit-Log-Reason` header (4.3 step
    /// 4d), when given
    async fn put_with_reason(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        data: &v0::DataSeatList,
        reason: Option<&str>,
    ) -> (Status, String) {
        let mut request = harness
            .client
            .put(format!("/channels/{channel_id}/seats"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.clone()))
            .body(serde_json::to_string(data).expect("JSON"));
        if let Some(reason) = reason {
            request = request.header(Header::new("X-Audit-Log-Reason", reason.to_string()));
        }
        let response = request.dispatch().await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// Every `ProtectedSeatsUpdate` entry of `server_id`, newest first
    async fn seats_updates(harness: &TestHarness, server_id: &str) -> Vec<AuditLogEntry> {
        harness
            .db
            .fetch_audit_log(
                server_id,
                None,
                50,
                Some(AuditLogAction::ProtectedSeatsUpdate),
                None,
            )
            .await
            .expect("the audit log")
    }

    /// `(key, new)` of each change of an audit entry, in order
    fn changes_of(entry: &AuditLogEntry) -> Vec<(String, Option<AuditValue>)> {
        entry
            .changes
            .iter()
            .map(|change| (change.key.clone(), change.new.clone()))
            .collect()
    }

    fn ids(users: &[&User]) -> Vec<String> {
        let mut ids: Vec<String> = users.iter().map(|user| user.id.clone()).collect();
        ids.sort();
        ids
    }

    /// The 7.5 seat event for `channel_id`
    fn seats_changed(channel_id: &str) -> impl Fn(&EventV1) -> bool + '_ {
        move |event| {
            matches!(event, EventV1::ProtectedChannelChanged { id, scope }
                if id == channel_id && *scope == vec![PROTECTED_SCOPE_SEATS.to_string()])
        }
    }

    #[track_caller]
    fn body(answer: &(Status, String)) -> Value {
        serde_json::from_str(&answer.1).unwrap_or_else(|_| panic!("not JSON: {:?}", answer))
    }

    #[track_caller]
    fn assert_ok(answer: &(Status, String), case: &str) -> Value {
        assert_eq!(answer.0, Status::Ok, "{}: {:?}", case, answer);
        body(answer)
    }

    #[track_caller]
    fn assert_error(answer: &(Status, String), expected: &str, case: &str) -> Value {
        let value = body(answer);
        assert_eq!(value["type"], expected, "{}: {:?}", case, answer);
        value
    }

    #[track_caller]
    fn assert_feature_disabled(answer: &(Status, String), feature: &str, case: &str) {
        assert_eq!(answer.0, Status::BadRequest, "{}: {:?}", case, answer);
        let value = assert_error(answer, "FeatureDisabled", case);
        assert_eq!(value["feature"], feature, "{}: {}", case, answer.1);
    }

    /// `(user_id, seated_without_access)` of every active seat, sorted
    fn seats_of(value: &Value) -> Vec<(String, Value)> {
        let mut seats: Vec<(String, Value)> = value["seats"]
            .as_array()
            .expect("seats")
            .iter()
            .map(|seat| {
                (
                    seat["user_id"].as_str().expect("user_id").to_string(),
                    seat["seated_without_access"].clone(),
                )
            })
            .collect();
        seats.sort_by(|a, b| a.0.cmp(&b.0));
        seats
    }

    fn cooling_of(value: &Value) -> Vec<String> {
        let mut cooling: Vec<String> = value["cooling"]
            .as_array()
            .expect("cooling")
            .iter()
            .map(|seat| seat["user_id"].as_str().expect("user_id").to_string())
            .collect();
        cooling.sort();
        cooling
    }

    /// Publish a marker on `user_id`'s private topic and wait for it. The
    /// harness reads every topic through ONE subscription and redis pub/sub
    /// is FIFO on it, and the route awaits any publish before it answers, so
    /// once the marker is seen everything the route published is in the
    /// event buffer, where `assert_no_buffered_event` sees it
    async fn flush_with_marker(harness: &mut TestHarness, user_id: &str) -> String {
        let marker = Ulid::new().to_string();
        EventV1::ChannelAck {
            id: marker.clone(),
            user: user_id.to_string(),
            message_id: marker.clone(),
        }
        .private(user_id.to_string())
        .await;
        harness
            .wait_for_event(&format!("{user_id}!"), |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &marker,
                _ => false,
            })
            .await;
        marker
    }

    /// Design 4.3 and 7.2: the owner's next list (version + 1) lands: the
    /// newcomer is claimed and the answer is the new seat state, with
    /// `seated_without_access` on every seat (the caller is the owner).
    ///
    /// S2-D12 (4.3 "After the claim commits"; 6.4 replaced by the
    /// reconciler): the route then rechecks access with fresh reads, so the
    /// blind member, seated before losing ViewChannel, is released as
    /// `AccessLost` (and cools: they had received the keys) and the answer
    /// already shows it. Before S2 that seat stayed, shown as
    /// `seated_without_access: true`; this test asserted that and is changed
    /// for that reason. Control: the `reconcile_channel` call removed from
    /// `after_seat_list_write`.
    #[test]
    fn the_owner_publishes_the_next_list() {
        crate::util::test::rt().block_on(Box::pin(the_owner_publishes_the_next_list_case()))
    }

    async fn the_owner_publishes_the_next_list_case() {
        let world = Box::pin(world()).await;
        let next = world.growth();
        assert!(!world.is_seated(&world.newcomer).await);
        world
            .harness
            .mark_keys_received(world.channel.id(), &world.blind.id)
            .await;

        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        let value = assert_ok(&answer, "next list");

        assert_eq!(value["list"]["version"], 2, "{}", answer.1);
        assert_eq!(value["list"]["body"], next.body.as_str());
        assert_eq!(value["list"]["signature"], next.signature.as_str());
        assert_eq!(value["list"]["signer_user_id"], world.owner.id.as_str());
        assert_eq!(
            value["list"]["signer_device_id"],
            next.signer_device_id.as_str()
        );
        let mut expected = vec![
            (world.owner.id.clone(), Value::Bool(false)),
            (world.member.id.clone(), Value::Bool(false)),
            (world.newcomer.id.clone(), Value::Bool(false)),
        ];
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(seats_of(&value), expected, "{}", answer.1);
        assert_eq!(
            cooling_of(&value),
            vec![world.blind.id.clone()],
            "{}",
            answer.1
        );
        assert_eq!(value["seats_used"], 4, "{}", answer.1);
        assert_eq!(value["slot_cap"], FIXTURE_SLOT_CAP, "{}", answer.1);
        assert_eq!(value["entitlement_device_cap"], 5, "{}", answer.1);
        assert_eq!(value["device_cap"], FIXTURE_DEVICE_CAP, "{}", answer.1);
        assert_eq!(value["as_of_epoch"], Value::Null, "{}", answer.1);
        assert_eq!(value["as_of_group_id"], Value::Null, "{}", answer.1);

        let stored = world.stored().await;
        assert_eq!(stored.version, 2);
        assert_eq!(stored.body, next.body);
        assert!(world.is_seated(&world.newcomer).await);

        // The reconciler released the blind seat, not the list (which still
        // names them): cause `AccessLost`, its own audit entry
        let blind = world
            .harness
            .db
            .fetch_channel_seats(world.channel.id())
            .await
            .expect("read")
            .into_iter()
            .find(|seat| seat.user_id == world.blind.id)
            .expect("the blind seat row");
        assert!(!blind.is_active(), "{blind:?}");
        assert_eq!(
            blind.release_cause,
            Some(SeatReleaseCause::AccessLost),
            "{blind:?}"
        );
        let releases = world
            .harness
            .db
            .fetch_audit_log(
                &world.server.id,
                None,
                50,
                Some(AuditLogAction::ProtectedSeatRelease),
                None,
            )
            .await
            .expect("the audit log");
        assert_eq!(releases.len(), 1, "{releases:?}");
        assert_eq!(releases[0].target.as_deref(), Some(world.blind.id.as_str()));
    }

    /// 4.3 "After the claim commits" and 7.5 (S2-D18): a list that changed
    /// publishes `ProtectedChannelChanged { scope: ["seats"] }` on the
    /// CHANNEL topic and records one `ProtectedSeatsUpdate` per write: the
    /// owner, the channel, who was released and seated, and the reason. A
    /// fixture where everyone keeps access, so the reconciler announces
    /// nothing itself. Before S2 a seat PUT published no event (S1 7.5);
    /// S2 replaced that rule. Controls: the event removed; the entry removed.
    #[test]
    fn a_changed_list_is_announced_and_audited() {
        crate::util::test::rt().block_on(Box::pin(a_changed_list_is_announced_and_audited_case()))
    }

    async fn a_changed_list_is_announced_and_audited_case() {
        let mut harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (_, _, newcomer) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        harness.join_server(&protected.server, &newcomer).await;
        let channel_id = protected.channel.id().to_string();
        let server_id = protected.server.id.clone();
        let device = &protected.owner_device;

        let growth = device.seat_list(
            &channel_id,
            2,
            FIXTURE_DEVICE_CAP,
            &[&owner.id, &member.id, &newcomer.id],
        );
        let answer = put(&harness, &owner_session, &channel_id, &growth).await;
        assert_ok(&answer, "growth");
        harness
            .wait_for_event(&channel_id, seats_changed(&channel_id))
            .await;

        let unseat = device.seat_list(
            &channel_id,
            3,
            FIXTURE_DEVICE_CAP,
            &[&owner.id, &newcomer.id],
        );
        let answer = put_with_reason(
            &harness,
            &owner_session,
            &channel_id,
            &unseat,
            Some("left the team"),
        )
        .await;
        assert_ok(&answer, "unseat");

        let entries = seats_updates(&harness, &server_id).await;
        assert_eq!(entries.len(), 2, "{entries:?}");
        for entry in &entries {
            assert_eq!(entry.actor.as_deref(), Some(owner.id.as_str()));
            assert_eq!(entry.channel.as_deref(), Some(channel_id.as_str()));
            assert_eq!(entry.target, None);
        }
        // Two writes may share a millisecond, so the ids do not order them:
        // each entry is told apart by its reason
        let unseated = entries
            .iter()
            .find(|entry| entry.reason.as_deref() == Some("left the team"))
            .expect("the unseat entry, with its reason");
        assert_eq!(
            changes_of(unseated),
            vec![
                (
                    "released".to_string(),
                    Some(AuditValue::StringList(ids(&[&member])))
                ),
                ("seated".to_string(), Some(AuditValue::StringList(vec![]))),
            ]
        );
        let grown = entries
            .iter()
            .find(|entry| entry.reason.is_none())
            .expect("the growth entry, sent without a reason");
        assert_eq!(
            changes_of(grown),
            vec![
                ("released".to_string(), Some(AuditValue::StringList(vec![]))),
                (
                    "seated".to_string(),
                    Some(AuditValue::StringList(ids(&[&newcomer])))
                ),
            ]
        );
    }

    /// 4.3 "After the claim commits": the byte-identical retry of a list
    /// that landed (here through the database, which announces nothing) is
    /// answered with no `ProtectedChannelChanged` and no
    /// `ProtectedSeatsUpdate`. Control: the event and the entry emitted on
    /// `unchanged` too.
    #[test]
    fn an_unchanged_retry_is_neither_announced_nor_audited() {
        crate::util::test::rt().block_on(Box::pin(
            an_unchanged_retry_is_neither_announced_nor_audited_case(),
        ))
    }

    async fn an_unchanged_retry_is_neither_announced_nor_audited_case() {
        let mut harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (_, _, newcomer) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        harness.join_server(&protected.server, &newcomer).await;
        let channel_id = protected.channel.id().to_string();
        let growth = protected.owner_device.seat_list(
            &channel_id,
            2,
            FIXTURE_DEVICE_CAP,
            &[&owner.id, &member.id, &newcomer.id],
        );
        harness.put_seats_with_db(&protected.channel, &growth).await;

        let answer = put(&harness, &owner_session, &channel_id, &growth).await;
        let value = assert_ok(&answer, "identical retry");
        assert_eq!(value["list"]["version"], 2, "{}", answer.1);

        let owner_id = owner.id.clone();
        flush_with_marker(&mut harness, &owner_id).await;
        harness.assert_no_buffered_event(&channel_id, |event| {
            matches!(event, EventV1::ProtectedChannelChanged { .. })
        });
        let entries = seats_updates(&harness, &protected.server.id).await;
        assert!(entries.is_empty(), "{entries:?}");
    }

    /// 4.3 step 4d (S2-D20): a list that unseats the member is refused 400
    /// `RemovalReasonRequired` without the header and with a blank one,
    /// writing nothing; it lands with a reason; the byte-identical retry of
    /// the landed list without the header is the stored success. Controls:
    /// the planner's reason check removed; the check moved after the write.
    #[test]
    fn a_releasing_put_needs_a_reason() {
        crate::util::test::rt().block_on(Box::pin(a_releasing_put_needs_a_reason_case()))
    }

    /// The stored list version, and whether `user_id` holds an active seat
    async fn list_state(harness: &TestHarness, channel_id: &str, user_id: &str) -> (i64, bool) {
        let version = harness
            .db
            .fetch_seat_list(channel_id)
            .await
            .expect("read")
            .expect("a stored list")
            .version;
        let seated = harness
            .db
            .fetch_channel_seats(channel_id)
            .await
            .expect("read")
            .iter()
            .any(|seat| seat.user_id == user_id && seat.is_active());
        (version, seated)
    }

    async fn a_releasing_put_needs_a_reason_case() {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        let channel_id = protected.channel.id().to_string();
        let unseat =
            protected
                .owner_device
                .seat_list(&channel_id, 2, FIXTURE_DEVICE_CAP, &[&owner.id]);

        for reason in [None, Some("   ")] {
            let answer =
                put_with_reason(&harness, &owner_session, &channel_id, &unseat, reason).await;
            assert_eq!(answer.0, Status::BadRequest, "{reason:?}: {answer:?}");
            assert_eq!(
                body(&answer),
                serde_json::json!({ "type": "RemovalReasonRequired" }),
                "{reason:?}"
            );
            assert_eq!(
                list_state(&harness, &channel_id, &member.id).await,
                (1, true),
                "{reason:?}: nothing written"
            );
        }

        let answer = put_with_reason(
            &harness,
            &owner_session,
            &channel_id,
            &unseat,
            Some("left the team"),
        )
        .await;
        assert_ok(&answer, "with a reason");
        assert_eq!(
            list_state(&harness, &channel_id, &member.id).await,
            (2, false)
        );

        let retry = put(&harness, &owner_session, &channel_id, &unseat).await;
        let value = assert_ok(&retry, "retry without the header");
        assert_eq!(value["list"]["version"], 2, "{}", retry.1);
    }

    async fn formats_v2_on() {
        revolt_config::overwrite_config(|settings| {
            settings.features.protected_channels.formats_v2 = true;
        })
        .await;
    }

    /// A v2 protected channel (`formats_v2` on): the owner's device signed
    /// the genesis list (owner and member) and its authority `first`, which
    /// lists the owner device and a second owner device (both bound to the
    /// owner's session); a newcomer has joined
    struct V2World {
        harness: TestHarness,
        channel: Channel,
        owner: User,
        owner_session: Session,
        owner_device: TestE2EEDevice,
        second_device: TestE2EEDevice,
        member: User,
        newcomer: User,
        first: v0::SignedAuthority,
    }

    async fn v2_world() -> V2World {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (_, _, newcomer) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        harness
            .grant_entitlement(&channel, FIXTURE_SLOT_CAP, None)
            .await;
        let owner_device = harness
            .new_e2ee_device(&owner, &owner_session.id, OWNER_DEVICE_SEED)
            .await;
        let second_device = harness
            .new_e2ee_device(&owner, &owner_session.id, NEW_OWNER_DEVICE_SEED)
            .await;
        for user in [&member, &newcomer] {
            harness.join_server(&server, user).await;
        }

        let first = authority(
            channel.id(),
            &owner.id,
            &owner_device.device_id,
            &[
                (owner_device.device_id.as_str(), &owner_device.signing_key),
                (second_device.device_id.as_str(), &second_device.signing_key),
            ],
            None,
            &owner_device.signing_key,
        );
        let genesis = V2List {
            channel_id: channel.id(),
            version: 1,
            signer_user_id: &owner.id,
            signer_device_id: &owner_device.device_id,
            key: &owner_device.signing_key,
            seats: &[owner.id.as_str(), member.id.as_str()],
            salt: SALT,
            authority: &first,
        }
        .signed();
        harness
            .protect_with_db(
                &channel,
                &v0::DataProtectChannel {
                    seat_list: genesis,
                    wipe_history: None,
                },
            )
            .await;
        let channel = harness
            .db
            .fetch_channel(channel.id())
            .await
            .expect("the channel");

        V2World {
            harness,
            channel,
            owner,
            owner_session,
            owner_device,
            second_device,
            member,
            newcomer,
            first,
        }
    }

    impl V2World {
        /// Version 2 (the genesis seats plus the newcomer) signed by
        /// `device`, carrying `authority`
        fn growth(
            &self,
            device: &TestE2EEDevice,
            authority: &v0::SignedAuthority,
        ) -> v0::DataSeatList {
            V2List {
                channel_id: self.channel.id(),
                version: 2,
                signer_user_id: &self.owner.id,
                signer_device_id: &device.device_id,
                key: &device.signing_key,
                seats: &[
                    self.owner.id.as_str(),
                    self.member.id.as_str(),
                    self.newcomer.id.as_str(),
                ],
                salt: SALT,
                authority,
            }
            .signed()
        }

        async fn stored(&self) -> SeatList {
            self.harness
                .db
                .fetch_seat_list(self.channel.id())
                .await
                .expect("read")
                .expect("a stored list")
        }
    }

    /// 🔴 4.3 step 3b, route side (BLOCKER for `formats_v2`): the owner
    /// device's next list carries a CHANGED authority (version 2) that is
    /// forged: (a) it lists the owner device under a key that is not its
    /// directory key and is signed with that key, so it verifies under the
    /// key it names; (b) it names the directory key but another key signed
    /// it; (c) it names another key but the directory key signed it. Each
    /// is refused `FailedValidation` and NOTHING is persisted (the list,
    /// the authority, the claim). The honest change lands. Controls: the
    /// directory-key compare removed ((c) lands); the signature check
    /// removed ((b) lands).
    #[test]
    fn a_forged_authority_change_is_refused_and_nothing_is_written() {
        crate::util::test::rt().block_on(Box::pin(async {
            formats_v2_on().await;
            a_forged_authority_change_is_refused_and_nothing_is_written_case().await
        }))
    }

    async fn a_forged_authority_change_is_refused_and_nothing_is_written_case() {
        let world = Box::pin(v2_world()).await;
        let owner_device = &world.owner_device;
        let foreign = TestE2EEDevice::signing_key_for(MEMBER_DEVICE_SEED);
        let change = |listed: &ed25519_dalek::SigningKey, signing: &ed25519_dalek::SigningKey| {
            authority(
                world.channel.id(),
                &world.owner.id,
                &owner_device.device_id,
                &[
                    (owner_device.device_id.as_str(), listed),
                    (
                        world.second_device.device_id.as_str(),
                        &world.second_device.signing_key,
                    ),
                ],
                Some(&world.first),
                signing,
            )
        };
        let before = world.stored().await;

        for (case, message, forged) in [
            (
                "(a) another key, signed by it",
                "authority signer key is not the signer device key",
                change(&foreign, &foreign),
            ),
            (
                "(b) the directory key, signed by another",
                "authority signature",
                change(&owner_device.signing_key, &foreign),
            ),
            (
                "(c) another key, signed by the directory key",
                "authority signer key is not the signer device key",
                change(&foreign, &owner_device.signing_key),
            ),
        ] {
            let answer = put(
                &world.harness,
                &world.owner_session,
                world.channel.id(),
                &world.growth(owner_device, &forged),
            )
            .await;
            assert_eq!(answer.0, Status::BadRequest, "{case}: {answer:?}");
            assert_eq!(
                body(&answer),
                serde_json::json!({ "type": "FailedValidation", "error": message }),
                "{case}"
            );
            assert_eq!(world.stored().await, before, "{case}: nothing written");
            assert!(
                !world
                    .harness
                    .db
                    .fetch_channel_seats(world.channel.id())
                    .await
                    .expect("read")
                    .iter()
                    .any(|seat| seat.user_id == world.newcomer.id),
                "{case}: nothing claimed"
            );
        }

        let honest = change(&owner_device.signing_key, &owner_device.signing_key);
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &world.growth(owner_device, &honest),
        )
        .await;
        assert_ok(&answer, "the honest change");
        let stored = world.stored().await;
        assert_eq!(stored.version, 2);
        let stored_authority = stored.authority.expect("the stored authority");
        assert_eq!(stored_authority.body, honest.body);
        assert_eq!(stored_authority.signature, honest.signature);
    }

    /// 4.3 step 3b (#225; 4.4.1 rule 6): the second owner device publishes
    /// the next list carrying the stored authority UNCHANGED, still signed
    /// by the owner device: it is no change, is not verified again, and
    /// lands. Control: an unchanged authority re-verified under the PUT
    /// signer's key (refused as "authority signature").
    #[test]
    fn an_unchanged_authority_from_another_owner_device_is_accepted() {
        crate::util::test::rt().block_on(Box::pin(async {
            formats_v2_on().await;
            an_unchanged_authority_from_another_owner_device_is_accepted_case().await
        }))
    }

    async fn an_unchanged_authority_from_another_owner_device_is_accepted_case() {
        let world = Box::pin(v2_world()).await;
        let next = world.growth(&world.second_device, &world.first);

        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        assert_ok(&answer, "the stored authority from the second device");
        let stored = world.stored().await;
        assert_eq!(stored.version, 2);
        assert_eq!(stored.signer_device_id, world.second_device.device_id);
        let stored_authority = stored.authority.expect("the stored authority");
        assert_eq!(stored_authority.body, world.first.body);
        assert_eq!(stored_authority.signature, world.first.signature);
    }

    // S4 (4.1.1 "S4", 4.3 "S4" with the fix round F1 ruling): 4c on the seat
    // PUT through `check_seat_list_history_lines` and the configured
    // `history_setting`. The route and the driver both run the rule with
    // the same messages, so the refusals here hold with the route's call
    // broken (`protected_seat_validation`'s S4 tests pin that call); the
    // flag-off passes pin it here.

    async fn history_setting(on: bool) {
        revolt_config::overwrite_config(|settings| {
            settings.features.protected_channels.formats_v2 = true;
            settings.features.protected_channels.history_setting = on;
        })
        .await;
    }

    /// A v2 channel protected by the owner-only genesis (S4-D13) with the
    /// history boundary `boundary` and `pre_history`; the member has joined
    /// and holds no seat. With `history_setting` on it is protected through
    /// the driver; with it off, as if protected while the flag was on
    /// (`store_history_genesis_raw`).
    struct HistoryWorld {
        harness: TestHarness,
        channel: Channel,
        owner: User,
        owner_session: Session,
        owner_device: TestE2EEDevice,
        member: User,
        first: v0::SignedAuthority,
        boundary: String,
    }

    async fn history_world(pre_history: SeatListPreHistory) -> HistoryWorld {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        harness
            .grant_entitlement(&channel, FIXTURE_SLOT_CAP, None)
            .await;
        let owner_device = harness
            .new_e2ee_device(&owner, &owner_session.id, OWNER_DEVICE_SEED)
            .await;
        harness.join_server(&server, &member).await;

        let first = authority(
            channel.id(),
            &owner.id,
            &owner_device.device_id,
            &[(owner_device.device_id.as_str(), &owner_device.signing_key)],
            None,
            &owner_device.signing_key,
        );
        let boundary = boundary_before_issue(60_000);
        let genesis = |boundary: Option<&str>, pre_history| {
            let seat_list = V2List {
                channel_id: channel.id(),
                version: 1,
                signer_user_id: &owner.id,
                signer_device_id: &owner_device.device_id,
                key: &owner_device.signing_key,
                seats: &[owner.id.as_str()],
                salt: SALT,
                authority: &first,
            }
            .signed_with_history(boundary, pre_history);
            v0::DataProtectChannel {
                seat_list,
                wipe_history: None,
            }
        };

        if revolt_config::config()
            .await
            .features
            .protected_channels
            .history_setting
        {
            harness
                .protect_with_db(&channel, &genesis(Some(boundary.as_str()), pre_history))
                .await;
        } else {
            harness
                .protect_with_db(&channel, &genesis(None, SeatListPreHistory::Kept))
                .await;
            store_history_genesis_raw(
                &harness,
                channel.id(),
                &genesis(Some(boundary.as_str()), pre_history).seat_list,
            )
            .await;
        }
        let channel = harness
            .db
            .fetch_channel(channel.id())
            .await
            .expect("the channel");

        HistoryWorld {
            harness,
            channel,
            owner,
            owner_session,
            owner_device,
            member,
            first,
            boundary,
        }
    }

    impl HistoryWorld {
        /// The owner device's list at `version` seating the owner and the
        /// member, with the boundary `boundary` and `pre_history`
        fn list(
            &self,
            version: i64,
            boundary: Option<&str>,
            pre_history: SeatListPreHistory,
        ) -> v0::DataSeatList {
            V2List {
                channel_id: self.channel.id(),
                version,
                signer_user_id: &self.owner.id,
                signer_device_id: &self.owner_device.device_id,
                key: &self.owner_device.signing_key,
                seats: &[self.owner.id.as_str(), self.member.id.as_str()],
                salt: SALT,
                authority: &self.first,
            }
            .signed_with_history(boundary, pre_history)
        }

        async fn stored(&self) -> SeatList {
            self.harness
                .db
                .fetch_seat_list(self.channel.id())
                .await
                .expect("read")
                .expect("a stored list")
        }

        /// The channel's stored `protected_history` (2.1 "S4")
        async fn protected_history(&self) -> Option<ProtectedHistory> {
            match self
                .harness
                .db
                .fetch_channel(self.channel.id())
                .await
                .expect("the channel")
            {
                Channel::TextChannel {
                    protected_history, ..
                } => protected_history.map(|history| *history),
                _ => None,
            }
        }

        /// The owner's PUT of `data`
        async fn put(&self, data: &v0::DataSeatList) -> (Status, String) {
            put(&self.harness, &self.owner_session, self.channel.id(), data).await
        }

        /// The next list (`version`) carrying the stored history lines
        /// lands: the member is seated, `protected_history` is untouched
        async fn assert_carried_lines_land(&self, version: i64, pre_history: SeatListPreHistory) {
            let history = self.protected_history().await;
            let next = self.list(version, Some(self.boundary.as_str()), pre_history);
            let answer = self.put(&next).await;
            assert_ok(&answer, "the stored history lines");
            let stored = self.stored().await;
            assert_eq!(stored.version, version);
            assert_eq!(stored.body, next.body);
            assert!(self.is_seated_member().await, "the member is seated");
            assert_eq!(self.protected_history().await, history);
        }

        async fn is_seated_member(&self) -> bool {
            self.harness
                .db
                .fetch_channel_seats(self.channel.id())
                .await
                .expect("read")
                .iter()
                .any(|seat| seat.user_id == self.member.id && seat.is_active())
        }

        /// Each case's list (at `version`) is refused 400 `FailedValidation`
        /// with its message, and writes nothing: neither the seat list nor
        /// `protected_history` moves
        async fn assert_refused(
            &self,
            version: i64,
            cases: &[(&str, Option<&str>, SeatListPreHistory, &str)],
        ) {
            let stored = self.stored().await;
            let history = self.protected_history().await;
            let mut misses = Vec::new();
            for (case, boundary, pre_history, message) in cases {
                let answer = self.put(&self.list(version, *boundary, *pre_history)).await;
                let expected = serde_json::json!({ "type": "FailedValidation", "error": message });
                if answer.0 != Status::BadRequest
                    || serde_json::from_str::<Value>(&answer.1).ok() != Some(expected)
                {
                    misses.push(format!("{case}: expected {message}, got {answer:?}"));
                }
                if self.stored().await != stored || self.protected_history().await != history {
                    misses.push(format!("{case}: written"));
                }
            }
            assert!(
                misses.is_empty(),
                "not refused as expected:\n{}",
                misses.join("\n")
            );
        }
    }

    /// 4.3 "S4" with `history_setting` on: on a channel protected with a
    /// boundary, the owner's next list carrying it lands; `kept -> wiped`
    /// (only the wipe write moves it) and a changed or dropped boundary are
    /// refused, writing nothing
    #[test]
    fn with_history_setting_on_a_boundary_list_lands_and_kept_to_wiped_is_refused() {
        crate::util::test::rt().block_on(Box::pin(async {
            history_setting(true).await;
            with_history_setting_on_case().await
        }))
    }

    async fn with_history_setting_on_case() {
        let world = Box::pin(history_world(SeatListPreHistory::Kept)).await;
        let boundary = world.boundary.clone();
        assert_eq!(
            world.protected_history().await,
            Some(ProtectedHistory {
                boundary: boundary.clone(),
                wipe: HistoryWipe::None,
            })
        );

        world
            .assert_carried_lines_land(2, SeatListPreHistory::Kept)
            .await;
        let other = boundary_before_issue(120_000);
        world
            .assert_refused(
                3,
                &[
                    (
                        "kept to wiped",
                        Some(boundary.as_str()),
                        SeatListPreHistory::Wiped,
                        "pre_history goes from kept to wiped only through the history wipe",
                    ),
                    (
                        "another boundary",
                        Some(other.as_str()),
                        SeatListPreHistory::Kept,
                        "history_boundary is immutable",
                    ),
                    (
                        "no boundary",
                        None,
                        SeatListPreHistory::Kept,
                        "history_boundary is immutable",
                    ),
                ],
            )
            .await;
    }

    /// Fix round F1 (4.1.1 "S4") with `history_setting` off: a channel
    /// protected with a boundary while the flag was on still takes a seat
    /// PUT carrying the stored lines; `kept -> wiped` and a changed or
    /// dropped boundary stay refused, writing nothing. Control: the PUT
    /// checked as a genesis (`Protect`) at the route.
    #[test]
    fn with_history_setting_off_a_boundary_channel_still_takes_seat_puts() {
        crate::util::test::rt().block_on(Box::pin(async {
            history_setting(false).await;
            with_history_setting_off_boundary_case().await
        }))
    }

    async fn with_history_setting_off_boundary_case() {
        let world = Box::pin(history_world(SeatListPreHistory::Kept)).await;
        assert!(
            !revolt_config::config()
                .await
                .features
                .protected_channels
                .history_setting
        );
        let boundary = world.boundary.clone();

        world
            .assert_carried_lines_land(2, SeatListPreHistory::Kept)
            .await;
        let other = boundary_before_issue(120_000);
        world
            .assert_refused(
                3,
                &[
                    (
                        "kept to wiped",
                        Some(boundary.as_str()),
                        SeatListPreHistory::Wiped,
                        "pre_history goes from kept to wiped only through the history wipe",
                    ),
                    (
                        "another boundary",
                        Some(other.as_str()),
                        SeatListPreHistory::Kept,
                        "history_boundary is immutable",
                    ),
                    (
                        "no boundary",
                        None,
                        SeatListPreHistory::Kept,
                        "history_boundary is immutable",
                    ),
                ],
            )
            .await;
        assert_eq!(
            world.protected_history().await,
            Some(ProtectedHistory {
                boundary,
                wipe: HistoryWipe::None,
            })
        );
    }

    /// Fix round F1 with `history_setting` off, on a `wiped` channel: a seat
    /// PUT staying `wiped` with the stored boundary lands, the requested
    /// wipe is left as it was, and `wiped -> kept` or another boundary stay
    /// refused. Control: the PUT checked as a genesis (`Protect`) at the
    /// route.
    #[test]
    fn with_history_setting_off_a_wiped_channel_still_takes_seat_puts() {
        crate::util::test::rt().block_on(Box::pin(async {
            history_setting(false).await;
            with_history_setting_off_wiped_case().await
        }))
    }

    async fn with_history_setting_off_wiped_case() {
        let world = Box::pin(history_world(SeatListPreHistory::Wiped)).await;
        let boundary = world.boundary.clone();
        let requested = world.protected_history().await;
        assert!(
            matches!(&requested, Some(ProtectedHistory {
                boundary: stored,
                wipe: HistoryWipe::Requested { by, .. },
            }) if *stored == boundary && *by == world.owner.id),
            "{:?}",
            requested
        );

        world
            .assert_carried_lines_land(2, SeatListPreHistory::Wiped)
            .await;
        let other = boundary_before_issue(120_000);
        world
            .assert_refused(
                3,
                &[
                    (
                        "wiped to kept",
                        Some(boundary.as_str()),
                        SeatListPreHistory::Kept,
                        "pre_history cannot go from wiped to kept",
                    ),
                    (
                        "another boundary",
                        Some(other.as_str()),
                        SeatListPreHistory::Wiped,
                        "history_boundary is immutable",
                    ),
                ],
            )
            .await;
        assert_eq!(world.protected_history().await, requested);
    }

    /// Design 4.3 step 4 (W0-fix8) and 4.9: a byte-identical re-PUT after a
    /// listed member left (so step 5 would now refuse the list) is the
    /// stored success: 200, nothing written
    #[test]
    fn an_identical_re_put_after_a_member_left_is_unchanged() {
        crate::util::test::rt().block_on(Box::pin(
            an_identical_re_put_after_a_member_left_is_unchanged_case(),
        ))
    }

    async fn an_identical_re_put_after_a_member_left_is_unchanged_case() {
        let world = Box::pin(world()).await;
        let db = &world.harness.db;
        let next = world.growth();
        let first = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        assert_ok(&first, "first PUT");
        // The member had received the keys, so the leave cools the seat
        world
            .harness
            .mark_keys_received(world.channel.id(), &world.member.id)
            .await;

        let member = db
            .fetch_member(&world.server.id, &world.member.id)
            .await
            .expect("the member");
        member
            .remove(db, &world.server, RemovalIntention::Leave, true)
            .await
            .expect("the member leaves");
        assert!(db
            .fetch_member(&world.server.id, &world.member.id)
            .await
            .is_err());
        let before = world.stored().await;

        let retry = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        let value = assert_ok(&retry, "identical re-PUT");
        assert_eq!(value["list"]["version"], 2, "{}", retry.1);
        assert_eq!(value["list"]["body"], next.body.as_str());
        assert_eq!(world.stored().await, before);
        // The leave released the seat; the retry did not seat them again
        assert!(!world.is_seated(&world.member).await);
        assert!(cooling_of(&value).contains(&world.member.id), "{}", retry.1);
    }

    /// Decision 4 (W2): the byte-identical re-PUT runs before the growth
    /// flag, so it succeeds with the flag off
    #[test]
    fn an_identical_re_put_with_growth_off_is_unchanged() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            an_identical_re_put_with_growth_off_is_unchanged_case().await
        }))
    }

    async fn an_identical_re_put_with_growth_off_is_unchanged_case() {
        let world = Box::pin(world()).await;
        let next = world.growth();
        // It landed while the flag was on
        world.harness.put_seats_with_db(&world.channel, &next).await;
        let before = world.stored().await;

        let retry = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        let value = assert_ok(&retry, "identical re-PUT, growth off");
        assert_eq!(value["list"]["version"], 2, "{}", retry.1);
        assert_eq!(value["list"]["body"], next.body.as_str());
        assert_eq!(world.stored().await, before);
    }

    /// Decision 5 (W2): with the growth flag off a list that only removes
    /// seats is applied; the removed seat (its user had received the keys)
    /// starts cooling. It carries the reason S2 step 4d requires of a list
    /// that releases anyone (`a_releasing_put_needs_a_reason`).
    #[test]
    fn a_removal_only_put_with_growth_off_lands() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            a_removal_only_put_with_growth_off_lands_case().await
        }))
    }

    async fn a_removal_only_put_with_growth_off_lands_case() {
        let world = Box::pin(world()).await;
        let next = world.list(2, &[&world.owner.id, &world.member.id]);
        world
            .harness
            .mark_keys_received(world.channel.id(), &world.blind.id)
            .await;

        let answer = put_with_reason(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
            Some("unseat"),
        )
        .await;
        let value = assert_ok(&answer, "removal only, growth off");
        assert_eq!(value["list"]["version"], 2, "{}", answer.1);
        assert_eq!(cooling_of(&value), vec![world.blind.id.clone()]);
        // The cooling seat still counts against the slot cap
        assert_eq!(value["seats_used"], 3, "{}", answer.1);
        assert_eq!(world.stored().await.version, 2);
        assert!(!world.is_seated(&world.blind).await);
    }

    /// 2.3 (S2-D21): the owner unseating a user who never received the keys
    /// frees the slot at once: released as `DeviceNeverJoined` with no
    /// cooldown, so not listed as cooling and not counted. With the reason
    /// step 4d requires.
    #[test]
    fn unseating_a_never_joined_user_frees_the_slot_at_once() {
        crate::util::test::rt().block_on(Box::pin(
            unseating_a_never_joined_user_frees_the_slot_at_once_case(),
        ))
    }

    async fn unseating_a_never_joined_user_frees_the_slot_at_once_case() {
        let world = Box::pin(world()).await;
        let next = world.list(2, &[&world.owner.id, &world.member.id]);

        let answer = put_with_reason(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
            Some("unseat"),
        )
        .await;
        let value = assert_ok(&answer, "removal of a never-joined user");
        assert_eq!(value["list"]["version"], 2, "{}", answer.1);
        assert!(cooling_of(&value).is_empty(), "{}", answer.1);
        assert_eq!(value["seats_used"], 2, "{}", answer.1);
        let seat = world
            .harness
            .db
            .fetch_channel_seats(world.channel.id())
            .await
            .expect("read")
            .into_iter()
            .find(|seat| seat.user_id == world.blind.id)
            .expect("the seat row is kept");
        assert!(!seat.is_active(), "{seat:?}");
        assert_eq!(
            seat.release_cause,
            Some(SeatReleaseCause::DeviceNeverJoined),
            "{seat:?}"
        );
        assert_eq!(seat.cooldown_until, None, "{seat:?}");
    }

    /// Decision 5 (W2): with the growth flag off a list that claims a seat
    /// is refused with `FeatureDisabled { protected_channels }` and nothing
    /// is written. Control: `allow_claims` hard-coded to `true`.
    #[test]
    fn a_claim_with_growth_off_is_refused() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            a_claim_with_growth_off_is_refused_case().await
        }))
    }

    async fn a_claim_with_growth_off_is_refused_case() {
        let world = Box::pin(world()).await;
        let next = world.growth();

        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        assert_feature_disabled(&answer, "protected_channels", "claim, growth off");
        assert_eq!(world.stored().await.version, 1);
        assert!(!world.is_seated(&world.newcomer).await);
    }

    /// C1 (W2 audit; decision 2, confirmed by the user 2026-10-04: a removed
    /// or re-invited member is not re-seated until the owner re-seats them).
    /// The member is kicked (the real `Member::remove`) and rejoins by
    /// invite; the blind member LEAVES of their own accord and does not come
    /// back. The owner's client still lists both, so its next list (adding
    /// the newcomer) is refused 400 `SeatListNamesRemovedUsers` with both ids
    /// and nothing is written: the rejoined member is answered by the driver
    /// as well, the one who has not rejoined by the validator ahead of its
    /// membership rule (else a bare `FailedValidation`). The list without
    /// them lands; a later list naming the member again seats them, as an
    /// ordinary claim. Control: the check removed from the validator and the
    /// planner (the first list lands and seats the kicked member again).
    #[test]
    fn a_list_still_naming_a_removed_member_is_refused() {
        crate::util::test::rt().block_on(Box::pin(
            a_list_still_naming_a_removed_member_is_refused_case(),
        ))
    }

    async fn a_list_still_naming_a_removed_member_is_refused_case() {
        let world = Box::pin(world()).await;
        let db = &world.harness.db;

        db.fetch_member(&world.server.id, &world.member.id)
            .await
            .expect("the member")
            .remove(db, &world.server, RemovalIntention::Kick, true)
            .await
            .expect("the kick");
        world
            .harness
            .join_server(&world.server, &world.member)
            .await;
        db.fetch_member(&world.server.id, &world.blind.id)
            .await
            .expect("the blind member")
            .remove(db, &world.server, RemovalIntention::Leave, true)
            .await
            .expect("the leave");
        assert!(db
            .fetch_member(&world.server.id, &world.member.id)
            .await
            .is_ok());
        assert!(db
            .fetch_member(&world.server.id, &world.blind.id)
            .await
            .is_err());

        let stale = world.growth();
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &stale,
        )
        .await;
        assert_eq!(answer.0, Status::BadRequest, "{:?}", answer);
        let mut removed = vec![world.member.id.clone(), world.blind.id.clone()];
        removed.sort();
        assert_eq!(
            body(&answer),
            serde_json::json!({ "type": "SeatListNamesRemovedUsers", "users": removed }),
            "{:?}",
            answer
        );
        assert_eq!(world.stored().await.version, 1);
        assert!(!world.is_seated(&world.newcomer).await);
        assert!(!world.is_seated(&world.member).await);

        // The rejoined member alone, through the driver as well
        let rejoined = world.list(2, &[&world.owner.id, &world.member.id, &world.newcomer.id]);
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &rejoined,
        )
        .await;
        let value = assert_error(&answer, "SeatListNamesRemovedUsers", "rejoined member");
        assert_eq!(value["users"], serde_json::json!([world.member.id]));
        assert!(!world.is_seated(&world.member).await);

        // The list without them lands
        let without = world.list(2, &[&world.owner.id, &world.newcomer.id]);
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &without,
        )
        .await;
        assert_ok(&answer, "list without the removed members");
        assert!(world.is_seated(&world.newcomer).await);

        // Then the rejoined member is seated again as an ordinary claim
        let again = world.list(3, &[&world.owner.id, &world.member.id, &world.newcomer.id]);
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &again,
        )
        .await;
        assert_ok(&answer, "re-seat after a list without them");
        assert!(world.is_seated(&world.member).await);
    }

    /// Design 7.1: with E2EE off the seat PUT is refused for the owner too,
    /// before the list is looked at
    #[test]
    fn e2ee_off_refuses_the_owner() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            e2ee_off_refuses_the_owner_case().await
        }))
    }

    async fn e2ee_off_refuses_the_owner_case() {
        let world = Box::pin(world()).await;
        let mut garbage = world.growth();
        garbage.body = "garbage".to_string();

        for (case, data) in [("valid", world.growth()), ("garbage", garbage)] {
            let answer = put(
                &world.harness,
                &world.owner_session,
                world.channel.id(),
                &data,
            )
            .await;
            assert_feature_disabled(&answer, "e2ee", case);
        }
        assert_eq!(world.stored().await.version, 1);
    }

    /// Design 4.3 steps 2 and 3, 7.2: a caller who is not the owner, a list
    /// signed as another user, a device bound to another session, a bad
    /// signature, a privileged (staff) owner and an unprotected channel are
    /// all refused, and nothing is written
    #[test]
    fn every_unauthorized_put_is_refused() {
        crate::util::test::rt().block_on(Box::pin(every_unauthorized_put_is_refused_case()))
    }

    async fn every_unauthorized_put_is_refused_case() {
        let world = Box::pin(world()).await;
        let db = &world.harness.db;
        let next = world.growth();

        // A member signing a list of their own, from their bound device
        let member_device = world
            .harness
            .new_e2ee_device(&world.member, &world.member_session.id, MEMBER_DEVICE_SEED)
            .await;
        let member_list = member_device.seat_list(
            world.channel.id(),
            2,
            FIXTURE_DEVICE_CAP,
            &[&world.owner.id, &world.member.id, &world.blind.id],
        );
        let answer = put(
            &world.harness,
            &world.member_session,
            world.channel.id(),
            &member_list,
        )
        .await;
        assert_error(&answer, "NotOwner", "member's own list");

        // A member replaying the owner's signed list
        let answer = put(
            &world.harness,
            &world.member_session,
            world.channel.id(),
            &next,
        )
        .await;
        assert_error(&answer, "NotOwner", "member replays the owner's list");

        // The owner, signing from a device bound to another session
        let unbound_device = world
            .harness
            .new_e2ee_device(
                &world.owner,
                &Ulid::new().to_string(),
                NEW_OWNER_DEVICE_SEED,
            )
            .await;
        let unbound_list = unbound_device.seat_list(
            world.channel.id(),
            2,
            FIXTURE_DEVICE_CAP,
            &[
                &world.owner.id,
                &world.member.id,
                &world.blind.id,
                &world.newcomer.id,
            ],
        );
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &unbound_list,
        )
        .await;
        assert_eq!(answer.0, Status::Unauthorized, "{:?}", answer);
        assert_error(&answer, "NotAuthenticated", "unbound session");

        // A signature over another body
        let mut forged = next.clone();
        forged.signature = world
            .owner_device
            .sign(&world.list(2, &[&world.owner.id]).body);
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &forged,
        )
        .await;
        assert_error(&answer, "FailedValidation", "bad signature");

        // An unprotected channel of the same owner
        let unprotected = world.harness.new_channel(&world.server).await;
        let unprotected_list = world.owner_device.seat_list(
            unprotected.id(),
            2,
            FIXTURE_DEVICE_CAP,
            &[&world.owner.id],
        );
        let answer = put(
            &world.harness,
            &world.owner_session,
            unprotected.id(),
            &unprotected_list,
        )
        .await;
        assert_error(&answer, "InvalidOperation", "unprotected channel");

        // A privileged (staff) owner of a server it did not create, last:
        // it changes the owner (S1 amendment 2026-11: the creator flag is
        // cleared as an owner change does; a creator is the next test)
        db.update_server(
            world.channel.server().expect("a server channel"),
            &revolt_database::PartialServer {
                owner_is_creator: Some(false),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("clear the creator flag");
        db.update_user(
            &world.owner.id,
            &PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("make the owner staff");
        assert!(
            db.fetch_user(&world.owner.id)
                .await
                .expect("owner")
                .privileged
        );
        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &next,
        )
        .await;
        assert_error(&answer, "InvalidOperation", "privileged owner");

        assert_eq!(world.stored().await.version, 1);
        assert!(!world.is_seated(&world.newcomer).await);
    }

    /// S1 amendment 2026-11 ("staff owner"): a privileged owner of a server
    /// it created PUTs its next list like any owner, and the newcomer is
    /// seated. Control: the old `privileged` rule at step 5
    /// (InvalidOperation, version stays 1).
    #[test]
    fn a_privileged_creator_owner_puts_its_list() {
        crate::util::test::rt().block_on(Box::pin(a_privileged_creator_owner_puts_its_list_case()))
    }

    async fn a_privileged_creator_owner_puts_its_list_case() {
        let world = Box::pin(world()).await;
        let db = &world.harness.db;
        assert_eq!(
            db.fetch_server(world.channel.server().expect("a server channel"))
                .await
                .expect("the server")
                .owner_is_creator,
            Some(true),
            "harness servers come from Server::create"
        );
        db.update_user(
            &world.owner.id,
            &PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("make the owner staff");

        let answer = put(
            &world.harness,
            &world.owner_session,
            world.channel.id(),
            &world.growth(),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(world.stored().await.version, 2);
        assert!(world.is_seated(&world.newcomer).await);
    }

    /// Design 4.3 step 4: two different version + 1 lists PUT at once:
    /// exactly one lands, the other is refused, round after round. The
    /// version compare-and-set is the equivocation guard (run on MONGODB,
    /// where the two transactions really overlap).
    ///
    /// S2: the lists leave out the blind member (who lost ViewChannel), so
    /// round 1 unseats them, with the reason step 4d requires. Kept on the
    /// lists, the post-claim reconcile (S2-D12) would release them after
    /// round 1 and every later list would be refused as naming a removed
    /// user (C1), which is not what this test is about.
    #[test]
    fn racing_next_lists_exactly_one_wins() {
        crate::util::test::rt().block_on(Box::pin(racing_next_lists_exactly_one_wins_case()))
    }

    async fn racing_next_lists_exactly_one_wins_case() {
        const ROUNDS: usize = 4;
        let world = Box::pin(world()).await;
        let mut candidates = Vec::new();
        for _ in 0..ROUNDS * 2 {
            let (_, _, user) = world.harness.new_user().await;
            world.harness.join_server(&world.server, &user).await;
            candidates.push(user);
        }

        let mut seated: Vec<String> = world
            .seated()
            .into_iter()
            .filter(|user_id| *user_id != world.blind.id)
            .collect();
        for round in 0..ROUNDS {
            let version = round as i64 + 2;
            let lists: Vec<v0::DataSeatList> = (0..2)
                .map(|side| {
                    let mut seats: Vec<&String> = seated.iter().collect();
                    seats.push(&candidates[round * 2 + side].id);
                    world.list(version, &seats)
                })
                .collect();

            let (first, second) = rocket::tokio::join!(
                put_with_reason(
                    &world.harness,
                    &world.owner_session,
                    world.channel.id(),
                    &lists[0],
                    Some("race"),
                ),
                put_with_reason(
                    &world.harness,
                    &world.owner_session,
                    world.channel.id(),
                    &lists[1],
                    Some("race"),
                ),
            );

            let answers = [&first, &second];
            let winners: Vec<usize> = (0..2)
                .filter(|side| answers[*side].0 == Status::Ok)
                .collect();
            assert_eq!(
                winners.len(),
                1,
                "round {}: {:?} / {:?}",
                round,
                first,
                second
            );
            let winner = winners[0];
            let loser = 1 - winner;
            assert_error(answers[loser], "FailedValidation", "racing loser");

            let stored = world.stored().await;
            assert_eq!(stored.version, version, "round {}", round);
            assert_eq!(stored.body, lists[winner].body, "round {}", round);
            assert!(world.is_seated(&candidates[round * 2 + winner]).await);
            assert!(!world.is_seated(&candidates[round * 2 + loser]).await);

            seated.push(candidates[round * 2 + winner].id.clone());
        }
    }

    /// One caller of the decision-18 matrix
    struct Caller {
        class: &'static str,
        session: Session,
    }

    struct Hidden {
        harness: TestHarness,
        /// A member with a bound session, a bot and a member with an
        /// unbound session, all members of the hidden channels' server
        callers: Vec<Caller>,
        /// Owner of the hidden channels, who can view them
        owner_session: Session,
        /// The stored genesis list of `hidden_protected`
        genesis: v0::DataSeatList,
        hidden_protected: Channel,
        hidden_unprotected: Channel,
        deleted_id: String,
        missing_id: String,
    }

    async fn deny_view(harness: &TestHarness, channel: &Channel) -> Channel {
        let mut channel = channel.clone();
        channel
            .update(
                &harness.db,
                PartialChannel {
                    default_permissions: Some(OverrideField {
                        a: 0,
                        d: ChannelPermission::ViewChannel as i64,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny view");
        channel
    }

    async fn hidden() -> Hidden {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, bot_session, bot) = harness.new_user().await;
        let (_, unbound_session, unbound) = harness.new_user().await;

        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[])
            .await;
        let hidden_protected = deny_view(&harness, &protected.channel).await;
        let hidden_unprotected = harness.new_channel(&protected.server).await;
        let hidden_unprotected = deny_view(&harness, &hidden_unprotected).await;

        for user in [&member, &bot, &unbound] {
            harness.join_server(&protected.server, user).await;
        }
        harness
            .new_e2ee_device(&member, &member_session.id, MEMBER_DEVICE_SEED)
            .await;
        harness
            .new_e2ee_device(&unbound, &Ulid::new().to_string(), MEMBER_DEVICE_SEED + 1)
            .await;
        db.update_user(
            &bot.id,
            &PartialUser {
                bot: Some(BotInformation {
                    owner: owner.id.clone(),
                }),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("make the bot a bot");
        let bot = db.fetch_user(&bot.id).await.expect("the bot");
        assert!(bot.bot.is_some());

        for user in [&member, &bot, &unbound] {
            for channel in [&hidden_protected, &hidden_unprotected] {
                let channel = db.fetch_channel(channel.id()).await.expect("the channel");
                assert!(
                    require_channel_access(db, user, &channel).await.is_err(),
                    "{} views {}",
                    user.id,
                    channel.id()
                );
            }
        }

        let (_, deleted_owner_session, deleted_owner) = harness.new_user().await;
        let deleted = harness
            .new_protected_channel(&deleted_owner, &deleted_owner_session, &[])
            .await;
        db.delete_channel(&deleted.channel)
            .await
            .expect("delete the channel");
        assert!(db.fetch_channel(deleted.channel.id()).await.is_err());

        Hidden {
            callers: vec![
                Caller {
                    class: "member",
                    session: member_session,
                },
                Caller {
                    class: "bot",
                    session: bot_session,
                },
                Caller {
                    class: "unbound",
                    session: unbound_session,
                },
            ],
            owner_session,
            genesis: protected.seat_list,
            hidden_protected,
            hidden_unprotected,
            deleted_id: deleted.channel.id().to_string(),
            missing_id: Ulid::new().to_string(),
            harness,
        }
    }

    /// Decision 18 (W2): for every caller class, a channel the caller
    /// cannot view (protected or not) and a deleted channel answer EXACTLY
    /// as a channel id the server never held, the full body (`location`
    /// included) and status, and that answer is this route's own 404.
    /// Control: the protected check moved above the access check.
    async fn non_viewers_answer_as_a_missing_channel() {
        let fixture = Box::pin(hidden()).await;
        let e2ee = revolt_config::config().await.features.e2ee_enabled;

        // The hidden protected channel is real: its owner's byte-identical
        // re-PUT of the genesis list is served (or gated with E2EE off)
        let owner = put(
            &fixture.harness,
            &fixture.owner_session,
            fixture.hidden_protected.id(),
            &fixture.genesis,
        )
        .await;
        if e2ee {
            let value = assert_ok(&owner, "hidden owner");
            assert_eq!(value["list"]["body"], fixture.genesis.body.as_str());
        } else {
            assert_feature_disabled(&owner, "e2ee", "hidden owner");
        }

        // A malformed list too: the access answer comes before validation
        let mut garbage = fixture.genesis.clone();
        garbage.body = "garbage".to_string();

        for caller in &fixture.callers {
            for data in [&fixture.genesis, &garbage] {
                let missing =
                    put(&fixture.harness, &caller.session, &fixture.missing_id, data).await;
                assert_eq!(
                    missing.0,
                    Status::NotFound,
                    "{}: {:?}",
                    caller.class,
                    missing
                );
                let value = assert_error(&missing, "NotFound", caller.class);
                assert!(
                    value.get("location").is_none(),
                    "{}: the body must not carry the error location: {}",
                    caller.class,
                    missing.1
                );

                for (target, channel_id) in [
                    ("hidden protected", fixture.hidden_protected.id()),
                    ("hidden unprotected", fixture.hidden_unprotected.id()),
                    ("deleted", fixture.deleted_id.as_str()),
                ] {
                    let answer = put(&fixture.harness, &caller.session, channel_id, data).await;
                    assert_eq!(answer, missing, "{} {}", caller.class, target);
                }
            }
        }
    }

    #[test]
    fn non_viewers_answer_as_a_missing_channel_with_every_flag_on() {
        crate::util::test::rt().block_on(Box::pin(non_viewers_answer_as_a_missing_channel()))
    }

    #[test]
    fn non_viewers_answer_as_a_missing_channel_with_e2ee_off() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            non_viewers_answer_as_a_missing_channel().await
        }))
    }

    #[test]
    fn non_viewers_answer_as_a_missing_channel_with_growth_off() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            non_viewers_answer_as_a_missing_channel().await
        }))
    }

    // --- the signer continuity rule ------------------------------------------

    /// The owner and the member who can view the channel, signed by `device`
    /// at `version`. The blind member is left out: they lost ViewChannel, so
    /// the first list that lands unseats them (with the reason
    /// [`put_rule`] sends) instead of the reconcile after it releasing them
    /// and every later list being refused for naming a removed user.
    fn same_seats(world: &World, device: &TestE2EEDevice, version: i64) -> v0::DataSeatList {
        let mut seats = vec![&world.owner.id, &world.member.id];
        seats.sort();
        device.seat_list(world.channel.id(), version, FIXTURE_DEVICE_CAP, &seats)
    }

    /// [`put`] with a removal reason, which the list that unseats the blind
    /// member needs and every other list ignores
    async fn put_rule(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
        data: &v0::DataSeatList,
    ) -> (Status, String) {
        put_with_reason(harness, session, channel_id, data, Some("lost access")).await
    }

    #[track_caller]
    fn assert_put_ok(answer: &(Status, String), case: &str) {
        assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
    }

    #[track_caller]
    fn assert_put_not_owner(answer: &(Status, String), case: &str) {
        assert_eq!(answer.0, Status::Forbidden, "{}: {}", case, answer.1);
        let body: Value = serde_json::from_str(&answer.1).expect("a JSON error");
        assert_eq!(body["type"], "NotOwner", "{}: {}", case, answer.1);
    }

    /// A second device of the owner, bound to the owner's session
    async fn second_device(world: &World) -> TestE2EEDevice {
        world
            .harness
            .new_e2ee_device(&world.owner, &world.owner_session.id, NEW_OWNER_DEVICE_SEED)
            .await
    }

    /// The owner's list with the handover statement, then the target's
    /// first list with none: versions 2 and 3
    async fn move_key(world: &World, to: &TestE2EEDevice) {
        let channel_id = world.channel.id();
        let mut moving = same_seats(world, &world.owner_device, 2);
        moving.handover = Some(world.owner_device.handover_to(channel_id, to));
        assert_put_ok(
            &put_rule(&world.harness, &world.owner_session, channel_id, &moving).await,
            "the list carrying the statement",
        );
        assert_put_ok(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(world, to, 3),
            )
            .await,
            "the target's first list",
        );
    }

    /// The route passes the directory facts to the driver's rule: the PUT
    /// calls `put_seat_list_as` with the caller the validation read, never
    /// the form that reads no directory
    #[test]
    fn the_put_hands_the_directory_facts_to_the_driver() {
        let source = include_str!("seats_put.rs");
        let route = &source[..source.find("#[cfg(test)]").expect("the test module")];
        assert_eq!(route.matches(".put_seat_list_as(").count(), 1);
        assert_eq!(route.matches(".put_seat_list_unchecked(").count(), 0);
        assert_eq!(route.matches("Some(&validated.caller)").count(), 1);
    }

    /// Moving the ownership key through the route: before the move another
    /// device of the owner is refused; the owner's list with the statement
    /// and then the target's first list with none both land; afterwards the
    /// old signer device is the one refused. Control: drop rule (c).
    #[test]
    fn moving_the_ownership_key_completes_through_the_route() {
        crate::util::test::rt().block_on(Box::pin(
            moving_the_ownership_key_completes_through_the_route_case(),
        ))
    }

    async fn moving_the_ownership_key_completes_through_the_route_case() {
        let world = world().await;
        let channel_id = world.channel.id();
        let second = second_device(&world).await;

        assert_put_not_owner(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &second, 2),
            )
            .await,
            "another device, the signer registered",
        );
        assert_eq!(world.stored().await.version, 1);

        move_key(&world, &second).await;
        let stored = world.stored().await;
        assert_eq!(stored.version, 3);
        assert_eq!(stored.signer_device_id, second.device_id);
        assert_eq!(stored.handovers.len(), 1);
        assert_eq!(stored.handover_floor, 0);

        assert_put_not_owner(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &world.owner_device, 4),
            )
            .await,
            "the old signer device after the move",
        );
        assert_eq!(world.stored().await.version, 3);
    }

    /// The stale statement through the route: the owner hands over to a
    /// second device, that device's session ends, the owner's first device
    /// recovers (which sets the floor), and the second device, registered
    /// again, is refused, also after the owner's next ordinary list.
    /// Controls: never set the floor; do not carry it.
    #[test]
    fn a_handover_target_is_refused_after_the_owner_recovered() {
        crate::util::test::rt().block_on(Box::pin(
            a_handover_target_is_refused_after_the_owner_recovered_case(),
        ))
    }

    async fn a_handover_target_is_refused_after_the_owner_recovered_case() {
        let world = world().await;
        let db = &world.harness.db;
        let channel_id = world.channel.id();
        let second = second_device(&world).await;
        move_key(&world, &second).await;

        assert!(db
            .delete_e2ee_device(&world.owner.id, &second.device_id)
            .await
            .expect("the identity delete"));
        assert_put_ok(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &world.owner_device, 4),
            )
            .await,
            "the recovery",
        );
        let stored = world.stored().await;
        assert_eq!(stored.signer_device_id, world.owner_device.device_id);
        assert_eq!(stored.handovers.len(), 1);
        assert_eq!(stored.handover_floor, 1);

        db.insert_e2ee_identity(&second.identity)
            .await
            .expect("the device registers again");
        assert_put_not_owner(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &second, 5),
            )
            .await,
            "the old target, registered again",
        );

        assert_put_ok(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &world.owner_device, 5),
            )
            .await,
            "the owner's next ordinary list",
        );
        assert_eq!(world.stored().await.handover_floor, 1);
        assert_put_not_owner(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &second, 6),
            )
            .await,
            "the old target, after the next ordinary list",
        );
        assert_eq!(world.stored().await.version, 5);
    }

    /// A device registered under the signer's device id with another key is
    /// not the signer and not a recovering device: its correctly signed list
    /// is refused. Control: match the stored signer by device id alone.
    #[test]
    fn the_signer_device_id_under_another_key_is_refused() {
        crate::util::test::rt().block_on(Box::pin(
            the_signer_device_id_under_another_key_is_refused_case(),
        ))
    }

    async fn the_signer_device_id_under_another_key_is_refused_case() {
        let world = world().await;
        let db = &world.harness.db;
        let channel_id = world.channel.id();

        assert!(db
            .delete_e2ee_device(&world.owner.id, &world.owner_device.device_id)
            .await
            .expect("the identity delete"));
        let rekeyed = TestE2EEDevice::new(
            &world.owner.id,
            &world.owner_device.device_id,
            0x41,
            &world.owner_session.id,
        );
        db.insert_e2ee_identity(&rekeyed.identity)
            .await
            .expect("the re-keyed identity");

        assert_put_not_owner(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &rekeyed, 2),
            )
            .await,
            "the signer's device id under another key",
        );
        assert_eq!(world.stored().await.version, 1);
    }

    /// `recovery_signer_rule` off: another registered device of the owner
    /// publishes the next list as it did before the rule, and the floor is
    /// still written (here 0, the length of an empty chain)
    #[test]
    fn with_the_signer_rule_off_another_owner_device_publishes_as_before() {
        crate::util::test::rt().block_on(Box::pin(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.recovery_signer_rule = false;
            })
            .await;

            let world = world().await;
            let second = second_device(&world).await;
            assert_put_ok(
                &put_rule(
                    &world.harness,
                    &world.owner_session,
                    world.channel.id(),
                    &same_seats(&world, &second, 2),
                )
                .await,
                "another device, rule off",
            );
            let stored = world.stored().await;
            assert_eq!(stored.signer_device_id, second.device_id);
            assert_eq!(stored.handover_floor, 0);
        }))
    }

    /// A privileged (staff) account gets nothing from the rule: with the
    /// owner made staff, another of its devices is refused while the signer
    /// device is registered, exactly as for any owner, and the signer
    /// device's own list then lands. Control: let a privileged caller past
    /// the rule.
    #[test]
    fn a_privileged_owner_gets_nothing_from_the_signer_rule() {
        crate::util::test::rt().block_on(Box::pin(
            a_privileged_owner_gets_nothing_from_the_signer_rule_case(),
        ))
    }

    async fn a_privileged_owner_gets_nothing_from_the_signer_rule_case() {
        let world = world().await;
        let db = &world.harness.db;
        let channel_id = world.channel.id();
        db.update_user(
            &world.owner.id,
            &PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("make the owner staff");
        let second = second_device(&world).await;

        assert_put_not_owner(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &second, 2),
            )
            .await,
            "another device of a staff owner, the signer registered",
        );
        assert_eq!(world.stored().await.version, 1);

        assert_put_ok(
            &put_rule(
                &world.harness,
                &world.owner_session,
                channel_id,
                &same_seats(&world, &world.owner_device, 2),
            )
            .await,
            "the signer device of a staff owner",
        );
        assert_eq!(world.stored().await.version, 2);
    }

    /// The closure of the recovery through the route, on a v2 channel whose
    /// stored authority lists the signer device and a second device. The
    /// signer device is no longer registered. A third, unlisted device of
    /// the owner is refused while the listed device is registered (that
    /// device recovers the channel itself); once the listed device is
    /// removed from the account, the same list from the unlisted device
    /// lands. Control: drop the closure.
    #[test]
    fn an_unlisted_device_recovers_only_once_the_listed_device_is_removed() {
        crate::util::test::rt().block_on(Box::pin(async {
            formats_v2_on().await;
            an_unlisted_device_recovers_only_once_the_listed_device_is_removed_case().await
        }))
    }

    async fn an_unlisted_device_recovers_only_once_the_listed_device_is_removed_case() {
        let world = Box::pin(v2_world()).await;
        let db = &world.harness.db;
        let channel_id = world.channel.id();
        let unlisted = world
            .harness
            .new_e2ee_device(&world.owner, &world.owner_session.id, MEMBER_DEVICE_SEED)
            .await;
        let recovery = world.growth(&unlisted, &world.first);

        // The signer registered: no recovery at all
        assert_put_not_owner(
            &put_rule(&world.harness, &world.owner_session, channel_id, &recovery).await,
            "an unlisted device, the signer registered",
        );

        assert!(db
            .delete_e2ee_device(&world.owner.id, &world.owner_device.device_id)
            .await
            .expect("the signer's identity delete"));
        assert_put_not_owner(
            &put_rule(&world.harness, &world.owner_session, channel_id, &recovery).await,
            "an unlisted device while the listed device is registered",
        );
        assert_eq!(world.stored().await.version, 1);

        assert!(db
            .delete_e2ee_device(&world.owner.id, &world.second_device.device_id)
            .await
            .expect("the listed device's identity delete"));
        assert_put_ok(
            &put_rule(&world.harness, &world.owner_session, channel_id, &recovery).await,
            "the unlisted device once the listed device is removed",
        );
        let stored = world.stored().await;
        assert_eq!(stored.version, 2);
        assert_eq!(stored.signer_device_id, unlisted.device_id);
        assert_eq!(stored.handover_floor, 0, "the stored chain is empty");
    }

    // -----------------------------------------------------------------------
    // Channels of a Protected server
    // -----------------------------------------------------------------------

    /// Make the channel's entitlement follow its server; no driver method
    /// of this release writes such a row
    async fn follow_server(world: &V2World) {
        let channel_id = world.channel.id();
        match &world.harness.db {
            Database::Reference(reference) => {
                reference
                    .channel_entitlements
                    .lock()
                    .await
                    .values_mut()
                    .find(|entitlement| entitlement.channel_id == channel_id)
                    .expect("the entitlement")
                    .server_scope = true;
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let written = mongo
                    .col::<Document>("channel_entitlements")
                    .update_one(
                        doc! { "channel_id": channel_id },
                        doc! { "$set": { "server_scope": true } },
                    )
                    .await
                    .expect("raw write");
                assert_eq!(written.matched_count, 1);
            }
        }
    }

    /// The owner device's list of `seats` at `version`, carrying `authority`
    fn owner_list(
        world: &V2World,
        version: i64,
        seats: &[&str],
        authority: &v0::SignedAuthority,
    ) -> v0::DataSeatList {
        V2List {
            channel_id: world.channel.id(),
            version,
            signer_user_id: &world.owner.id,
            signer_device_id: &world.owner_device.device_id,
            key: &world.owner_device.signing_key,
            seats,
            salt: SALT,
            authority,
        }
        .signed()
    }

    /// The next authority of the channel: only the owner device is left
    fn one_device(world: &V2World) -> v0::SignedAuthority {
        authority(
            world.channel.id(),
            &world.owner.id,
            &world.owner_device.device_id,
            &[(
                world.owner_device.device_id.as_str(),
                &world.owner_device.signing_key,
            )],
            Some(&world.first),
            &world.owner_device.signing_key,
        )
    }

    /// [`put`] with a removal reason and `X-Protected-Server` as given
    async fn put_aware(
        world: &V2World,
        data: &v0::DataSeatList,
        header: Option<&str>,
    ) -> (Status, String) {
        let mut request = world
            .harness
            .client
            .put(format!("/channels/{}/seats", world.channel.id()))
            .header(ContentType::JSON)
            .header(Header::new(
                "x-session-token",
                world.owner_session.token.clone(),
            ))
            .header(Header::new("X-Audit-Log-Reason", "left the team"))
            .body(serde_json::to_string(data).expect("JSON"));
        if let Some(header) = header {
            request = request.header(Header::new("X-Protected-Server", header.to_string()));
        }
        let response = request.dispatch().await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    #[track_caller]
    fn assert_put_invalid_operation(answer: &(Status, String), case: &str) {
        assert_eq!(answer.0, Status::BadRequest, "{}: {}", case, answer.1);
        let body: Value = serde_json::from_str(&answer.1).expect("a JSON error");
        assert_eq!(body["type"], "InvalidOperation", "{}: {}", case, answer.1);
    }

    /// In a Protected server a list that changes the owner's devices needs
    /// `X-Protected-Server: 1`, and no other value does. Without it a list
    /// with the stored devices, the retry of a list that landed and a
    /// removal still land; with it a list still seats nobody. Control: drop
    /// `refuse_unaware_device_change` from the route.
    #[test]
    fn a_protected_server_device_change_needs_the_header() {
        crate::util::test::rt().block_on(Box::pin(async {
            formats_v2_on().await;
            a_protected_server_device_change_needs_the_header_case().await
        }))
    }

    async fn a_protected_server_device_change_needs_the_header_case() {
        let world = Box::pin(v2_world()).await;
        follow_server(&world).await;
        let both = [world.owner.id.as_str(), world.member.id.as_str()];
        let changed = one_device(&world);
        let before = world.stored().await;

        for header in [None, Some("0"), Some("true"), Some("")] {
            assert_put_invalid_operation(
                &put_aware(&world, &owner_list(&world, 2, &both, &changed), header).await,
                "changed devices",
            );
        }
        assert_put_invalid_operation(
            &put_aware(
                &world,
                &world.growth(&world.owner_device, &world.first),
                Some("1"),
            )
            .await,
            "a list that adds the newcomer",
        );
        assert_eq!(world.stored().await, before);

        assert_put_ok(
            &put_aware(&world, &owner_list(&world, 2, &both, &world.first), None).await,
            "the stored devices",
        );
        let landed = owner_list(&world, 3, &both, &changed);
        assert_put_ok(
            &put_aware(&world, &landed, Some("1")).await,
            "changed devices with the header",
        );
        assert_put_ok(
            &put_aware(&world, &landed, None).await,
            "the retry of the list that landed",
        );
        assert_eq!(world.stored().await.version, 3);
        assert_put_ok(
            &put_aware(
                &world,
                &owner_list(&world, 4, &[world.owner.id.as_str()], &changed),
                None,
            )
            .await,
            "a list that only removes the member",
        );
        assert_eq!(world.stored().await.version, 4);
    }

    /// A handover counts as a change of the owner's devices until it is in
    /// the stored chain. Control: only the authority compared.
    #[test]
    fn a_handover_is_a_change_of_the_owners_devices() {
        let handover = |body: &str| SignedHandover {
            body: body.to_string(),
            signature: "signature".to_string(),
        };
        let list = |handover: Option<SignedHandover>| SeatListSubmission {
            body: String::new(),
            signature: String::new(),
            signer_device_id: String::new(),
            handover,
            authority: None,
        };
        let stored = SeatList {
            id: "channel".to_string(),
            version: 1,
            body: String::new(),
            signer_user_id: String::new(),
            signer_device_id: String::new(),
            signature: String::new(),
            handovers: vec![handover("one")],
            updated_at: Timestamp::now_utc(),
            authority: None,
            handover_floor: 0,
        };

        assert!(!changes_owner_devices(&list(None), None));
        assert!(!changes_owner_devices(&list(None), Some(&stored)));
        assert!(changes_owner_devices(&list(Some(handover("one"))), None));
        assert!(changes_owner_devices(
            &list(Some(handover("two"))),
            Some(&stored)
        ));
        assert!(!changes_owner_devices(
            &list(Some(handover("one"))),
            Some(&stored)
        ));
    }

    /// An ordinary channel takes changed owner devices without the header,
    /// as before. Control: refuse the change in every channel.
    #[test]
    fn an_ordinary_device_change_needs_no_header() {
        crate::util::test::rt().block_on(Box::pin(async {
            formats_v2_on().await;
            let world = Box::pin(v2_world()).await;
            let both = [world.owner.id.as_str(), world.member.id.as_str()];
            assert_put_ok(
                &put_aware(
                    &world,
                    &owner_list(&world, 2, &both, &one_device(&world)),
                    None,
                )
                .await,
                "changed devices in an ordinary channel",
            );
            assert_eq!(world.stored().await.version, 2);
        }))
    }

    // -----------------------------------------------------------------------
    // The switch of Protected servers
    // -----------------------------------------------------------------------

    /// What `can_create_protected_servers` needs, besides good settings
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Switch {
        Servers,
        Enabled,
        FormatsV2,
        HistorySetting,
        E2ee,
        MediaE2ee,
    }

    /// Every switch on except `off`
    async fn all_on_but(off: Option<Switch>) {
        revolt_config::overwrite_config(|settings| {
            let on = |switch| off != Some(switch);
            settings.features.e2ee_enabled = on(Switch::E2ee);
            settings.features.media_e2ee_enabled = on(Switch::MediaE2ee);
            let protected = &mut settings.features.protected_channels;
            protected.servers = on(Switch::Servers);
            protected.enabled = on(Switch::Enabled);
            protected.formats_v2 = on(Switch::FormatsV2);
            protected.history_setting = on(Switch::HistorySetting);
        })
        .await;
        let features = revolt_config::config().await.features;
        assert_eq!(features.can_create_protected_servers(), off.is_none());
    }

    /// An ordinary protected channel seating the owner and `member`, with v2
    /// lists or (while `formats_v2` is off, which takes no v2 channel) v1
    /// ones. `newcomer` and `late` have joined.
    struct Switched {
        harness: TestHarness,
        server: Server,
        channel: Channel,
        owner: User,
        session: Session,
        device: TestE2EEDevice,
        member: User,
        newcomer: User,
        late: User,
        /// The authority of the v2 lists: both devices of the owner
        first: Option<v0::SignedAuthority>,
    }

    async fn switched(v2: bool) -> Switched {
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, _, member) = harness.new_user().await;
        let (_, _, newcomer) = harness.new_user().await;
        let (_, _, late) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        harness
            .grant_entitlement(&channel, FIXTURE_SLOT_CAP, None)
            .await;
        for user in [&member, &newcomer, &late] {
            harness.join_server(&server, user).await;
        }
        let device = harness
            .new_e2ee_device(&owner, &session.id, OWNER_DEVICE_SEED)
            .await;
        let second_device = harness
            .new_e2ee_device(&owner, &session.id, NEW_OWNER_DEVICE_SEED)
            .await;
        let first = v2.then(|| {
            authority(
                channel.id(),
                &owner.id,
                &device.device_id,
                &[
                    (device.device_id.as_str(), &device.signing_key),
                    (second_device.device_id.as_str(), &second_device.signing_key),
                ],
                None,
                &device.signing_key,
            )
        });

        let mut world = Switched {
            harness,
            server,
            channel,
            owner,
            session,
            device,
            member,
            newcomer,
            late,
            first,
        };
        let genesis = world.list(1, &[&world.member], FIXTURE_DEVICE_CAP);
        world
            .harness
            .protect_with_db(
                &world.channel,
                &v0::DataProtectChannel {
                    seat_list: genesis,
                    wipe_history: None,
                },
            )
            .await;
        world.channel = world
            .harness
            .db
            .fetch_channel(world.channel.id())
            .await
            .expect("the channel");
        world
    }

    impl Switched {
        /// The owner device's list of the owner and `more`
        fn list(&self, version: i64, more: &[&User], device_cap: u32) -> v0::DataSeatList {
            self.list_with(version, more, device_cap, self.first.as_ref())
        }

        fn list_with(
            &self,
            version: i64,
            more: &[&User],
            device_cap: u32,
            authority: Option<&v0::SignedAuthority>,
        ) -> v0::DataSeatList {
            let mut seats = vec![self.owner.id.as_str()];
            seats.extend(more.iter().map(|user| user.id.as_str()));
            match authority {
                Some(authority) => V2List {
                    channel_id: self.channel.id(),
                    version,
                    signer_user_id: &self.owner.id,
                    signer_device_id: &self.device.device_id,
                    key: &self.device.signing_key,
                    seats: &seats,
                    salt: SALT,
                    authority,
                }
                .signed_with(device_cap, None, SeatListPreHistory::Kept),
                None => self
                    .device
                    .seat_list(self.channel.id(), version, device_cap, &seats),
            }
        }

        /// The next authority: only the signing device is left
        fn one_device(&self) -> v0::SignedAuthority {
            authority(
                self.channel.id(),
                &self.owner.id,
                &self.device.device_id,
                &[(self.device.device_id.as_str(), &self.device.signing_key)],
                self.first.as_ref(),
                &self.device.signing_key,
            )
        }

        /// PUT `data` from an app that knows Protected servers, with a
        /// removal reason
        async fn put(&self, data: &v0::DataSeatList) -> (Status, String) {
            let response = self
                .harness
                .client
                .put(format!("/channels/{}/seats", self.channel.id()))
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", self.session.token.clone()))
                .header(Header::new("X-Audit-Log-Reason", "left the team"))
                .header(Header::new("X-Protected-Server", "1"))
                .body(serde_json::to_string(data).expect("JSON"))
                .dispatch()
                .await;
            let status = response.status();
            (status, response.into_string().await.unwrap_or_default())
        }

        async fn stored(&self) -> SeatList {
            self.harness
                .db
                .fetch_seat_list(self.channel.id())
                .await
                .expect("read")
                .expect("a stored list")
        }

        async fn seat(&self, user: &User) -> Option<ChannelSeat> {
            self.harness
                .db
                .fetch_channel_seats(self.channel.id())
                .await
                .expect("read")
                .into_iter()
                .find(|seat| seat.user_id == user.id)
        }

        async fn is_seated(&self, user: &User) -> bool {
            self.seat(user).await.is_some_and(|seat| seat.is_active())
        }

        /// Turn the server into a Protected one the channel follows, with
        /// room for ten people. Only a new server is made that way, so its
        /// rows are written directly.
        async fn protect_server(&self) {
            self.protect_server_with(None).await
        }

        /// [`Switched::protect_server`], where the channel's entitlement
        /// names `device_cap` devices per person; without it the config
        /// decides
        async fn protect_server_with(&self, device_cap: Option<u32>) {
            let server_id = self.server.id.as_str();
            let channel_id = self.channel.id();
            match &self.harness.db {
                Database::Reference(reference) => {
                    reference
                        .servers
                        .lock()
                        .await
                        .get_mut(server_id)
                        .expect("the server")
                        .protected_mode = true;
                    let mut entitlements = reference.channel_entitlements.lock().await;
                    let entitlement = entitlements
                        .values_mut()
                        .find(|entitlement| entitlement.channel_id == channel_id)
                        .expect("the entitlement");
                    entitlement.server_scope = true;
                    entitlement.device_cap = device_cap;
                }
                Database::MongoDb(mongo) => {
                    use revolt_database::mongodb::bson::{doc, Document};

                    let mut scope = doc! { "server_scope": true };
                    if let Some(device_cap) = device_cap {
                        scope.insert("device_cap", i64::from(device_cap));
                    }
                    for (collection, filter, fields) in [
                        (
                            "servers",
                            doc! { "_id": server_id },
                            doc! { "protected_mode": true },
                        ),
                        (
                            "channel_entitlements",
                            doc! { "channel_id": channel_id },
                            scope,
                        ),
                    ] {
                        let written = mongo
                            .col::<Document>(collection)
                            .update_one(filter, doc! { "$set": fields })
                            .await
                            .expect("raw write");
                        assert_eq!(written.matched_count, 1, "{collection}");
                    }
                }
            }
            self.harness
                .db
                .upsert_server_grant(
                    server_id,
                    10,
                    device_cap.unwrap_or(4),
                    "staff",
                    Timestamp::now_utc(),
                )
                .await
                .expect("the grant");
        }

        /// Release the owner's own seat, which no route does
        async fn release_the_owner(&self) {
            let mut seat = self.seat(&self.owner).await.expect("the owner's seat");
            seat.released_at = Some(Timestamp::now_utc());
            match &self.harness.db {
                Database::Reference(reference) => {
                    reference
                        .channel_seats
                        .lock()
                        .await
                        .insert(seat.id.clone(), seat);
                }
                Database::MongoDb(mongo) => {
                    use revolt_database::mongodb::bson::doc;

                    let written = mongo
                        .col::<ChannelSeat>("channel_seats")
                        .replace_one(doc! { "_id": &seat.id }, &seat)
                        .await
                        .expect("raw write");
                    assert_eq!(written.matched_count, 1);
                }
            }
            assert!(!self.is_seated(&self.owner).await);
        }
    }

    /// With `off` switched off: an ordinary protected channel behaves as it
    /// did before Protected servers. In a Protected server a list that adds
    /// someone is refused; the retry of the stored list, a change of the
    /// owner's devices and a removal land. E2EE itself is another matter: off,
    /// it stops every list everywhere, as before.
    async fn with_a_switch_off(off: Switch) {
        all_on_but(Some(off)).await;
        let world = switched(off != Switch::FormatsV2).await;
        let (member, newcomer, late) = (&world.member, &world.newcomer, &world.late);

        // The ordinary channel
        let added = world.list(2, &[member, newcomer], FIXTURE_DEVICE_CAP);
        let answer = world.put(&added).await;
        let ordinary = match off {
            Switch::E2ee => Some("e2ee"),
            Switch::Enabled => Some("protected_channels"),
            _ => None,
        };
        match ordinary {
            Some(feature) => assert_feature_disabled(&answer, feature, "ordinary"),
            None => assert_put_ok(&answer, "ordinary"),
        }
        assert_eq!(world.is_seated(newcomer).await, ordinary.is_none());

        world.protect_server().await;
        let before = world.stored().await;
        let seated: Vec<&User> = if ordinary.is_none() {
            vec![member, newcomer]
        } else {
            vec![member]
        };
        let mut version = before.version + 1;

        let mut more = seated.clone();
        more.push(late);
        let answer = world
            .put(&world.list(version, &more, FIXTURE_DEVICE_CAP))
            .await;
        let refusal = if off == Switch::E2ee {
            "e2ee"
        } else {
            "protected_servers"
        };
        assert_feature_disabled(&answer, refusal, "a list that adds someone");
        // Someone else going does not make room for it
        let answer = world
            .put(&world.list(version, &[late], FIXTURE_DEVICE_CAP))
            .await;
        assert_feature_disabled(&answer, refusal, "one person for another");
        assert_eq!(world.stored().await, before);
        assert!(!world.is_seated(late).await);
        assert!(world.is_seated(member).await);

        let retry = world.list(before.version, &seated, FIXTURE_DEVICE_CAP);
        assert_eq!(retry.body, before.body);
        if off == Switch::E2ee {
            assert_feature_disabled(&world.put(&retry).await, "e2ee", "a retry");
            return;
        }
        assert_put_ok(&world.put(&retry).await, "the stored list again");
        assert_eq!(world.stored().await, before);

        let mut devices = world.first.clone();
        if world.first.is_some() {
            devices = Some(world.one_device());
            let repair = world.list_with(version, &seated, FIXTURE_DEVICE_CAP, devices.as_ref());
            assert_put_ok(&world.put(&repair).await, "the owner's devices");
            version += 1;
        }
        let removal = world.list_with(version, &[], FIXTURE_DEVICE_CAP, devices.as_ref());
        assert_put_ok(&world.put(&removal).await, "a removal");
        assert_eq!(world.stored().await.version, version);
        assert!(!world.is_seated(member).await);
    }

    // Controls of the six tests below: ask only `require_protected_growth`
    // for a Protected server (all but the `enabled` and `e2ee` cases land a
    // list that adds someone); ask the new switch in every channel (their
    // ordinary channel is refused); refuse in the route whatever the list
    // does (retry, devices and removal are refused); hand on the driver's own
    // answer (it names `protected_channels`).

    #[test]
    fn with_servers_off_no_list_adds_anyone_to_a_protected_server() {
        crate::util::test::rt().block_on(Box::pin(with_a_switch_off(Switch::Servers)))
    }

    #[test]
    fn with_enabled_off_no_list_adds_anyone_to_a_protected_server() {
        crate::util::test::rt().block_on(Box::pin(with_a_switch_off(Switch::Enabled)))
    }

    #[test]
    fn with_formats_v2_off_no_list_adds_anyone_to_a_protected_server() {
        crate::util::test::rt().block_on(Box::pin(with_a_switch_off(Switch::FormatsV2)))
    }

    #[test]
    fn with_history_setting_off_no_list_adds_anyone_to_a_protected_server() {
        crate::util::test::rt().block_on(Box::pin(with_a_switch_off(Switch::HistorySetting)))
    }

    #[test]
    fn with_e2ee_off_no_list_lands_anywhere() {
        crate::util::test::rt().block_on(Box::pin(with_a_switch_off(Switch::E2ee)))
    }

    #[test]
    fn with_media_e2ee_off_no_list_adds_anyone_to_a_protected_server() {
        crate::util::test::rt().block_on(Box::pin(with_a_switch_off(Switch::MediaE2ee)))
    }

    /// Everything on: a list adds someone, who takes a seat of the server.
    /// Its device cap must be the server's, not the one of the config: a
    /// lower one is refused there, and still taken in an ordinary channel.
    /// Controls: `allow_claims` always `false`; drop the `device_cap`
    /// equality; ask for it in every channel; take the config's cap instead
    /// of the entitlement's.
    #[test]
    fn with_everything_on_a_list_adds_someone_under_the_servers_device_cap() {
        crate::util::test::rt().block_on(Box::pin(async {
            const SERVERS_CAP: u32 = 3;

            all_on_but(None).await;
            let world = switched(true).await;
            let (member, newcomer) = (&world.member, &world.newcomer);
            let default = revolt_config::config()
                .await
                .features
                .protected_channels
                .default_device_cap;
            assert_ne!(default, SERVERS_CAP);

            assert_put_ok(
                &world.put(&world.list(2, &[member], SERVERS_CAP - 1)).await,
                "a lower cap in an ordinary channel",
            );
            world.protect_server_with(Some(SERVERS_CAP)).await;
            for device_cap in [SERVERS_CAP - 1, SERVERS_CAP + 1, default, 0] {
                let answer = world
                    .put(&world.list(3, &[member, newcomer], device_cap))
                    .await;
                assert_eq!(answer.0, Status::BadRequest, "{device_cap}: {}", answer.1);
                assert_error(&answer, "FailedValidation", "another cap");
            }
            assert_eq!(world.stored().await.version, 2);

            assert_put_ok(
                &world
                    .put(&world.list(3, &[member, newcomer], SERVERS_CAP))
                    .await,
                "the server's cap",
            );
            assert!(world.is_seated(newcomer).await);
            let slots = world
                .harness
                .db
                .fetch_server_slots(&world.server.id)
                .await
                .expect("the slots");
            assert!(slots.iter().any(|slot| slot.user_id == newcomer.id));
        }))
    }

    /// The owner's own seat comes back with the owner's next list while the
    /// switch is off: it adds nobody, and no removal could land without it.
    /// Control: drop `adds_nobody` and, in `plan_seat_list_write`, the
    /// signer's exemption from `allow_claims`; either alone is enough.
    #[test]
    fn with_the_switch_off_a_removal_still_gives_the_owner_their_seat_back() {
        crate::util::test::rt().block_on(Box::pin(async {
            all_on_but(Some(Switch::Servers)).await;
            let world = switched(true).await;
            world.protect_server().await;
            world.release_the_owner().await;

            let answer = world
                .put(&world.list(2, &[&world.member, &world.late], FIXTURE_DEVICE_CAP))
                .await;
            assert_feature_disabled(&answer, "protected_servers", "with someone new");
            assert!(!world.is_seated(&world.owner).await);

            assert_put_ok(
                &world.put(&world.list(2, &[], FIXTURE_DEVICE_CAP)).await,
                "a removal",
            );
            assert!(world.is_seated(&world.owner).await);
            assert!(!world.is_seated(&world.member).await);
        }))
    }
}
