use std::collections::{HashMap, HashSet};

use iso8601_timestamp::{Duration, Timestamp};
use revolt_database::{
    composite_id_may_name, mls_text_rejoin_window_seconds, server_slots_used,
    util::permissions::perms, ChannelSeat, Database, Member, MlsGroup, MlsJoinIntent,
    ProtectedChannelRows, SeatList, Server, ServerProtection, ServerProtectionState, UnreadableRow,
    User,
};
use revolt_models::v0::{self, UserFlags};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::{serde::json::Json, State};

/// # Fetch Protected Server State
///
/// What protects a server, for its members: its kind, its grant, and one
/// entry per protected channel with what an app needs to join it and to see
/// that its list or its group moved.
///
/// Members only: a missing server and one the caller is not in get the same
/// 404. Channels the caller can't view are left out, and so are all of them
/// for someone without a seat in a Protected server. What is open in a
/// channel's group is told only to those seated in that channel.
///
/// A channel whose stored data can't be read has no entry: its id is in
/// `unreadable_channels`, and nothing is known about it, the caller's seat
/// included. If that leaves open whether the caller has a seat at all, the
/// request fails.
///
/// An ordinary server answers with `mode: "ordinary"` and its protected
/// channels, and has no seat numbers.
#[openapi(tag = "E2EE")]
#[get("/<target>/protected_state")]
pub async fn fetch_state(
    db: &State<Database>,
    user: User,
    target: String,
) -> Result<Json<v0::ResponseProtectedServerState>> {
    // At most 12 reads of this route's own, however many channels there are:
    // the server, the membership, the channels, their lists, groups, join
    // intents and seats, the grant, the slots, the owner, the caller's
    // devices, and the account of a lost signer (one for each such person
    // but the caller; in a server that was never handed on that is the owner
    // alone). Entitlements aren't needed.
    //
    // The reads are not of one moment, which is harmless. At worst an entry has
    // the list of just before a write and the group of just after it, and it
    // only says where to look: whatever an app does next is decided again by
    // the route it calls, on what is stored then. The channels' rows are read
    // with the seats last, so nobody is told what is open in a group after
    // their seat in it is gone.
    let (server, member) = server_as_member(db, &user, &target).await?;
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let (mut channels, unreadable) = db.fetch_readable_channels(&server.channels).await?;
    channels.retain(|channel| channel.is_protected());
    let ids: Vec<String> = channels
        .iter()
        .map(|channel| channel.id().to_string())
        .chain(unreadable)
        .collect();
    let mut rows = db.fetch_protected_channel_rows(&ids).await?;

    let self_seated = is_seated_somewhere(&rows, &user.id)?;
    let mut state = top_level(db, &server, self_seated).await?;
    if server.protected_mode && !self_seated {
        return Ok(Json(state));
    }

    // In the server's order. A channel left out here is not protected, is
    // gone, or can't be viewed.
    let mut viewed = Vec::new();
    for id in &server.channels {
        let Some(rows) = rows.remove(id) else {
            continue;
        };
        let Some(channel) = channels.iter().find(|channel| channel.id() == id) else {
            // Stored, but nobody can tell what it is. Every member has its
            // id from the server's own list.
            state.unreadable_channels.push(id.clone());
            continue;
        };
        // Every row it needs is given, so this reads nothing
        let mut query = perms(db, &user)
            .channel(channel)
            .server(&server)
            .member(&member);
        if calculate_channel_permissions(&mut query)
            .await
            .has_channel_permission(ChannelPermission::ViewChannel)
        {
            viewed.push((id, rows));
        }
    }

    let signers = Signers::read(db, &user, &viewed).await?;
    let window_start = rejoin_window_start().await;
    let mut answers = Vec::new();
    for (id, rows) in viewed {
        match channel_state(&user, id, rows, &signers, window_start) {
            Ok(answer) => answers.push(answer),
            Err(UnreadableRow) => state.unreadable_channels.push(id.clone()),
        }
    }
    state.channels = Some(answers);

    Ok(Json(state))
}

/// The server `server_id` and `user`'s membership of it. A missing server
/// and one they are not in are the same 404 from this one place, staff
/// included; any other failure is an error.
pub(super) async fn server_as_member(
    db: &Database,
    user: &User,
    server_id: &str,
) -> Result<(Server, Member)> {
    let found: Result<(Server, Member)> = async {
        let server = db.fetch_server(server_id).await?;
        let member = db.fetch_member(&server.id, &user.id).await?;
        Ok((server, member))
    }
    .await;

    found.map_err(|error| match error.error_type {
        ErrorType::NotFound => no_server(),
        _ => error,
    })
}

fn no_server() -> Error {
    create_error!(NotFound)
}

/// Whether `user` is seated in a channel of `server`
pub(super) async fn has_seat(db: &Database, user: &User, server: &Server) -> Result<bool> {
    Ok(db
        .fetch_channel_seats_for_user(&user.id)
        .await?
        .iter()
        .any(|seat| seat.is_active() && server.channels.contains(&seat.channel_id)))
}

/// Whether `user_id` is seated in one of the channels with these rows, by
/// channel id. An error if none of the seats that could be read is theirs and
/// one that could not may be: "not seated" is never a guess.
fn is_seated_somewhere(
    rows: &HashMap<String, ProtectedChannelRows>,
    user_id: &str,
) -> Result<bool> {
    if rows
        .values()
        .any(|rows| active_users(&rows.seats).contains(user_id))
    {
        return Ok(true);
    }
    if rows
        .iter()
        .all(|(channel_id, rows)| !may_be_theirs(rows, channel_id, user_id))
    {
        Ok(false)
    } else {
        Err(create_error!(InternalError))
    }
}

/// What every member is told about `server`, without its channels
pub(super) async fn top_level(
    db: &Database,
    server: &Server,
    self_seated: bool,
) -> Result<v0::ResponseProtectedServerState> {
    if !server.protected_mode {
        return Ok(v0::ResponseProtectedServerState {
            server_id: server.id.clone(),
            mode: v0::ProtectedServerMode::Ordinary,
            state: None,
            messages: None,
            slot_cap: None,
            slots_used: None,
            device_cap: None,
            self_seated,
            owner_staff: None,
            channels: None,
            unreadable_channels: Vec::new(),
        });
    }

    let row = db.fetch_server_protection(&server.id).await?;
    let slots = db.fetch_server_slots(&server.id).await?;
    let granted = row.as_ref().filter(|row| row.device_cap > 0);

    Ok(v0::ResponseProtectedServerState {
        server_id: server.id.clone(),
        mode: v0::ProtectedServerMode::Protected,
        state: row.as_ref().map(|row| grant_state(row.state)),
        messages: row.as_ref().and_then(messages_state),
        slot_cap: Some(granted.map_or(0, |row| row.slot_cap)),
        slots_used: Some(server_slots_used(&slots, Timestamp::now_utc()) as u32),
        device_cap: granted.map(|row| row.device_cap),
        self_seated,
        owner_staff: owner_is_staff(db, server).await?,
        channels: None,
        unreadable_channels: Vec::new(),
    })
}

/// Whether the messages of a server that is over are deleted, from its row
/// alone: the answer says nothing about what holds the deletion up
fn messages_state(row: &ServerProtection) -> Option<v0::ProtectedServerMessages> {
    if !row.state.is_over() {
        None
    } else if row.messages_deleted_at.is_some() {
        Some(v0::ProtectedServerMessages::Deleted)
    } else {
        row.messages_delete_after
            .map(|_| v0::ProtectedServerMessages::Deleting)
    }
}

fn grant_state(state: ServerProtectionState) -> v0::ProtectedServerGrantState {
    match state {
        ServerProtectionState::Active => v0::ProtectedServerGrantState::Active,
        ServerProtectionState::Grace => v0::ProtectedServerGrantState::Grace,
        ServerProtectionState::Frozen => v0::ProtectedServerGrantState::Frozen,
        ServerProtectionState::Expired => v0::ProtectedServerGrantState::Expired,
        ServerProtectionState::Terminated => v0::ProtectedServerGrantState::Terminated,
        ServerProtectionState::Ending => v0::ProtectedServerGrantState::Ending,
    }
}

/// Whether the owner of `server` has a staff account. `None` when there is
/// no such account any more, so that an app says it can't tell; a failed
/// read is an error.
pub(crate) async fn owner_is_staff(db: &Database, server: &Server) -> Result<Option<bool>> {
    match db.fetch_user(&server.owner).await {
        Ok(owner) => Ok(Some(owner.privileged)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether a seat of this channel that can't be read may be that of `user_id`
fn may_be_theirs(rows: &ProtectedChannelRows, channel_id: &str, user_id: &str) -> bool {
    rows.unreadable_seats
        .iter()
        .any(|id| composite_id_may_name(id, channel_id, user_id))
}

/// One protected channel as `user` sees it, from its rows alone: this can't
/// read anything. Someone without a seat in it is told nothing about the
/// group's open work. `Err` when a row that the answer needs can't be read:
/// for someone seated that is every seat, as the open work is that of the
/// people seated, and for anyone else only one that may be theirs.
fn channel_state(
    user: &User,
    channel_id: &str,
    rows: ProtectedChannelRows,
    signers: &Signers,
    window_start: Option<Timestamp>,
) -> std::result::Result<v0::ProtectedChannelState, UnreadableRow> {
    let seated = active_users(&rows.seats);
    let self_seated = seated.contains(&user.id);
    let needs_every_seat = self_seated && !rows.unreadable_seats.is_empty();
    if needs_every_seat || may_be_theirs(&rows, channel_id, &user.id) {
        return Err(UnreadableRow);
    }
    let list = rows.list?;
    let group = rows.text_group?;

    let mut state = v0::ProtectedChannelState {
        channel_id: channel_id.to_string(),
        group_id: None,
        generation: None,
        epoch: None,
        list_version: list.as_ref().map(|list| list.version),
        self_seated,
        pending_removals: self_seated.then(Vec::new),
        pending_device_removals: self_seated.then(Vec::new),
        signer_lost: None,
        join_requests: self_seated.then(Vec::new),
    };
    let Some(group) = group else {
        return Ok(state);
    };

    // A stored Text group without a generation is corrupt
    let group = if self_seated {
        let unavailable = match &group.signer_lost {
            Some(lost) => signers.is_unavailable(user, &lost.user_id)?,
            None => false,
        };
        let intents = rows.join_intents?;
        let mut group = seated_answer(group, intents, &seated, window_start, unavailable)
            .ok_or(UnreadableRow)?;
        if group.signer_lost.is_none() {
            if let Some(list) = list.filter(|list| list.signer_user_id == user.id) {
                if signers.has_lost(user, &list.signer_device_id)? {
                    group.signer_lost = Some(derived_signer_lost(user, list));
                }
            }
        }
        group
    } else {
        group.into_text_group_response().ok_or(UnreadableRow)?
    };

    state.group_id = Some(group.group_id);
    state.generation = Some(group.generation);
    state.epoch = Some(group.current_epoch);
    if self_seated {
        // The Text group route shows the first of these to everyone who can
        // view the channel; here it takes a seat, like the rest
        state.pending_removals = Some(group.pending_removals);
        state.pending_device_removals = Some(group.pending_device_removals);
        state.signer_lost = group.signer_lost;
        state.join_requests = Some(group.join_requests);
    }
    Ok(state)
}

/// What the channels' `signer_lost` depends on besides their own rows
struct Signers {
    /// The caller's registered devices; read when they signed a list
    own_devices: HashSet<String>,
    /// The row ids of those of their devices that can't be decoded
    unreadable_devices: Vec<String>,
    /// Whether the account of a stored `signer_lost` is unavailable, by user
    /// id
    unavailable: HashMap<String, std::result::Result<bool, UnreadableRow>>,
}

impl Signers {
    /// What `user` needs for these channels, each with its id
    async fn read(
        db: &Database,
        user: &User,
        channels: &[(&String, ProtectedChannelRows)],
    ) -> Result<Signers> {
        let mut signed_one = false;
        let mut lost = HashSet::new();
        for (_, rows) in channels {
            let (Ok(list), Ok(Some(group))) = (&rows.list, &rows.text_group) else {
                continue;
            };
            signed_one |= list
                .as_ref()
                .is_some_and(|list| list.signer_user_id == user.id);
            lost.extend(group.signer_lost.as_ref().map(|lost| lost.user_id.clone()));
        }
        // They are here already
        lost.remove(&user.id);

        let (own_devices, unreadable_devices) = if signed_one {
            db.fetch_e2ee_devices_told_apart(&user.id).await?
        } else {
            Default::default()
        };
        let mut unavailable = HashMap::new();
        for user_id in lost {
            // Only the channels that need this account are unreadable then
            let answer = signer_user_unavailable(db, &user_id)
                .await
                .map_err(|error| {
                    log::error!("a lost signer's account can't be read: {:?}", error);
                    UnreadableRow
                });
            unavailable.insert(user_id, answer);
        }
        Ok(Signers {
            own_devices,
            unreadable_devices,
            unavailable,
        })
    }

    /// Whether `user`, the caller, has no such device any more. A device
    /// whose row can't be read is not a lost one.
    fn has_lost(&self, user: &User, device_id: &str) -> std::result::Result<bool, UnreadableRow> {
        if self.own_devices.contains(device_id) {
            return Ok(false);
        }
        let unreadable = self
            .unreadable_devices
            .iter()
            .any(|id| composite_id_may_name(id, &user.id, device_id));
        if unreadable {
            Err(UnreadableRow)
        } else {
            Ok(true)
        }
    }

    /// Whether the account `signer_id` is unavailable; `user` is the caller
    fn is_unavailable(
        &self,
        user: &User,
        signer_id: &str,
    ) -> std::result::Result<bool, UnreadableRow> {
        if signer_id == user.id {
            return Ok(account_unavailable(user, Timestamp::now_utc()));
        }
        self.unavailable
            .get(signer_id)
            .copied()
            .unwrap_or(Err(UnreadableRow))
    }
}

/// Everyone with an active seat among `seats`. A cooling seat is not one.
fn active_users(seats: &[ChannelSeat]) -> HashSet<String> {
    seats
        .iter()
        .filter(|seat| seat.is_active())
        .map(|seat| seat.user_id.clone())
        .collect()
}

/// Everyone with an active seat in a channel
pub(crate) async fn seated_users(db: &Database, channel_id: &str) -> Result<HashSet<String>> {
    Ok(active_users(&db.fetch_channel_seats(channel_id).await?))
}

/// What `user` is told about the open Text group of a channel they can view,
/// on the Text group route. `seated` is everyone seated in the channel
/// ([`seated_users`]); a caller in it also gets what is waiting in the
/// group, made of the same parts as in the server's state.
///
/// A stored Text group always carries its generation. One without is
/// corrupt and an error: a 404 would invite a fresh create over it.
pub(crate) async fn text_group_answer(
    db: &Database,
    user: &User,
    channel_id: &str,
    seated: &HashSet<String>,
    group: MlsGroup,
) -> Result<v0::ResponseTextGroup> {
    if !seated.contains(&user.id) {
        return group
            .into_text_group_response()
            .ok_or_else(|| create_error!(InternalError));
    }

    let window_start = rejoin_window_start().await;
    let intents = db.fetch_mls_join_intents_for_group(&group.id).await?;
    let unavailable = match &group.signer_lost {
        Some(lost) => signer_user_unavailable(db, &lost.user_id).await?,
        None => false,
    };
    let mut response = seated_answer(group, intents, seated, window_start, unavailable)
        .ok_or_else(|| create_error!(InternalError))?;
    if response.signer_lost.is_none() {
        let list = db
            .fetch_seat_list(channel_id)
            .await?
            .filter(|list| list.signer_user_id == user.id);
        if let Some(list) = list {
            if !is_registered(db, &list).await? {
                response.signer_lost = Some(derived_signer_lost(user, list));
            }
        }
    }
    Ok(response)
}

/// Since when a stored join intent still counts. `None`: a window reaching
/// before 1970 has no lower bound
async fn rejoin_window_start() -> Option<Timestamp> {
    let window = mls_text_rejoin_window_seconds(
        revolt_config::config()
            .await
            .features
            .protected_channels
            .text_rejoin_window_secs,
    );
    Timestamp::now_utc().checked_sub(Duration::seconds(window))
}

/// The answer for a seated caller: the stored join intents of seated users
/// still inside the Text window (the conversion keeps those of this group
/// that are newer than the device's last Add), the pending device removals,
/// and the stored `signer_lost`, relabelled `account_unavailable` while the
/// signer's account is unavailable. `None` for a corrupt group.
fn seated_answer(
    group: MlsGroup,
    intents: Vec<MlsJoinIntent>,
    seated: &HashSet<String>,
    window_start: Option<Timestamp>,
    signer_account_unavailable: bool,
) -> Option<v0::ResponseTextGroup> {
    let intents = intents
        .into_iter()
        .filter(|intent| seated.contains(&intent.user_id))
        .filter(|intent| window_start.is_none_or(|start| intent.created_at >= start))
        .collect();
    group.into_text_group_response_for_seated(intents, signer_account_unavailable)
}

/// Whether `user`'s account is unavailable at `now`: deleted, banned, or
/// suspended while the suspension is in effect. An elapsed timed suspension
/// keeps its flag until the next login, so its end time decides; one without
/// an end time is indefinite.
fn account_unavailable(user: &User, now: Timestamp) -> bool {
    let flags = user.flags.unwrap_or_default();
    if flags & (UserFlags::Deleted as i32 | UserFlags::Banned as i32) != 0 {
        return true;
    }

    flags & UserFlags::SuspendedUntil as i32 != 0
        && user
            .suspended_until
            .as_ref()
            .is_none_or(|until| *until > now)
}

/// [`account_unavailable`] for the stored `signer_lost`'s user, read now.
/// A signer user with no user row at all is unavailable too.
async fn signer_user_unavailable(db: &Database, user_id: &str) -> Result<bool> {
    match db.fetch_user(user_id).await {
        Ok(signer) => Ok(account_unavailable(&signer, Timestamp::now_utc())),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Whether the device that signed `list` still has a registered identity
async fn is_registered(db: &Database, list: &SeatList) -> Result<bool> {
    match db
        .fetch_e2ee_identity(&list.signer_user_id, &list.signer_device_id)
        .await
    {
        Ok(_) => Ok(true),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// For a caller who signed the stored list: a `signer_lost` derived at read
/// time when none is stored but the signing device has no registered identity
/// any more, so that their app can offer recovery. Never stored, and sending
/// is still decided by the stored flag only. `at` is the list's `updated_at`:
/// no loss time is recorded, and a fixed value keeps repeated reads equal.
fn derived_signer_lost(user: &User, list: SeatList) -> v0::MlsSignerLostInfo {
    let cause = if account_unavailable(user, Timestamp::now_utc()) {
        v0::MlsSignerLostCause::AccountUnavailable
    } else {
        v0::MlsSignerLostCause::DeviceRevoked
    };
    v0::MlsSignerLostInfo {
        user_id: list.signer_user_id,
        device_id: list.signer_device_id,
        cause,
        at: list.updated_at,
    }
}

/// A granted Protected server with three protected channels, and one person
/// of each kind, for the tests of every route such a server has
#[cfg(test)]
pub(crate) mod fixture {
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        Account, Channel, Database, PartialChannel, PartialUser, SeatListPreHistory,
        SeatListSubmission, Server, Session, User,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use crate::routes::channels::protected_seat_validation::v2_fixtures::{
        authority, V2List, SALT,
    };
    use crate::util::test::{TestE2EEDevice, TestHarness, OWNER_DEVICE_SEED};

    /// Seats of the granted server
    pub(crate) const SEATS: u32 = 10;
    /// Its devices per person, which its lists name too
    pub(crate) const DEVICES: u32 = 4;

    pub(crate) struct Person {
        pub(crate) account: Account,
        /// The first login; the owner's device is bound to it
        pub(crate) session: Session,
        pub(crate) user: User,
    }

    impl Person {
        async fn new(harness: &TestHarness, staff: bool) -> Person {
            let (account, session, user) = harness.new_user().await;
            if staff {
                let partial = PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                };
                harness
                    .db
                    .update_user(&user.id, &partial, vec![])
                    .await
                    .expect("the staff flag");
            }
            let user = harness.db.fetch_user(&user.id).await.expect("`User`");
            assert_eq!(user.privileged, staff);
            Person {
                account,
                session,
                user,
            }
        }
    }

    /// The format of the fixture's seat lists
    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Lists {
        /// With the switches as they are in the test config
        First,
        /// With [`switches_on`]
        Second,
    }

    pub(crate) struct World {
        pub(crate) harness: TestHarness,
        pub(crate) lists: Lists,
        pub(crate) server: Server,
        /// The voice channel
        pub(crate) lounge: Channel,
        /// Members view it; the owner and `seated` are seated
        pub(crate) shown: Channel,
        /// Members view it; only the owner is seated
        pub(crate) open: Channel,
        /// No member views it; only the owner is seated
        pub(crate) hidden: Channel,
        pub(crate) owner_device: TestE2EEDevice,
        /// Staff, and created the server
        pub(crate) owner: Person,
        /// A member with a seat in `shown`
        pub(crate) seated: Person,
        /// A member without a seat
        pub(crate) member: Person,
        /// Staff and a member, without a seat
        pub(crate) staff: Person,
        pub(crate) stranger: Person,
        /// Staff, and no member
        pub(crate) staff_stranger: Person,
    }

    /// Every switch a new Protected server needs, and then `edit`. Once per
    /// process, before the harness.
    pub(crate) async fn switches_on(edit: impl FnOnce(&mut revolt_config::Settings)) {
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

    /// A Protected server of `owner` with one voice channel and nothing
    /// granted, stored directly
    pub(crate) async fn store_server(harness: &TestHarness, owner: &User) -> (Server, Channel) {
        let id = Ulid::new().to_string();
        let lounge: Channel = serde_json::from_value(json!({
            "channel_type": "TextChannel",
            "_id": Ulid::new().to_string(),
            "server": id,
            "name": "Lounge",
            "no_text": true,
            "voice": { "max_users": 5, "e2ee_mode": "EncryptedOnly" },
        }))
        .expect("`Channel`");
        let server = Server {
            id,
            channels: vec![lounge.id().to_string()],
            categories: None,
            // Theirs name a channel of the other server
            system_messages: None,
            protected_mode: true,
            ..harness.new_server(owner).await.0
        };
        harness.db.insert_server(&server).await.expect("`Server`");
        harness.db.insert_channel(&lounge).await.expect("`Channel`");
        harness.join_server(&server, owner).await;
        (server, lounge)
    }

    pub(crate) async fn world(lists: Lists) -> World {
        let harness = TestHarness::new().await;
        let owner = Person::new(&harness, true).await;
        let seated = Person::new(&harness, false).await;
        let member = Person::new(&harness, false).await;
        let staff = Person::new(&harness, true).await;
        let stranger = Person::new(&harness, false).await;
        let staff_stranger = Person::new(&harness, true).await;

        let (server, lounge) = store_server(&harness, &owner.user).await;
        for person in [&seated, &member, &staff] {
            harness.join_server(&server, &person.user).await;
        }
        let owner_device = harness
            .new_e2ee_device(&owner.user, &owner.session.id, OWNER_DEVICE_SEED)
            .await;
        harness
            .db
            .upsert_server_grant(
                &server.id,
                SEATS,
                DEVICES,
                &owner.user.id,
                Timestamp::now_utc(),
            )
            .await
            .expect("the grant");

        let both = [&owner.user, &seated.user];
        let alone = [&owner.user];
        let shown = new_channel(&harness, &server, lists, &owner_device, &both).await;
        let open = new_channel(&harness, &server, lists, &owner_device, &alone).await;
        let mut hidden = new_channel(&harness, &server, lists, &owner_device, &alone).await;
        hidden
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
        let server = harness.db.fetch_server(&server.id).await.expect("`Server`");

        World {
            harness,
            lists,
            server,
            lounge,
            shown,
            open,
            hidden,
            owner_device,
            owner,
            seated,
            member,
            staff,
            stranger,
            staff_stranger,
        }
    }

    /// The first list of `channel_id`, by the owner's device
    pub(crate) fn first_list(
        lists: Lists,
        device: &TestE2EEDevice,
        channel_id: &str,
        seats: &[&User],
    ) -> v0::DataSeatList {
        let seats: Vec<&str> = seats.iter().map(|user| user.id.as_str()).collect();
        if lists == Lists::First {
            return device.seat_list(channel_id, 1, DEVICES, &seats);
        }

        let first = authority(
            channel_id,
            &device.user_id,
            &device.device_id,
            &[(device.device_id.as_str(), &device.signing_key)],
            None,
            &device.signing_key,
        );
        V2List {
            channel_id,
            version: 1,
            signer_user_id: &device.user_id,
            signer_device_id: &device.device_id,
            key: &device.signing_key,
            seats: &seats,
            salt: SALT,
            authority: &first,
        }
        .signed_with(DEVICES, None, SeatListPreHistory::Kept)
    }

    async fn new_channel(
        harness: &TestHarness,
        server: &Server,
        lists: Lists,
        device: &TestE2EEDevice,
        seats: &[&User],
    ) -> Channel {
        let db: &Database = &harness.db;
        let now = Timestamp::now_utc();
        let id = db
            .reserve_channel(&server.id, &server.owner, now)
            .await
            .expect("a reservation")
            .id;
        let row: Channel = serde_json::from_value(json!({
            "channel_type": "TextChannel",
            "_id": id,
            "server": server.id,
            "name": "plans",
        }))
        .expect("`Channel`");
        let list = first_list(lists, device, &id, seats);
        db.create_protected_channel(&row, &SeatListSubmission::from(list), None, now)
            .await
            .expect("a protected channel");

        let channel = db.fetch_channel(&id).await.expect("`Channel`");
        assert!(channel.is_protected());
        channel
    }

    impl World {
        pub(crate) fn db(&self) -> &Database {
            &self.harness.db
        }

        /// One more member without a seat
        pub(crate) async fn new_member(&self) -> Person {
            let person = Person::new(&self.harness, false).await;
            self.harness.join_server(&self.server, &person.user).await;
            person
        }

        /// One more protected channel, seating `seats`
        pub(crate) async fn new_channel(&self, seats: &[&User]) -> Channel {
            new_channel(
                &self.harness,
                &self.server,
                self.lists,
                &self.owner_device,
                seats,
            )
            .await
        }

        /// `method` on `path` with `body`, on a new login of `person`: rate
        /// limits are kept per login
        pub(crate) async fn ask(
            &self,
            person: &Person,
            method: Method,
            path: &str,
            body: &Value,
        ) -> (Status, Value) {
            let session = person
                .account
                .create_session(self.db(), String::new())
                .await
                .expect("`Session`");
            self.ask_as(&session, method, path, body).await
        }

        /// [`World::ask`] with a session that is already there
        pub(crate) async fn ask_as(
            &self,
            session: &Session,
            method: Method,
            path: &str,
            body: &Value,
        ) -> (Status, Value) {
            let response = self
                .harness
                .client
                .req(method, path.to_string())
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", session.token.clone()))
                .body(body.to_string())
                .dispatch()
                .await;
            let status = response.status();
            let body = response.into_string().await.unwrap_or_default();
            (status, serde_json::from_str(&body).unwrap_or(Value::Null))
        }

        /// `GET /servers/<server>/<route>` by `person`
        pub(crate) async fn get(&self, person: &Person, route: &str) -> (Status, Value) {
            let path = format!("/servers/{}/{}", self.server.id, route);
            self.ask(person, Method::Get, &path, &Value::Null).await
        }
    }

    /// Delete the account row of `user_id` and nothing else, straight from
    /// the store
    pub(crate) async fn forget_user(db: &Database, user_id: &str) {
        match db {
            Database::Reference(reference) => {
                let gone = reference.users.lock().await.remove(user_id);
                assert!(gone.is_some());
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::doc;

                let gone = mongo
                    .col::<User>("users")
                    .delete_one(doc! { "_id": user_id })
                    .await
                    .expect("the raw delete");
                assert_eq!(gone.deleted_count, 1);
            }
        }
        assert!(db.fetch_user(user_id).await.is_err());
    }

    #[track_caller]
    pub(crate) fn assert_refused(answer: &(Status, Value), error: &str, case: &str) {
        assert_eq!(answer.1["type"], error, "{}: {:?}", case, answer);
    }
}

#[cfg(test)]
mod tests {
    //! On whichever driver `TEST_DB` names. "Control" says what has to be
    //! taken out of the code for the test to fail.

    use std::collections::HashMap;

    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{
        ungranted_protection, Channel, ChannelSeat, Database, EndedServerPiece, MlsGroup,
        MlsJoinIntent, MlsPendingDeviceRemoval, MlsPendingRemoval, ProtectedChannelRows,
        ServerLegalHold, ServerProtection, ServerProtectionState, UnreadableRow, User,
    };
    use revolt_models::v0::ProtectedServerMessages;
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::fixture::{
        assert_refused, forget_user, store_server, world, Lists, Person, World, DEVICES, SEATS,
    };
    use super::{channel_state, is_seated_somewhere, messages_state, Signers};
    use crate::util::test::{rt, TestHarness};

    /// What only someone seated in the channel is told
    const OPEN_WORK: [&str; 4] = [
        "pending_removals",
        "pending_device_removals",
        "signer_lost",
        "join_requests",
    ];

    fn device_id() -> String {
        format!("{:032x}", Ulid::new().0)
    }

    /// Something waiting in the stored group `id`: a person and a device to
    /// be removed, and `asking` wanting in. Straight to the store.
    async fn fill_group(harness: &TestHarness, id: &str, asking: &User, leaving: &User) {
        let removals = vec![MlsPendingRemoval {
            user_id: leaving.id.clone(),
            created_at: Timestamp::now_utc(),
        }];
        let device_removals = vec![MlsPendingDeviceRemoval {
            user_id: leaving.id.clone(),
            device_id: device_id(),
            created_at: Timestamp::now_utc(),
        }];
        match &harness.db {
            Database::Reference(reference) => {
                let mut groups = reference.mls_groups.lock().await;
                let group = groups.get_mut(id).expect("the group");
                group.pending_removals = removals;
                group.pending_device_removals = device_removals;
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, to_bson};

                let written = mongo
                    .col::<MlsGroup>("mls_groups")
                    .update_one(
                        doc! { "_id": id },
                        doc! { "$set": {
                            "pending_removals": to_bson(&removals).expect("BSON"),
                            "pending_device_removals": to_bson(&device_removals).expect("BSON"),
                        } },
                    )
                    .await
                    .expect("the raw write");
                assert_eq!(written.matched_count, 1);
            }
        }

        let device_id = device_id();
        harness
            .db
            .upsert_mls_join_intent(&MlsJoinIntent {
                id: MlsJoinIntent::composite_id(id, &asking.id, &device_id),
                group_id: id.to_string(),
                user_id: asking.id.clone(),
                device_id,
                key_package_ref: "ref".to_string(),
                signature: "signature".to_string(),
                created_at: Timestamp::now_utc()
                    .checked_sub(Duration::seconds(60))
                    .expect("a time"),
                generation: Some(0),
                issued_at: Some(1_790_812_800_000),
                protocol: None,
            })
            .await
            .expect("the join intent");
    }

    /// Something is said about the messages only while the server is over,
    /// and only once it is decided: without a date they are not said to be
    /// kept either, nothing is said.
    ///
    /// Controls: the state not asked; `Deleting` without a date
    #[test]
    fn the_messages_are_mentioned_only_once_the_server_is_over() {
        use ProtectedServerMessages::{Deleted, Deleting};
        use ServerProtectionState::{Active, Ending, Expired, Frozen, Grace, Terminated};

        let now = Timestamp::now_utc();
        for state in [Active, Grace, Frozen, Ending, Expired, Terminated] {
            let over = matches!(state, Expired | Terminated);
            for (after, done, said) in [
                (None, None, None),
                (Some(now), None, Some(Deleting)),
                (Some(now), Some(now), Some(Deleted)),
            ] {
                let row = ServerProtection {
                    messages_delete_after: after,
                    messages_deleted_at: done,
                    ..ungranted_protection("01S", state, "01U", now)
                };
                assert_eq!(messages_state(&row), said.filter(|_| over), "{row:?}");
            }
        }
    }

    /// Members of a closed server are told what becomes of its messages. A
    /// legal hold does not show there: the answer stays what it was. Once
    /// they are gone the state still answers, members can leave and the
    /// owner can delete the server.
    ///
    /// Control, one each: `messages` left out of the answer; the hold asked
    /// by `messages_state`
    #[test]
    fn a_closed_server_says_what_becomes_of_its_messages() {
        rt().block_on(Box::pin(
            a_closed_server_says_what_becomes_of_its_messages_case(),
        ))
    }

    async fn a_closed_server_says_what_becomes_of_its_messages_case() {
        let world = world(Lists::First).await;
        let (db, id) = (world.db(), &world.server.id);
        let device = &world.owner_device;
        let group = world
            .harness
            .new_text_group(&world.shown, device, 0, None)
            .await;
        world
            .harness
            .new_encrypted_message(&world.shown, device, &group)
            .await;
        // `Null` = the field is not there
        let said = || async {
            let (_, state) = world.get(&world.member, "protected_state").await;
            assert_eq!(state["state"], "terminated", "{state:?}");
            state["messages"].clone()
        };

        let now = Timestamp::now_utc();
        db.terminate_server_protection(id, &world.staff.user.id, "abuse", now)
            .await
            .expect("ended");
        assert_eq!(said().await, Value::Null);
        assert!(db.schedule_ended_server(id, now).await.expect("a date"));
        assert_eq!(said().await, "deleting");

        db.set_server_legal_hold(&ServerLegalHold {
            id: id.clone(),
            set_at: now,
            set_by: world.staff.user.id.clone(),
            note: None,
        })
        .await
        .expect("a hold");
        let later = now.checked_add(Duration::hours(1)).expect("a time");
        let piece = db
            .delete_ended_server_messages(id, world.shown.id(), 10, later)
            .await
            .expect("an answer");
        assert_eq!(piece, EndedServerPiece::Held);
        assert_eq!(said().await, "deleting");
        db.clear_server_legal_hold(id).await.expect("lifted");

        let piece = db
            .delete_ended_server_messages(id, world.shown.id(), 10, later)
            .await
            .expect("an answer");
        assert_eq!(piece, EndedServerPiece::Deleted(1));
        let piece = db
            .delete_ended_server_group(id, &group.id, 10, later)
            .await
            .expect("an answer");
        assert_eq!(piece, EndedServerPiece::Deleted(1));
        assert_eq!(said().await, "deleting");
        assert!(db.finish_ended_server(id, later).await.expect("the end"));
        assert_eq!(said().await, "deleted");

        let path = format!("/servers/{id}");
        for person in [&world.seated, &world.owner] {
            let answer = world.ask(person, Method::Delete, &path, &Value::Null).await;
            assert_eq!(answer.0, Status::NoContent, "{answer:?}");
        }
        assert!(db.fetch_server(id).await.is_err());
    }

    fn channel_ids(answer: &Value) -> Vec<&str> {
        answer["channels"]
            .as_array()
            .expect("channels")
            .iter()
            .map(|channel| channel["channel_id"].as_str().expect("an id"))
            .collect()
    }

    /// Everyone in the server gets its numbers. Only someone with a seat
    /// gets channels, never one they can't view, and what is waiting in a
    /// channel's group only where they are seated.
    ///
    /// Controls: answer the channels without a seat (the member's answer);
    /// the ViewChannel check dropped (`hidden` is named to `seated`); the
    /// last `if self_seated` in `channel_state` dropped (`open` has
    /// `pending_removals`).
    #[test]
    fn each_member_is_told_only_what_their_seats_show() {
        rt().block_on(Box::pin(
            each_member_is_told_only_what_their_seats_show_case(),
        ))
    }

    async fn each_member_is_told_only_what_their_seats_show_case() {
        let world = world(Lists::First).await;
        let World {
            harness,
            owner_device,
            shown,
            open,
            hidden,
            ..
        } = &world;
        for channel in [shown, open] {
            let group = harness.new_text_group(channel, owner_device, 0, None).await;
            fill_group(harness, &group.id, &world.seated.user, &world.member.user).await;
        }

        let numbers = json!({
            "server_id": world.server.id,
            "mode": "protected",
            "state": "active",
            "slot_cap": SEATS,
            "slots_used": 2,
            "device_cap": DEVICES,
            "self_seated": false,
            "owner_staff": true,
        });
        for (person, case) in [(&world.member, "member"), (&world.staff, "staff")] {
            let answer = world.get(person, "protected_state").await;
            assert_eq!(answer.0, Status::Ok, "{}: {:?}", case, answer);
            assert_eq!(answer.1, numbers, "{}", case);
        }

        let (status, answer) = world.get(&world.seated, "protected_state").await;
        assert_eq!(status, Status::Ok, "{:?}", answer);
        assert_eq!(answer["self_seated"], true);
        for key in [
            "state",
            "slot_cap",
            "slots_used",
            "device_cap",
            "owner_staff",
        ] {
            assert_eq!(answer[key], numbers[key], "{}", key);
        }
        assert_eq!(channel_ids(&answer), [shown.id(), open.id()]);
        assert!(
            !answer.to_string().contains(hidden.id()),
            "a channel they can't view is named: {}",
            answer
        );

        let mine = &answer["channels"][0];
        assert_eq!(mine["self_seated"], true);
        assert_eq!(mine["generation"], 0);
        assert_eq!(mine["epoch"], 0);
        assert_eq!(mine["list_version"], 1);
        assert_eq!(
            mine["pending_removals"][0]["user_id"],
            world.member.user.id.as_str()
        );
        assert_eq!(
            mine["pending_device_removals"][0]["user_id"],
            world.member.user.id.as_str()
        );
        assert_eq!(
            mine["join_requests"][0]["user_id"],
            world.seated.user.id.as_str()
        );

        let other = &answer["channels"][1];
        assert_eq!(other["self_seated"], false);
        assert_eq!(other["list_version"], 1);
        assert!(other["group_id"].is_string(), "{}", other);
        for key in OPEN_WORK {
            assert!(other.get(key).is_none(), "{}: {}", key, other);
        }

        // The owner sees all three; one without a group has empty lists
        let (_, answer) = world.get(&world.owner, "protected_state").await;
        assert_eq!(
            channel_ids(&answer),
            [shown.id(), open.id(), hidden.id()],
            "in the server's order"
        );
        // Nothing is asked by someone without a seat
        assert_eq!(answer["channels"][1]["join_requests"], json!([]));
        assert_eq!(
            answer["channels"][2],
            json!({
                "channel_id": hidden.id(),
                "list_version": 1,
                "self_seated": true,
                "pending_removals": [],
                "pending_device_removals": [],
                "join_requests": [],
            })
        );
    }

    /// The owner of a list whose signing device is gone is told so here as
    /// on the Text group route, and nobody else is.
    ///
    /// Control: `signed_one` in `Signers::read` always `true` and the
    /// comparison with `own_devices` dropped (it is also told while the
    /// device is there), or `derived_signer_lost` not asked (no
    /// `signer_lost`).
    #[test]
    fn a_lost_signing_device_is_told_as_the_text_group_route_tells_it() {
        rt().block_on(Box::pin(a_lost_signing_device_case()))
    }

    async fn a_lost_signing_device_case() {
        let world = world(Lists::First).await;
        let device = &world.owner_device;
        world
            .harness
            .new_text_group(&world.shown, device, 0, None)
            .await;
        let (_, answer) = world.get(&world.owner, "protected_state").await;
        assert!(answer["channels"][0].get("signer_lost").is_none());
        assert!(world
            .db()
            .delete_e2ee_device(&device.user_id, &device.device_id)
            .await
            .expect("the identity delete"));

        let (_, answer) = world.get(&world.owner, "protected_state").await;
        let lost = &answer["channels"][0]["signer_lost"];
        assert_eq!(lost["device_id"], device.device_id.as_str(), "{}", answer);
        assert_eq!(lost["cause"], "device_revoked");

        let (_, answer) = world.get(&world.seated, "protected_state").await;
        assert!(answer["channels"][0].get("signer_lost").is_none());
    }

    /// What an app is told when one row of one channel can't be decoded:
    /// never that nothing is waiting there, nor that the caller has no seat.
    /// Someone without a seat needs no join intents, and someone whose seat
    /// was found elsewhere is seated whatever the unreadable ones say.
    ///
    /// A seat that names someone else says nothing about the caller's, and a
    /// device of theirs that can't be read is not a lost one.
    ///
    /// Controls: any of the `?` in `channel_state` replaced by a default; the
    /// join intents asked for before the seat is known; `false` returned at
    /// the end of `is_seated_somewhere` in any case; `may_be_theirs` true for
    /// any unreadable seat; `unreadable_devices` not asked in `has_lost`.
    #[test]
    fn a_row_that_cannot_be_read_is_never_an_empty_one() {
        rt().block_on(Box::pin(a_row_that_cannot_be_read_case()))
    }

    async fn a_row_that_cannot_be_read_case() {
        let world = world(Lists::First).await;
        let id = world.shown.id().to_string();
        world
            .harness
            .new_text_group(&world.shown, &world.owner_device, 0, None)
            .await;
        let whole = world
            .db()
            .fetch_protected_channel_rows(std::slice::from_ref(&id))
            .await
            .expect("the rows")
            .remove(&id)
            .expect("an entry");
        let state = |person: &Person, rows: ProtectedChannelRows| {
            let signers = Signers {
                own_devices: Default::default(),
                unreadable_devices: Default::default(),
                unavailable: Default::default(),
            };
            channel_state(&person.user, &id, rows, &signers, None)
        };
        let (seated, member) = (&world.seated, &world.member);
        assert!(state(seated, whole.clone()).expect("a state").self_seated);
        assert!(!state(member, whole.clone()).expect("a state").self_seated);

        let mut list = whole.clone();
        list.list = Err(UnreadableRow);
        let mut group = whole.clone();
        group.text_group = Err(UnreadableRow);
        // One seat that is nobody's by its id, and one that names a person
        let unreadable_seat = |seat: String| {
            let mut rows = whole.clone();
            rows.unreadable_seats = vec![seat];
            rows
        };
        let nobodys = unreadable_seat("damaged".to_string());
        let named = |person: &Person| {
            let user_id = &person.user.id;
            let mut rows = unreadable_seat(ChannelSeat::composite_id(&id, user_id));
            rows.seats.retain(|seat| seat.user_id != *user_id);
            rows
        };
        for (rows, case) in [(list, "list"), (group, "group"), (nobodys.clone(), "seat")] {
            for person in [seated, member] {
                assert!(state(person, rows.clone()).is_err(), "{}", case);
            }
        }
        assert!(state(member, named(member)).is_err());
        assert!(!state(member, named(seated)).expect("a state").self_seated);
        assert!(state(seated, named(seated)).is_err());
        assert!(state(seated, named(&world.owner)).is_err());
        let mut intents = whole.clone();
        intents.join_intents = Err(UnreadableRow);
        assert!(state(seated, intents.clone()).is_err());
        assert!(!state(member, intents).expect("a state").self_seated);

        let seated_in = |person: &Person, rows: ProtectedChannelRows| {
            let mut other = ProtectedChannelRows::none();
            other.unreadable_seats = vec!["01OTHER:01SOMEONE".to_string()];
            let mut all = HashMap::new();
            all.insert(id.clone(), rows);
            all.insert("01OTHER".to_string(), other);
            is_seated_somewhere(&all, &person.user.id).ok()
        };
        assert_eq!(seated_in(seated, whole.clone()), Some(true));
        assert_eq!(seated_in(seated, nobodys.clone()), Some(true));
        assert_eq!(seated_in(seated, named(seated)), None);
        assert_eq!(seated_in(member, whole.clone()), Some(false));
        assert_eq!(seated_in(member, named(seated)), Some(false));
        assert_eq!(seated_in(member, nobodys), None);

        let device_id = &world.owner_device.device_id;
        let owner = &world.owner.user;
        let lost = |registered: &[&str], unreadable: &[String]| {
            let signers = Signers {
                own_devices: registered.iter().map(|id| id.to_string()).collect(),
                unreadable_devices: unreadable.to_vec(),
                unavailable: Default::default(),
            };
            channel_state(owner, &id, whole.clone(), &signers, None)
                .ok()
                .map(|state| state.signer_lost.is_some())
        };
        let row = |device_id: &str| format!("{}:{}", owner.id, device_id);
        assert_eq!(lost(&[device_id.as_str()], &[]), Some(false));
        assert_eq!(lost(&[], &[]), Some(true));
        assert_eq!(lost(&[], &[row(device_id)]), None);
        assert_eq!(lost(&[], &[row("another")]), Some(true));
    }

    /// Make one stored row unreadable: `field` of it is no text or number
    async fn spoil(world: &World, collection: &str, key: (&str, &str), field: &str) {
        use revolt_database::mongodb::bson::{doc, Document};

        let Database::MongoDb(mongo) = world.db() else {
            panic!("only MongoDB stores rows that can't be decoded");
        };
        let (name, value) = key;
        let written = mongo
            .col::<Document>(collection)
            .update_one(
                doc! { name: value },
                doc! { "$set": { field: { "not": "this" } } },
            )
            .await
            .expect("the raw write");
        assert_eq!(written.modified_count, 1, "{}: {:?}", collection, key);
    }

    /// Channels with an unreadable row are told apart from the others, which
    /// still have their entries: named to those who can view them, and not
    /// taken for channels without a seat. Someone whose only seat can't be
    /// read gets no answer; everyone else does.
    ///
    /// On MongoDB only: the in-memory driver can't store such a row, see
    /// `a_row_that_cannot_be_read_is_never_an_empty_one` for both.
    ///
    /// Controls: `fetch_channels` instead of `fetch_readable_channels` (it
    /// panics, or without debug assertions leaves the channel out); `Err`
    /// from `channel_state` handed on with `?` (one channel fails the
    /// answer); `unreadable_channels` filled before the ViewChannel check
    /// (`hidden` is named to `seated`); `fetch_e2ee_identities` for the
    /// caller's devices (as above, or the owner is told of a lost device);
    /// the id of an unreadable seat not looked at (`member` is refused).
    #[test]
    fn one_unreadable_channel_spoils_no_other() {
        rt().block_on(Box::pin(one_unreadable_channel_spoils_no_other_case()))
    }

    async fn one_unreadable_channel_spoils_no_other_case() {
        let world = world(Lists::First).await;
        if matches!(world.db(), Database::Reference(_)) {
            return;
        }
        let (shown, open, hidden) = (world.shown.id(), world.open.id(), world.hidden.id());

        // The device that signed every list; only `shown` has a group yet
        let device = &world.owner_device;
        world
            .harness
            .new_text_group(&world.shown, device, 0, None)
            .await;
        let row = ("device_id", device.device_id.as_str());
        spoil(&world, "e2ee_identity", row, "signature").await;
        let (_, answer) = world.get(&world.owner, "protected_state").await;
        assert_eq!(channel_ids(&answer), [open, hidden]);
        assert_eq!(answer["unreadable_channels"], json!([shown]));
        assert!(!answer.to_string().contains("signer_lost"), "{}", answer);
        let (_, answer) = world.get(&world.seated, "protected_state").await;
        assert_eq!(channel_ids(&answer), [shown, open]);

        let group = world
            .harness
            .new_text_group(&world.hidden, &world.owner_device, 0, None)
            .await;

        spoil(&world, "mls_groups", ("_id", &group.id), "current_epoch").await;
        let (_, answer) = world.get(&world.owner, "protected_state").await;
        assert_eq!(channel_ids(&answer), [open]);
        assert_eq!(answer["unreadable_channels"], json!([shown, hidden]));
        let (_, answer) = world.get(&world.seated, "protected_state").await;
        assert_eq!(channel_ids(&answer), [shown, open]);
        assert!(answer.get("unreadable_channels").is_none(), "{}", answer);

        spoil(&world, "channel_seat_lists", ("_id", open), "version").await;
        let (_, answer) = world.get(&world.seated, "protected_state").await;
        assert_eq!(channel_ids(&answer), [shown]);
        assert_eq!(answer["unreadable_channels"], json!([open]));

        spoil(&world, "channels", ("_id", shown), "name").await;
        for person in [&world.owner, &world.seated] {
            let (status, answer) = world.get(person, "protected_state").await;
            assert_eq!(status, Status::Ok, "{:?}", answer);
            assert_eq!(answer["self_seated"], true, "{}", answer);
            assert_eq!(answer["channels"], json!([]), "{}", answer);
            let named = answer["unreadable_channels"].as_array().expect("ids");
            assert!(named.contains(&json!(shown)), "{}", answer);
        }

        let seat = ChannelSeat::composite_id(shown, &world.seated.user.id);
        spoil(&world, "channel_seats", ("_id", &seat), "user_id").await;
        let answer = world.get(&world.seated, "protected_state").await;
        assert_refused(&answer, "InternalError", "their seat can't be read");
        for (person, seated) in [(&world.owner, true), (&world.member, false)] {
            let (status, answer) = world.get(person, "protected_state").await;
            assert_eq!(status, Status::Ok, "{:?}", answer);
            assert_eq!(answer["self_seated"], seated, "{}", answer);
        }
    }

    /// A channel that was just deleted, while the server's list still names
    /// it, is simply not there: nobody is told that it can't be read.
    ///
    /// Control: every id without a channel reported as unreadable.
    #[test]
    fn a_deleted_channel_is_not_an_unreadable_one() {
        rt().block_on(Box::pin(a_deleted_channel_is_not_an_unreadable_one_case()))
    }

    async fn a_deleted_channel_is_not_an_unreadable_one_case() {
        let world = world(Lists::First).await;
        let gone = world.open.id();
        match world.db() {
            Database::Reference(reference) => {
                assert!(reference.channels.lock().await.remove(gone).is_some());
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::doc;

                let deleted = mongo
                    .col::<Channel>("channels")
                    .delete_one(doc! { "_id": gone })
                    .await
                    .expect("the raw delete");
                assert_eq!(deleted.deleted_count, 1);
            }
        }
        let server = world.db().fetch_server(&world.server.id).await;
        assert!(server
            .expect("`Server`")
            .channels
            .contains(&gone.to_string()));

        let (status, answer) = world.get(&world.owner, "protected_state").await;
        assert_eq!(status, Status::Ok, "{:?}", answer);
        assert_eq!(channel_ids(&answer), [world.shown.id(), world.hidden.id()]);
        assert!(answer.get("unreadable_channels").is_none(), "{}", answer);
    }

    /// The owner's account is gone: the members are not told that the owner
    /// isn't staff, they are told nothing about it.
    ///
    /// Control: `unwrap_or(false)` on what `owner_is_staff` answers.
    #[test]
    fn without_the_owners_account_nothing_is_said_about_staff() {
        rt().block_on(Box::pin(without_the_owners_account_case()))
    }

    async fn without_the_owners_account_case() {
        let world = world(Lists::First).await;
        forget_user(world.db(), &world.owner.user.id).await;
        for person in [&world.member, &world.seated] {
            let (status, answer) = world.get(person, "protected_state").await;
            assert_eq!(status, Status::Ok, "{:?}", answer);
            assert_eq!(answer["mode"], "protected");
            assert!(answer.get("owner_staff").is_none(), "{}", answer);
        }
    }

    /// What one `GET .../protected_state` of the owner reads: the collection
    /// of every query, in order of their names
    async fn reads(world: &World, mongo: &revolt_database::MongoDb) -> Vec<String> {
        use futures::TryStreamExt;
        use revolt_database::mongodb::bson::{doc, Document};

        let profile = |level: i32| {
            let db = mongo.db();
            async move {
                db.run_command(doc! { "profile": level })
                    .await
                    .expect("the profiler");
            }
        };
        let log = mongo.col::<Document>("system.profile");
        log.drop().await.expect("an empty log");
        profile(2).await;
        let (status, answer) = world.get(&world.owner, "protected_state").await;
        profile(0).await;
        assert_eq!(status, Status::Ok, "{:?}", answer);

        let queries: Vec<Document> = log
            .find(doc! { "op": "query" })
            .await
            .expect("the log")
            .try_collect()
            .await
            .expect("the log");
        let mut names: Vec<String> = queries
            .iter()
            .filter_map(|query| query.get_str("ns").ok()?.split_once('.'))
            .map(|(_, collection)| collection.to_string())
            .collect();
        names.sort();
        names
    }

    /// However many channels the server has, their state takes the same
    /// reads, each of them once.
    ///
    /// Counted with MongoDB's profiler; the in-memory driver counts nothing.
    /// There the only guard is that `channel_state` is given no database.
    ///
    /// Controls: `fetch_seat_list` asked once more for each channel in the
    /// loop of `fetch_state`; the caller's devices read for each channel.
    #[test]
    fn the_number_of_reads_does_not_grow_with_the_channels() {
        rt().block_on(Box::pin(the_number_of_reads_case()))
    }

    async fn the_number_of_reads_case() {
        // Every read of the route but the owner's account: signing in reads
        // accounts too
        const EACH_ONCE: [&str; 10] = [
            "channel_seat_lists",
            "channel_seats",
            "channels",
            "e2ee_identity",
            "mls_groups",
            "mls_join_intents",
            "server_members",
            "server_protections",
            "server_slots",
            "servers",
        ];

        let world = world(Lists::First).await;
        let Database::MongoDb(mongo) = world.db() else {
            return;
        };
        for channel in [&world.shown, &world.open, &world.hidden] {
            let group = world
                .harness
                .new_text_group(channel, &world.owner_device, 0, None)
                .await;
            let (asking, leaving) = (&world.seated.user, &world.member.user);
            fill_group(&world.harness, &group.id, asking, leaving).await;
        }
        let few = reads(&world, mongo).await;
        for _ in 0..7 {
            let channel = world.new_channel(&[&world.owner.user]).await;
            world
                .harness
                .new_text_group(&channel, &world.owner_device, 0, None)
                .await;
        }
        let many = reads(&world, mongo).await;
        let (_, answer) = world.get(&world.owner, "protected_state").await;
        assert_eq!(channel_ids(&answer).len(), 10);

        for names in [&few, &many] {
            let own: Vec<&str> = names
                .iter()
                .map(String::as_str)
                .filter(|name| EACH_ONCE.contains(name))
                .collect();
            assert_eq!(own, EACH_ONCE);
        }
        assert_eq!(many, few);
    }

    /// An ordinary server says so, lists its protected channels to a member
    /// who can view them, seated or not, and has no numbers.
    ///
    /// Control: `protected_mode` not read in `top_level` (it says
    /// `protected`), or in `fetch_state` (no channels for the unseated).
    #[test]
    fn an_ordinary_server_lists_its_protected_channels() {
        rt().block_on(Box::pin(
            an_ordinary_server_lists_its_protected_channels_case(),
        ))
    }

    async fn an_ordinary_server_lists_its_protected_channels_case() {
        let world = world(Lists::First).await;
        let harness = &world.harness;
        // Its own owner: the fixture's owner has a device with that key
        let (_, session, owner) = harness.new_user().await;
        let ordinary = harness.new_protected_channel(&owner, &session, &[]).await;
        harness
            .join_server(&ordinary.server, &world.member.user)
            .await;

        let path = format!("/servers/{}/protected_state", ordinary.server.id);
        let answer = world
            .ask(&world.member, Method::Get, &path, &Value::Null)
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(
            answer.1,
            json!({
                "server_id": ordinary.server.id,
                "mode": "ordinary",
                "self_seated": false,
                "channels": [{
                    "channel_id": ordinary.channel.id(),
                    "list_version": 1,
                    "self_seated": false,
                }],
            })
        );
    }

    /// Before the first grant there is no state and nobody can be seated;
    /// after the server was ended it says so, and nothing of who ended it
    /// and why: that is for staff.
    ///
    /// Controls: the `device_cap > 0` filter dropped in `top_level` (the
    /// ended server answers a limit of 0 devices); anything of the row's
    /// `termination` answered.
    #[test]
    fn a_server_without_a_grant_has_no_seats() {
        rt().block_on(Box::pin(a_server_without_a_grant_has_no_seats_case()))
    }

    async fn a_server_without_a_grant_has_no_seats_case() {
        let world = world(Lists::First).await;
        let (server, _) = store_server(&world.harness, &world.owner.user).await;
        let path = format!("/servers/{}/protected_state", server.id);

        let mut expected = json!({
            "server_id": server.id,
            "mode": "protected",
            "slot_cap": 0,
            "slots_used": 0,
            "self_seated": false,
            "owner_staff": true,
        });
        let answer = world
            .ask(&world.owner, Method::Get, &path, &Value::Null)
            .await;
        assert_eq!(answer.1, expected);

        world
            .db()
            .terminate_server_protection(&server.id, "staff", "abuse", Timestamp::now_utc())
            .await
            .expect("ended");
        expected["state"] = json!("terminated");
        let answer = world
            .ask(&world.owner, Method::Get, &path, &Value::Null)
            .await;
        assert_eq!(answer.1, expected);
    }
}
