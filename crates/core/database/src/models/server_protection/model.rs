use iso8601_timestamp::{Duration, Timestamp};
use revolt_config::{
    PROTECTED_SERVER_MAX_DEVICES, PROTECTED_SERVER_MAX_SEATS, PROTECTED_SERVER_MAX_TEXT_CHANNELS,
};
use revolt_result::Result;

use crate::{
    Channel, ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState, ChannelSeat,
    SeatListBody, SeatListPreHistory, SeatListSubmission,
};

/// How long a reserved channel id is held
pub const CHANNEL_RESERVATION_MINUTES: i64 = 15;

/// Most reservations of one server that have not lapsed
pub const MAX_CHANNEL_RESERVATIONS: usize = 5;

/// How long a request for a seat is kept
pub const SEAT_REQUEST_DAYS: i64 = 30;

/// A timestamp stored as a BSON date, which is what a TTL index reads (a
/// plain `Timestamp` is stored as a number of milliseconds, which it skips).
/// Whole milliseconds are kept.
#[cfg(feature = "mongodb")]
mod bson_date {
    use iso8601_timestamp::{Duration, Timestamp};
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(at: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        let millis = at
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64;
        bson::DateTime::from_millis(millis).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        let date = bson::DateTime::deserialize(deserializer)?;
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(date.timestamp_millis()))
            .ok_or_else(|| D::Error::custom("date out of range"))
    }
}

/// `bson_date` for a field that may be missing
#[cfg(feature = "mongodb")]
mod optional_bson_date {
    use iso8601_timestamp::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        at: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match at {
            Some(at) => super::bson_date::serialize(at, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        #[derive(Deserialize)]
        struct Date(#[serde(with = "super::bson_date")] Timestamp);

        Ok(Option::<Date>::deserialize(deserializer)?.map(|Date(at)| at))
    }
}

/// The launch a new channel would start with its server. Nothing makes one
/// yet: `create_protected_channel` refuses it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtServerLaunch {
    /// The goal that pays for the server
    pub goal_id: String,
}

auto_derived!(
    /// State of a Protected server's grant
    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum ServerProtectionState {
        /// Everything works
        Active,
        /// No new people and no new channels
        Grace,
        /// Over: messages are being deleted or are gone
        Expired,
        /// Ended for good by staff: no text, no files and no calls
        Terminated,
        /// The server is being deleted: as before, but no new channel or
        /// seat
        Ending,
        /// Messages can be read, nothing can be sent or downloaded. A state
        /// this build does not know reads as this one
        #[serde(other)]
        Frozen,
    }

    /// The grant of one Protected server (`server_protections`). The one
    /// source of truth: each of its text channels carries a
    /// `channel_entitlements` row that mirrors it (`server_scope`)
    pub struct ServerProtection {
        /// Server id
        #[serde(rename = "_id")]
        pub id: String,
        /// How the grant was obtained. A row made only to end the server is
        /// `AdminGrant`
        pub source: ChannelEntitlementSource,
        /// The tank that pays for it
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tank_id: Option<String>,
        /// Most people seated or cooling down at once across the whole
        /// server. `0` = nothing was ever granted
        pub slot_cap: u32,
        /// Most devices per person, fixed at the first grant. `0` = nothing
        /// was ever granted; it does not mean unlimited
        pub device_cap: u32,
        /// Current state
        pub state: ServerProtectionState,
        /// Who granted it, or who made the row
        pub granted_by: String,
        /// Raised by every transaction that depends on this row, so that two
        /// of them conflict
        #[serde(default)]
        pub txn_serial: i64,
        /// When the row was made
        pub created_at: Timestamp,
        /// While `Ending`: the state before, put back if the delete fails
        /// early
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ending_from: Option<ServerProtectionState>,
        /// Set in the transaction that first destroys something of the
        /// server because it ends. From then on the ending can't be undone.
        /// `ending_from` stays: it still says whether the server was
        /// terminated
        #[serde(default, skip_serializing_if = "crate::if_false")]
        pub ending_is_final: bool,
        /// While `Ending`: when the latest attempt to delete the server
        /// began. An ending without it counts as an old one. Stored as a
        /// BSON date
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "mongodb", serde(with = "optional_bson_date"))]
        pub ending_since: Option<Timestamp>,
        /// Who ended the server for good. For staff only
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub termination: Option<ServerTermination>,
        /// Once the server is over: from when its messages may be deleted.
        /// Missing until that is decided. Stored as a BSON date.
        ///
        /// Whatever brings an expired server back has to clear this,
        /// `messages_deleted_at` and `ending_is_final`: with an old date the
        /// next expiry deletes at once, and with an old end it never does
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "mongodb", serde(with = "optional_bson_date"))]
        pub messages_delete_after: Option<Timestamp>,
        /// When the last message was found to be gone. Stored as a BSON date
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "mongodb", serde(with = "optional_bson_date"))]
        pub messages_deleted_at: Option<Timestamp>,
    }

    /// Who ended a Protected server for good, when and why: the first time,
    /// if it was done more than once
    pub struct ServerTermination {
        /// The staff account
        pub by: String,
        /// When. Stored as a BSON date
        #[cfg_attr(feature = "mongodb", serde(with = "bson_date"))]
        pub at: Timestamp,
        /// The reason they gave
        pub reason: String,
    }

    /// One person's place in a Protected server (`server_slots`): one slot
    /// however many of its channels they are seated in. In use while
    /// `channels` is not empty or `cooldown_until` is in the future
    pub struct ServerSlot {
        /// `{server_id}:{user_id}`
        #[serde(rename = "_id")]
        pub id: String,
        /// Server id
        pub server_id: String,
        /// User id
        pub user_id: String,
        /// The channels the user is seated in
        #[serde(default)]
        pub channels: Vec<String>,
        /// Until when the slot stays taken once the last seat is released
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cooldown_until: Option<Timestamp>,
    }

    /// An id held for a protected channel its owner is about to create
    /// (`channel_reservations`)
    pub struct ChannelReservation {
        /// The id the channel will have
        #[serde(rename = "_id")]
        pub id: String,
        /// Server the channel will belong to
        pub server_id: String,
        /// The owner who reserved it
        pub owner_id: String,
        /// When the reservation lapses. Stored as a BSON date
        #[cfg_attr(feature = "mongodb", serde(with = "bson_date"))]
        pub expires_at: Timestamp,
    }

    /// A member asking for a seat in a Protected server
    /// (`server_seat_requests`)
    pub struct ServerSeatRequest {
        /// `{server_id}:{user_id}`
        #[serde(rename = "_id")]
        pub id: String,
        /// Server id
        pub server_id: String,
        /// The member asking
        pub user_id: String,
        /// When they asked. Stored as a BSON date
        #[cfg_attr(feature = "mongodb", serde(with = "bson_date"))]
        pub at: Timestamp,
    }

    /// Cached storage counters of one Protected server's pool
    /// (`protected_server_storage`), the server-wide form of
    /// `ProtectedChannelStorage`
    pub struct ProtectedServerStorage {
        /// Server id
        #[serde(rename = "_id")]
        pub id: String,
        /// Bytes of `Uploaded` and `Attached` blobs
        #[serde(default)]
        pub used: i64,
        /// Bytes of `Reserved` blobs
        #[serde(default)]
        pub reserved: i64,
        /// Extra storage on top of the allowance
        #[serde(default)]
        pub extra_bytes: i64,
        /// Bumped by every write
        #[serde(default)]
        pub version: i64,
    }

    /// Ciphertext bytes served from one Protected server on one UTC day
    /// (`protected_server_egress`), the server-wide form of
    /// `ProtectedChannelEgress`
    pub struct ProtectedServerEgress {
        /// `{server_id}:{yyyymmdd}`
        #[serde(rename = "_id")]
        pub id: String,
        /// Server id
        pub server_id: String,
        /// UTC day as `yyyymmdd`
        pub day: i32,
        /// Bytes served that day
        pub bytes: i64,
        /// End of the day plus two days. Stored as a BSON date
        #[cfg_attr(feature = "mongodb", serde(with = "bson_date"))]
        pub expires_at: Timestamp,
    }
);

impl ServerProtection {
    /// Whether calls are over in this server: it was terminated, and stays
    /// so while it is being deleted, or its deletion can't be undone any more
    pub fn calls_stopped(&self) -> bool {
        self.state == ServerProtectionState::Terminated
            || self.ending_from == Some(ServerProtectionState::Terminated)
            || self.ending_is_final
    }

    /// Whether staff ended this server, also while it is being deleted.
    /// Nobody can read its text channels any more
    pub fn closed_by_staff(&self) -> bool {
        self.state == ServerProtectionState::Terminated
            || self.ending_from == Some(ServerProtectionState::Terminated)
    }

    /// Whether the server is over and its messages may be deleted: it is
    /// terminated or expired, or it was when a deletion began that can't be
    /// undone any more
    pub fn is_over(&self) -> bool {
        self.state.is_over()
            || (self.state == ServerProtectionState::Ending
                && self.ending_is_final
                && self.ending_from.is_some_and(ServerProtectionState::is_over))
    }
}

impl ServerProtectionState {
    /// The state of the server's channel rows in this state. `None` = they
    /// stay as they are
    pub fn channel_state(self) -> Option<ChannelEntitlementState> {
        match self {
            ServerProtectionState::Active => Some(ChannelEntitlementState::Active),
            ServerProtectionState::Grace => Some(ChannelEntitlementState::Grace),
            ServerProtectionState::Frozen => Some(ChannelEntitlementState::Frozen),
            ServerProtectionState::Expired | ServerProtectionState::Terminated => {
                Some(ChannelEntitlementState::Deleted)
            }
            ServerProtectionState::Ending => None,
        }
    }

    /// Whether the server lives in this state: something can still be
    /// granted to it, and its state can still change
    pub fn is_live(self) -> bool {
        matches!(
            self,
            ServerProtectionState::Active
                | ServerProtectionState::Grace
                | ServerProtectionState::Frozen
        )
    }

    /// Whether the server is over for good in this state
    pub fn is_over(self) -> bool {
        matches!(
            self,
            ServerProtectionState::Expired | ServerProtectionState::Terminated
        )
    }
}

/// Refuse a state change `set_server_protection_state` does not make.
/// `Terminated` and `Ending` have methods of their own, and nothing brings
/// back a server whose messages are being deleted
pub fn check_state_change(from: ServerProtectionState, to: ServerProtectionState) -> Result<()> {
    if from.is_live() && (to.is_live() || to == ServerProtectionState::Expired) {
        Ok(())
    } else {
        Err(create_error!(InvalidOperation))
    }
}

/// What `begin_server_ending` found, undone
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndingUndo {
    /// Not ending, not known from what, or too late: nothing to put back
    Keep,
    /// The state goes back to this one
    PutBack(ServerProtectionState),
    /// The row was made only to end the server, and goes
    Remove,
}

/// How an ending is undone, from what the row holds
pub fn plan_ending_undo(
    state: ServerProtectionState,
    ending_from: Option<ServerProtectionState>,
    ending_is_final: bool,
    slot_cap: u32,
) -> EndingUndo {
    if ending_is_final {
        return EndingUndo::Keep;
    }
    match (state, ending_from) {
        (ServerProtectionState::Ending, Some(from)) => EndingUndo::PutBack(from),
        (ServerProtectionState::Ending, None) if slot_cap == 0 => EndingUndo::Remove,
        _ => EndingUndo::Keep,
    }
}

/// Whether an ending began before `began_before`. One that does not say when
/// it began did
pub fn ending_is_stale(ending_since: Option<Timestamp>, began_before: Timestamp) -> bool {
    ending_since.is_none_or(|since| since < began_before)
}

/// The row of a server that never had one, made in `state` by `made_by`
pub fn ungranted_protection(
    server_id: &str,
    state: ServerProtectionState,
    made_by: &str,
    now: Timestamp,
) -> ServerProtection {
    ServerProtection {
        id: server_id.to_string(),
        source: ChannelEntitlementSource::AdminGrant,
        tank_id: None,
        slot_cap: 0,
        device_cap: 0,
        state,
        granted_by: made_by.to_string(),
        txn_serial: 0,
        created_at: now,
        ending_from: None,
        ending_is_final: false,
        ending_since: None,
        termination: None,
        messages_delete_after: None,
        messages_deleted_at: None,
    }
}

/// Refuse a grant of a size no server can have
pub fn check_grant_size(slot_cap: u32, device_cap: u32) -> Result<()> {
    if !(1..=PROTECTED_SERVER_MAX_SEATS).contains(&slot_cap)
        || !(1..=PROTECTED_SERVER_MAX_DEVICES).contains(&device_cap)
    {
        return Err(create_error!(FailedValidation {
            error: "no Protected server can have this size".to_string()
        }));
    }
    Ok(())
}

/// The row a staff grant leaves: a first grant makes it, a later one only
/// changes the seats and must ask for the devices per person that were first
/// granted (`InvalidOperation`): whoever asks for others read the server
/// before the first grant. Refused below the slots in use (`SeatCapReached`)
pub fn plan_server_grant(
    stored: Option<&ServerProtection>,
    server_id: &str,
    slot_cap: u32,
    device_cap: u32,
    granted_by: &str,
    slots: &[ServerSlot],
    now: Timestamp,
) -> Result<ServerProtection> {
    check_grant_size(slot_cap, device_cap)?;
    let row = match stored {
        None => ServerProtection {
            slot_cap,
            device_cap,
            ..ungranted_protection(server_id, ServerProtectionState::Active, granted_by, now)
        },
        Some(stored) => {
            if !stored.state.is_live()
                || stored.source != ChannelEntitlementSource::AdminGrant
                || stored.device_cap == 0
                || stored.device_cap != device_cap
            {
                return Err(create_error!(InvalidOperation));
            }
            ServerProtection {
                slot_cap,
                granted_by: granted_by.to_string(),
                ..stored.clone()
            }
        }
    };
    if server_slots_used(slots, now) > slot_cap as usize {
        return Err(create_error!(SeatCapReached {
            max: slot_cap as usize
        }));
    }
    Ok(row)
}

impl ServerSlot {
    /// `{server_id}:{user_id}`
    pub fn composite_id(server_id: &str, user_id: &str) -> String {
        format!("{server_id}:{user_id}")
    }

    /// An empty slot
    pub fn new(server_id: &str, user_id: &str) -> ServerSlot {
        ServerSlot {
            id: ServerSlot::composite_id(server_id, user_id),
            server_id: server_id.to_string(),
            user_id: user_id.to_string(),
            channels: Vec::new(),
            cooldown_until: None,
        }
    }

    /// Whether the slot is taken: seated in a channel, or cooling down
    pub fn is_used(&self, now: Timestamp) -> bool {
        !self.channels.is_empty() || self.cooldown_until.is_some_and(|until| now < until)
    }

    /// Record a seat in `channel_id`. A running cooldown stays: coming back
    /// does not shorten it
    pub fn claim(&mut self, channel_id: &str) {
        if !self.channels.iter().any(|channel| channel == channel_id) {
            self.channels.push(channel_id.to_string());
        }
    }

    /// Take the seats a release names out. The cooldown only ever gets later
    pub fn release(&mut self, release: &SlotRelease) {
        self.channels
            .retain(|channel| !release.channel_ids.contains(channel));
        self.cooldown_until = self.cooldown_until.max(release.cooldown_until);
    }
}

/// Slots in use among `slots`
pub fn server_slots_used(slots: &[ServerSlot], now: Timestamp) -> usize {
    slots.iter().filter(|slot| slot.is_used(now)).count()
}

/// Whether every one of `users` has a slot in the server or can take one.
/// Only a person without a slot in use counts as a new one, and a slot that
/// the same write frees does not count as free yet, as for a channel's own
/// seats
pub fn check_slot_claims(
    slots: &[ServerSlot],
    slot_cap: u32,
    users: &[String],
    now: Timestamp,
) -> Result<()> {
    let fresh = users
        .iter()
        .filter(|user| {
            !slots
                .iter()
                .any(|slot| slot.user_id == **user && slot.is_used(now))
        })
        .count();
    if fresh > 0 && server_slots_used(slots, now) + fresh > slot_cap as usize {
        return Err(create_error!(SeatCapReached {
            max: slot_cap as usize
        }));
    }
    Ok(())
}

/// What a release of one person's seats does to their slot. Every way of
/// releasing a seat goes through this
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRelease {
    pub user_id: String,
    /// The channels whose seats were released
    pub channel_ids: Vec<String>,
    /// The latest cooldown among those seats; `None` when none of them cools
    pub cooldown_until: Option<Timestamp>,
}

/// The slot releases of seat rows that were just released, one per person
pub fn slot_releases<'a>(released: impl IntoIterator<Item = &'a ChannelSeat>) -> Vec<SlotRelease> {
    let mut by_user = std::collections::BTreeMap::<&str, SlotRelease>::new();
    for seat in released {
        let release = by_user
            .entry(seat.user_id.as_str())
            .or_insert_with(|| SlotRelease {
                user_id: seat.user_id.clone(),
                channel_ids: Vec::new(),
                cooldown_until: None,
            });
        release.channel_ids.push(seat.channel_id.clone());
        release.cooldown_until = release.cooldown_until.max(seat.cooldown_until);
    }
    by_user.into_values().collect()
}

/// The slot a person should have, from their seats in the server's
/// channels. `gone` are channels whose rows can't tell any more (their
/// messages are deleted): what the slot says about them stays. `None` when
/// nothing changes
pub fn plan_slot_repair(
    stored: Option<&ServerSlot>,
    server_id: &str,
    user_id: &str,
    seats: &[ChannelSeat],
    gone: &std::collections::BTreeSet<String>,
    now: Timestamp,
) -> Option<ServerSlot> {
    let mut slot = stored
        .cloned()
        .unwrap_or_else(|| ServerSlot::new(server_id, user_id));
    let mut channels: Vec<String> = slot
        .channels
        .iter()
        .filter(|channel| {
            gone.contains(*channel)
                || seats
                    .iter()
                    .any(|seat| seat.is_active() && seat.channel_id == **channel)
        })
        .cloned()
        .collect();
    for seat in seats {
        if gone.contains(&seat.channel_id) {
            continue;
        }
        if seat.is_active() && !channels.contains(&seat.channel_id) {
            channels.push(seat.channel_id.clone());
        }
        if seat.is_cooling(now) {
            slot.cooldown_until = slot.cooldown_until.max(seat.cooldown_until);
        }
    }
    slot.channels = channels;

    let before = stored.cloned();
    match before {
        Some(before) => (before != slot).then_some(slot),
        None => slot.is_used(now).then_some(slot),
    }
}

/// What `repair_server_slots` did
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSlotRepair {
    /// The server is gone, and so are its slots, reservations, requests,
    /// storage counters and protection row
    pub server_gone: bool,
    /// Slots that were written
    pub repaired: usize,
    /// People whose rows could not be read. Their slots are as they were
    pub failed: usize,
}

/// A server that is over and whose messages are not known to be gone
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedServer {
    /// Server id
    pub id: String,
    /// From when its messages may be deleted; `None` = not decided yet
    pub delete_after: Option<Timestamp>,
}

/// What one piece of deleting the messages of a server that is over did
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedServerPiece {
    /// This many rows are gone; `0` = there were none left
    Deleted(u64),
    /// A legal hold is set: nothing was deleted
    Held,
    /// The server is not over or not due, or the channel is not one of its
    /// own that went with it: nothing was deleted
    Refused,
}

/// What a state change did to the server's channel rows
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelFanOut {
    /// Channel rows now in the server's state
    pub rows: u64,
    /// Protected channels the server has
    pub channels: u64,
}

impl ChannelFanOut {
    /// Report (ids only) a server whose channels and channel rows don't
    /// match. The change itself stands for the rows there are
    pub fn report(&self, server_id: &str) {
        if self.rows == self.channels {
            return;
        }
        let message = format!(
            "protected server rows do not match its channels: server={server_id} rows={} channels={}",
            self.rows, self.channels
        );
        log::error!("{message}");
        revolt_config::capture_message(&message, revolt_config::Level::Error);
    }
}

/// Most channels a server may have, read once per create, before any lock
/// or transaction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerChannelLimits {
    /// Text channels of a Protected server
    pub text: usize,
    /// Channels of any server
    pub total: usize,
}

impl ServerChannelLimits {
    /// The configured limits
    pub(crate) async fn read() -> ServerChannelLimits {
        let config = revolt_config::config().await;
        ServerChannelLimits {
            text: config
                .features
                .protected_channels
                .server_max_text_channels
                .min(PROTECTED_SERVER_MAX_TEXT_CHANNELS) as usize,
            total: config.features.limits.global.server_channels,
        }
    }

    /// Refuse one more text channel in a server that has `text` of them and
    /// `total` channels of every kind
    pub fn check(&self, text: usize, total: usize) -> Result<()> {
        if text >= self.text {
            return Err(create_error!(TooManyChannels { max: self.text }));
        }
        // As for the channels of an ordinary server
        if total > self.total {
            return Err(create_error!(TooManyChannels { max: self.total }));
        }
        Ok(())
    }
}

/// A channel about to be created with its first seat list
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProtectedChannel {
    /// As it is stored: already `protected`
    pub channel: Channel,
    pub server_id: String,
    /// The signer of the first list, who must own the server
    pub owner_id: String,
}

/// Check a channel and its first list on their own, before any row is read:
/// an empty text channel, and a list that brings no older history
pub fn plan_new_protected_channel(
    channel: &Channel,
    submission: &SeatListSubmission,
    launch: Option<&ProtServerLaunch>,
) -> Result<NewProtectedChannel> {
    if launch.is_some() {
        return Err(create_error!(InvalidOperation));
    }
    let body = SeatListBody::parse(&submission.body)?;
    if body.v2.as_ref().is_some_and(|lines| {
        lines.history_boundary.is_some() || lines.pre_history == SeatListPreHistory::Wiped
    }) {
        return Err(create_error!(InvalidOperation));
    }

    let mut channel = channel.clone();
    let server_id = match &mut channel {
        Channel::TextChannel {
            server,
            voice: None,
            last_message_id: None,
            protected_history: None,
            no_text: false,
            announcement,
            protected,
            ..
        } if *announcement != Some(true) => {
            *protected = true;
            server.clone()
        }
        _ => return Err(create_error!(InvalidOperation)),
    };
    if body.channel_id != channel.id() {
        return Err(create_error!(InvalidOperation));
    }
    Ok(NewProtectedChannel {
        channel,
        server_id,
        owner_id: body.signer_user_id,
    })
}

/// The channel row that mirrors an active grant
pub fn mirrored_entitlement(
    protection: &ServerProtection,
    channel_id: &str,
    now: Timestamp,
) -> Result<ChannelEntitlement> {
    // `0` means unlimited on a channel row and "never granted" here
    if protection.state != ServerProtectionState::Active
        || protection.slot_cap == 0
        || protection.device_cap == 0
    {
        return Err(create_error!(InvalidOperation));
    }
    Ok(ChannelEntitlement {
        id: ulid::Ulid::new().to_string(),
        channel_id: channel_id.to_string(),
        server_id: protection.id.clone(),
        source: protection.source.clone(),
        slot_cap: protection.slot_cap,
        device_cap: Some(protection.device_cap),
        state: ChannelEntitlementState::Active,
        granted_by: protection.granted_by.clone(),
        created_at: now,
        server_scope: true,
    })
}

/// When a reservation made at `now` lapses
pub fn reservation_expiry(now: Timestamp) -> Result<Timestamp> {
    now.checked_add(Duration::minutes(CHANNEL_RESERVATION_MINUTES))
        .ok_or_else(|| create_error!(InternalError))
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Duration, Timestamp};
    use serde::{de::DeserializeOwned, Serialize};
    use serde_json::json;

    use super::*;

    const SERVER: &str = "01SERVER00000000000000000000";

    fn at(ms: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(ms))
            .expect("timestamp")
    }

    fn protection() -> ServerProtection {
        ServerProtection {
            id: SERVER.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            tank_id: None,
            slot_cap: 10,
            device_cap: 4,
            state: ServerProtectionState::Active,
            granted_by: "01ADMIN".to_string(),
            txn_serial: 3,
            created_at: at(1_790_812_800_000),
            ending_from: None,
            ending_is_final: false,
            ending_since: None,
            termination: None,
            messages_delete_after: None,
            messages_deleted_at: None,
        }
    }

    /// Through JSON and, with the Mongo driver, through the bytes it stores
    fn round_trips<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(row: &T) {
        let value = serde_json::to_value(row).expect("encode");
        assert_eq!(&serde_json::from_value::<T>(value).expect("decode"), row);

        #[cfg(feature = "mongodb")]
        {
            let bytes = bson::to_vec(row).expect("encode bson");
            assert_eq!(&bson::from_slice::<T>(&bytes).expect("decode bson"), row);
        }
    }

    #[test]
    fn every_new_row_round_trips() {
        round_trips(&protection());
        round_trips(&ServerProtection {
            source: ChannelEntitlementSource::Prot,
            tank_id: Some("01TANK".to_string()),
            state: ServerProtectionState::Ending,
            ending_from: Some(ServerProtectionState::Grace),
            ending_is_final: true,
            ending_since: Some(at(1_790_812_800_123)),
            termination: Some(ServerTermination {
                by: "01STAFF".to_string(),
                at: at(1_790_812_800_123),
                reason: "$abuse".to_string(),
            }),
            ..protection()
        });
        for cooldown_until in [None, Some(at(1_790_812_800_123))] {
            round_trips(&ServerSlot {
                id: format!("{SERVER}:01USER"),
                server_id: SERVER.to_string(),
                user_id: "01USER".to_string(),
                channels: vec!["01CHANNEL".to_string()],
                cooldown_until,
            });
        }
        round_trips(&ChannelReservation {
            id: "01CHANNEL".to_string(),
            server_id: SERVER.to_string(),
            owner_id: "01OWNER".to_string(),
            expires_at: at(1_790_812_800_123),
        });
        round_trips(&ServerSeatRequest {
            id: format!("{SERVER}:01USER"),
            server_id: SERVER.to_string(),
            user_id: "01USER".to_string(),
            at: at(1_790_812_800_123),
        });
        round_trips(&ProtectedServerStorage {
            id: SERVER.to_string(),
            used: 5,
            reserved: 6,
            extra_bytes: 7,
            version: 8,
        });
        round_trips(&ProtectedServerEgress {
            id: format!("{SERVER}:20261001"),
            server_id: SERVER.to_string(),
            day: 20_261_001,
            bytes: 9,
            expires_at: at(1_790_812_800_000),
        });
    }

    /// Control: `ending_is_final` written while it is `false`, or either of
    /// the last two fields while it is `None`: the release before this one
    /// has no such fields
    #[test]
    fn a_protection_is_stored_under_these_keys() {
        assert_eq!(
            serde_json::to_value(protection()).expect("encode"),
            json!({
                "_id": SERVER,
                "source": "AdminGrant",
                "slot_cap": 10,
                "device_cap": 4,
                "state": "active",
                "granted_by": "01ADMIN",
                "txn_serial": 3,
                "created_at": "2026-10-01T00:00:00.000Z",
            })
        );
    }

    /// Control: the check of `ending_is_final` dropped
    #[test]
    fn an_ending_is_undone_only_before_it_is_final() {
        use ServerProtectionState::{Active, Ending, Grace, Terminated};

        for (state, from, cap, undo) in [
            (Ending, Some(Grace), 10, EndingUndo::PutBack(Grace)),
            (Ending, Some(Terminated), 0, EndingUndo::PutBack(Terminated)),
            (Ending, None, 0, EndingUndo::Remove),
            (Ending, None, 10, EndingUndo::Keep),
            (Active, None, 10, EndingUndo::Keep),
            (Terminated, None, 0, EndingUndo::Keep),
        ] {
            assert_eq!(plan_ending_undo(state, from, false, cap), undo, "{state:?}");
            assert_eq!(plan_ending_undo(state, from, true, cap), EndingUndo::Keep);
        }
    }

    #[test]
    fn the_states_are_written_in_lower_case() {
        for (state, wire) in [
            (ServerProtectionState::Active, "active"),
            (ServerProtectionState::Grace, "grace"),
            (ServerProtectionState::Frozen, "frozen"),
            (ServerProtectionState::Expired, "expired"),
            (ServerProtectionState::Terminated, "terminated"),
            (ServerProtectionState::Ending, "ending"),
        ] {
            assert_eq!(serde_json::to_value(state).expect("encode"), json!(wire));
            assert_eq!(
                serde_json::from_value::<ServerProtectionState>(json!(wire)).expect("decode"),
                state
            );
        }
    }

    /// Control: the `serde(other)` removed, and the row stops decoding
    #[test]
    fn an_unknown_state_reads_as_frozen() {
        let mut value = serde_json::to_value(protection()).expect("encode");
        value["state"] = json!("paused");
        value["ending_from"] = json!("paused");
        let row: ServerProtection = serde_json::from_value(value.clone()).expect("decode");
        assert_eq!(row.state, ServerProtectionState::Frozen);
        assert_eq!(row.ending_from, Some(ServerProtectionState::Frozen));

        #[cfg(feature = "mongodb")]
        {
            let bytes = bson::to_vec(&json!({ "state": "paused" })).expect("encode bson");
            #[derive(serde::Deserialize)]
            struct Row {
                state: ServerProtectionState,
            }
            let row: Row = bson::from_slice(&bytes).expect("decode bson");
            assert_eq!(row.state, ServerProtectionState::Frozen);
        }
    }

    /// Only an ending that began strictly earlier, or does not say when it
    /// began, is an old one.
    /// Control: `<=` instead of `<`; `is_some_and` instead of `is_none_or`
    #[test]
    fn an_ending_is_stale_by_when_it_began() {
        for (since, stale) in [
            (None, true),
            (Some(4), true),
            (Some(5), false),
            (Some(6), false),
        ] {
            assert_eq!(ending_is_stale(since.map(at), at(5)), stale, "{since:?}");
        }
    }

    /// Control: `ending_is_final` not asked in `calls_stopped`
    #[test]
    fn calls_stop_only_in_a_terminated_server() {
        use ServerProtectionState::*;

        for state in [Active, Grace, Frozen, Expired, Terminated, Ending] {
            let row = ServerProtection {
                state,
                ..protection()
            };
            assert_eq!(row.calls_stopped(), state == Terminated, "{state:?}");

            let ending = ServerProtection {
                state: Ending,
                ending_from: Some(state),
                ..protection()
            };
            assert_eq!(ending.calls_stopped(), state == Terminated, "{state:?}");

            // Being deleted, and it can't be undone any more
            let last = ServerProtection {
                ending_is_final: true,
                ..ending
            };
            assert!(last.calls_stopped(), "{state:?}");
        }
    }

    /// The fields a TTL index reads are BSON dates in the stored bytes, and
    /// so are the dates of an ending.
    /// Control: the `serde(with)` removed from one of them
    #[cfg(feature = "mongodb")]
    #[test]
    fn the_expiry_fields_are_stored_as_dates() {
        fn stored<T: Serialize>(row: &T) -> bson::Document {
            bson::from_slice(&bson::to_vec(row).expect("encode")).expect("a document")
        }

        let date = bson::DateTime::from_millis(1_790_812_800_123);
        let expires_at = at(1_790_812_800_123);
        let reservation = stored(&ChannelReservation {
            id: "01CHANNEL".to_string(),
            server_id: SERVER.to_string(),
            owner_id: "01OWNER".to_string(),
            expires_at,
        });
        assert_eq!(
            reservation.get_datetime("expires_at").expect("a date"),
            &date
        );

        let request = stored(&ServerSeatRequest {
            id: format!("{SERVER}:01USER"),
            server_id: SERVER.to_string(),
            user_id: "01USER".to_string(),
            at: expires_at,
        });
        assert_eq!(request.get_datetime("at").expect("a date"), &date);

        let egress = stored(&ProtectedServerEgress {
            id: format!("{SERVER}:20261001"),
            server_id: SERVER.to_string(),
            day: 20_261_001,
            bytes: 9,
            expires_at,
        });
        assert_eq!(egress.get_datetime("expires_at").expect("a date"), &date);

        let ended = stored(&ServerProtection {
            ending_since: Some(expires_at),
            messages_delete_after: Some(expires_at),
            messages_deleted_at: Some(expires_at),
            termination: Some(ServerTermination {
                by: "01STAFF".to_string(),
                at: expires_at,
                reason: "abuse".to_string(),
            }),
            ..protection()
        });
        for field in [
            "ending_since",
            "messages_delete_after",
            "messages_deleted_at",
        ] {
            assert_eq!(ended.get_datetime(field).expect("a date"), &date, "{field}");
        }
        let termination = ended.get_document("termination").expect("a document");
        assert_eq!(termination.get_datetime("at").expect("a date"), &date);
    }
}
