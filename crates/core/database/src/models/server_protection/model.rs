use iso8601_timestamp::Timestamp;

use crate::ChannelEntitlementSource;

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
    /// so while it is being deleted
    pub fn calls_stopped(&self) -> bool {
        self.state == ServerProtectionState::Terminated
            || self.ending_from == Some(ServerProtectionState::Terminated)
    }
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
            device_cap: 5,
            state: ServerProtectionState::Active,
            granted_by: "01ADMIN".to_string(),
            txn_serial: 3,
            created_at: at(1_790_812_800_000),
            ending_from: None,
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

    #[test]
    fn a_protection_is_stored_under_these_keys() {
        assert_eq!(
            serde_json::to_value(protection()).expect("encode"),
            json!({
                "_id": SERVER,
                "source": "AdminGrant",
                "slot_cap": 10,
                "device_cap": 5,
                "state": "active",
                "granted_by": "01ADMIN",
                "txn_serial": 3,
                "created_at": "2026-10-01T00:00:00.000Z",
            })
        );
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
        }
    }

    /// The fields a TTL index reads are BSON dates in the stored bytes.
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
    }
}
