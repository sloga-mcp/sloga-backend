use std::fmt;
use std::time::{Duration, SystemTime};

use revolt_result::Result;
use ulid::Ulid;

use crate::{Database, SEAT_REQUEST_DAYS};

auto_derived!(
    /// Ratelimit Event
    pub struct RatelimitEvent {
        /// Id
        #[serde(rename = "_id")]
        pub id: String,
        /// Relevant Object Id
        pub target_id: String,
        /// Type of event
        pub event_type: RatelimitEventType,
    }

    /// Event type
    pub enum RatelimitEventType {
        DiscriminatorChange,
        /// MLS KeyPackage claim, keyed per (claimer, target device) pair
        /// (media E2EE — plan §1.4 racing-admitter accounting)
        MlsKeyPackageClaim,
        /// Asking for a seat in a Protected server, keyed per (server, person)
        ServerSeatRequest,
        /// Notifying the owner of a Protected server that someone asked,
        /// keyed per server
        ServerSeatRequestNotice,
    }
);

impl fmt::Display for RatelimitEventType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl RatelimitEventType {
    /// How long an event of this kind is stored; `None` = it stays. Never
    /// shorter than the limit it is read for.
    ///
    /// Those of a seat request say who asked in which server, so they go
    /// when the request itself does. The limits they are read for are a day
    /// and an hour. Claims are many, two for each device in every encrypted
    /// call, and their limit looks back one minute
    pub fn keep_for(&self) -> Option<Duration> {
        match self {
            RatelimitEventType::ServerSeatRequest | RatelimitEventType::ServerSeatRequestNotice => {
                Some(Duration::from_secs(SEAT_REQUEST_DAYS as u64 * 24 * 60 * 60))
            }
            RatelimitEventType::MlsKeyPackageClaim => Some(Duration::from_secs(60 * 60)),
            RatelimitEventType::DiscriminatorChange => None,
        }
    }
}

#[allow(clippy::disallowed_methods)]
impl RatelimitEvent {
    /// When the event is deleted: `keep_for` after the time in its id, or
    /// after now for an id that has none. `None` = it stays
    pub fn expires_at(&self) -> Option<SystemTime> {
        let created = Ulid::from_string(&self.id)
            .map(|id| id.datetime())
            .unwrap_or_else(|_| SystemTime::now());
        self.event_type.keep_for().map(|keep| created + keep)
    }

    /// Create ratelimit event
    pub async fn create(
        db: &Database,
        target_id: String,
        event_type: RatelimitEventType,
    ) -> Result<()> {
        db.insert_ratelimit_event(&RatelimitEvent {
            id: Ulid::new().to_string(),
            target_id,
            event_type,
        })
        .await
    }
}
