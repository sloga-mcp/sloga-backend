use std::time::Duration;

use crate::{revolt_result::Result, RatelimitEvent, RatelimitEventType};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

#[async_trait]
pub trait AbstractRatelimitEvents: Sync + Send {
    /// Insert a new ratelimit event, which is deleted at its `expires_at`
    async fn insert_ratelimit_event(&self, event: &RatelimitEvent) -> Result<()>;

    /// Count number of events in given duration and check if we've hit the limit
    async fn has_ratelimited(
        &self,
        target_id: &str,
        event_type: RatelimitEventType,
        period: Duration,
        count: usize,
    ) -> Result<bool>;
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use ulid::Ulid;

    use crate::{Database, RatelimitEvent, RatelimitEventType};

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    /// Every kind, and after how many days it goes
    const KINDS: [(RatelimitEventType, Option<u32>); 4] = [
        (RatelimitEventType::DiscriminatorChange, None),
        (RatelimitEventType::MlsKeyPackageClaim, None),
        (RatelimitEventType::ServerSeatRequest, Some(30)),
        (RatelimitEventType::ServerSeatRequestNotice, Some(30)),
    ];

    fn event(event_type: RatelimitEventType, at: SystemTime) -> RatelimitEvent {
        RatelimitEvent {
            id: Ulid::from_datetime(at).to_string(),
            target_id: format!("target of {event_type}"),
            event_type,
        }
    }

    /// Only the events of a seat request go, thirty days after they came to
    /// be. The two limits read them for a day at most.
    ///
    /// Controls: an hour as the time they are kept; a time for one of the
    /// other two kinds
    #[test]
    fn events_of_a_seat_request_are_kept_for_thirty_days() {
        // Whole milliseconds, as an id holds them
        let at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_790_812_800_123);
        for (kind, days) in KINDS {
            let keep = days.map(|days| DAY * days);
            assert_eq!(kind.keep_for(), keep, "{kind}");
            let expires = event(kind.clone(), at).expires_at();
            assert_eq!(expires, keep.map(|keep| at + keep), "{kind}");

            // An id without a time counts from now, and is not kept for ever
            let odd = RatelimitEvent {
                id: "odd".to_string(),
                ..event(kind.clone(), at)
            };
            let before = SystemTime::now();
            assert_eq!(odd.expires_at().is_some(), keep.is_some(), "{kind}");
            if let (Some(expires), Some(keep)) = (odd.expires_at(), keep) {
                assert!(expires >= before + keep, "{kind}");
            }
        }
    }

    /// The database is told when to delete an event of a seat request, and
    /// nothing about the others. The in-memory driver deletes the ones that
    /// are too old whenever another comes in.
    ///
    /// Controls: the date stored as a string or a number (Mongo); the kind
    /// not asked when old rows go (Reference)
    #[tokio::test]
    async fn an_event_of_a_seat_request_does_not_stay() {
        database_test!(|db| async move {
            let now = SystemTime::now();
            let mut stored = Vec::new();
            for (kind, days) in KINDS {
                for age in [29, 31] {
                    let event = event(kind.clone(), now - DAY * age);
                    db.insert_ratelimit_event(&event).await.expect("an event");
                    stored.push((event, days, age));
                }
            }

            match &db {
                Database::Reference(reference) => {
                    // The next one, of a kind that has no date itself
                    let next = event(RatelimitEventType::DiscriminatorChange, now);
                    db.insert_ratelimit_event(&next).await.expect("an event");
                    let left = reference.ratelimit_events.lock().await;
                    for (event, days, age) in &stored {
                        let stays = days.is_none_or(|days| *age < days);
                        assert_eq!(left.get(&event.id), stays.then_some(event));
                    }
                    assert_eq!(left.len(), 7);
                }
                #[cfg(feature = "mongodb")]
                Database::MongoDb(mongo) => {
                    for (event, days, age) in &stored {
                        let filter = doc! { "_id": &event.id };
                        // The index that deletes may be quicker than this
                        let Some(mut row) = mongo
                            .col::<bson::Document>("ratelimit_events")
                            .find_one(filter)
                            .await
                            .expect("find")
                        else {
                            assert!(days.is_some_and(|days| *age > days), "{event:?}");
                            continue;
                        };
                        let date = row.remove("expires_at");
                        let wanted = event
                            .expires_at()
                            .map(|at| bson::Bson::DateTime(bson::DateTime::from_system_time(at)));
                        assert_eq!(date, wanted, "{event:?}");
                        assert_eq!(date.is_some(), days.is_some(), "{event:?}");
                        assert_eq!(
                            row,
                            bson::to_document(event).expect("encode"),
                            "nothing else is stored"
                        );
                    }
                }
            }

            // The limit reads them as before
            let kind = RatelimitEventType::ServerSeatRequest;
            let target = format!("target of {kind}");
            for (days, count, limited) in [(30, 1, true), (30, 2, false), (28, 1, false)] {
                let answer = db
                    .has_ratelimited(&target, kind.clone(), DAY * days, count)
                    .await
                    .expect("the limit");
                assert_eq!(answer, limited, "{count} in {days} days");
            }
        });
    }
}
