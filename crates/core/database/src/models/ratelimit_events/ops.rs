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

    const HOUR: Duration = Duration::from_secs(60 * 60);
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    const THIRTY_DAYS: Duration = Duration::from_secs(30 * 24 * 60 * 60);

    /// `KINDS`, and a `match` made from the same list: a kind that is left
    /// out of it does not compile
    macro_rules! kinds {
        ($($kind:ident => $keep:expr),+ $(,)?) => {
            const KINDS: [(RatelimitEventType, Option<Duration>); [$(stringify!($kind)),+].len()] =
                [$((RatelimitEventType::$kind, $keep)),+];

            const _: fn(&RatelimitEventType) = |kind| match kind {
                $(RatelimitEventType::$kind => {})+
            };
        };
    }

    // Every kind, and how long it is kept
    kinds! {
        DiscriminatorChange => None,
        MlsKeyPackageClaim => Some(HOUR),
        ServerSeatRequest => Some(THIRTY_DAYS),
        ServerSeatRequestNotice => Some(THIRTY_DAYS),
    }

    fn event(event_type: RatelimitEventType, at: SystemTime) -> RatelimitEvent {
        RatelimitEvent {
            id: Ulid::from_datetime(at).to_string(),
            target_id: format!("target of {event_type}"),
            event_type,
        }
    }

    /// The events of a seat request go thirty days after they came to be,
    /// and a claim of a key package after an hour. The limits read the first
    /// two for a day at most and a claim for a minute.
    ///
    /// Controls: an hour as the time those of a request are kept; no time
    /// for a claim; a time for the one kind that stays
    #[test]
    fn events_of_a_seat_request_are_kept_for_thirty_days() {
        // Whole milliseconds, as an id holds them
        let at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_790_812_800_123);
        for (kind, keep) in KINDS {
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

    /// The database is told when to delete an event of a seat request and a
    /// claim, and nothing about the kind that stays. The in-memory driver
    /// deletes the ones that are too old whenever another comes in.
    ///
    /// Controls: the date stored as a string or a number (Mongo); the kind
    /// not asked when old rows go (Reference); no time for a claim in
    /// `keep_for` (both)
    #[tokio::test]
    async fn an_event_of_a_seat_request_does_not_stay() {
        database_test!(|db| async move {
            let now = SystemTime::now();
            let mut stored = Vec::new();
            for (kind, keep) in KINDS {
                // One within its time and one past it
                let ages = if keep == Some(HOUR) {
                    [HOUR / 2, HOUR * 2]
                } else {
                    [DAY * 29, DAY * 31]
                };
                for age in ages {
                    let event = event(kind.clone(), now - age);
                    db.insert_ratelimit_event(&event).await.expect("an event");
                    stored.push((event, keep, age));
                }
            }

            match &db {
                Database::Reference(reference) => {
                    // The next one, of a kind that has no date itself
                    let next = event(RatelimitEventType::DiscriminatorChange, now);
                    db.insert_ratelimit_event(&next).await.expect("an event");
                    let left = reference.ratelimit_events.lock().await;
                    for (event, keep, age) in &stored {
                        let stays = keep.is_none_or(|keep| *age < keep);
                        assert_eq!(left.get(&event.id), stays.then_some(event));
                    }
                    assert_eq!(left.len(), 6);
                }
                #[cfg(feature = "mongodb")]
                Database::MongoDb(mongo) => {
                    for (event, keep, age) in &stored {
                        let filter = doc! { "_id": &event.id };
                        // The index that deletes may be quicker than this
                        let Some(mut row) = mongo
                            .col::<bson::Document>("ratelimit_events")
                            .find_one(filter)
                            .await
                            .expect("find")
                        else {
                            assert!(keep.is_some_and(|keep| *age > keep), "{event:?}");
                            continue;
                        };
                        let date = row.remove("expires_at");
                        let wanted = event
                            .expires_at()
                            .map(|at| bson::Bson::DateTime(bson::DateTime::from_system_time(at)));
                        assert_eq!(date, wanted, "{event:?}");
                        assert_eq!(date.is_some(), keep.is_some(), "{event:?}");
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

    /// Mongo: of all kinds `create` stores a date only for one that goes.
    /// The one index of the collection that deletes is on that date and
    /// holds no row without it, in a new database and after the next start.
    ///
    /// Controls: a time in `keep_for` for the kind that stays; the date left
    /// out of `insert_ratelimit_event`; in `protected_server_indexes` the
    /// partial filter left out, another field, or seconds other than 0
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn only_a_kind_that_goes_gets_a_date_and_the_index_reads_nothing_else() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE only_a_kind_that_goes_gets_a_date_and_the_index_reads_nothing_else: \
                     Mongo only"
                );
                return;
            };
            for start in ["a new database", "the next start"] {
                db.migrate_database().await.expect("schema");
                let reply = mongo
                    .db()
                    .run_command(doc! { "listIndexes": "ratelimit_events" })
                    .await
                    .expect("listIndexes");
                let mut deleting: Vec<bson::Document> = reply
                    .get_document("cursor")
                    .and_then(|cursor| cursor.get_array("firstBatch"))
                    .expect("the first batch")
                    .iter()
                    .map(|index| index.as_document().expect("an index").clone())
                    .filter(|index| index.contains_key("expireAfterSeconds"))
                    .collect();
                for index in &mut deleting {
                    index.remove("v");
                    index.remove("ns");
                }
                assert_eq!(
                    deleting,
                    [doc! {
                        "key": { "expires_at": 1_i32 },
                        "name": "ratelimit_events_expires",
                        "expireAfterSeconds": 0_i32,
                        "partialFilterExpression": { "expires_at": { "$exists": true } }
                    }],
                    "{start}"
                );
            }

            for (kind, keep) in KINDS {
                let target = format!("target of {kind}");
                // An id holds whole milliseconds
                let before = SystemTime::now() - Duration::from_millis(1);
                RatelimitEvent::create(&db, target.clone(), kind.clone())
                    .await
                    .expect("an event");
                let after = SystemTime::now();

                let mut row = mongo
                    .col::<bson::Document>("ratelimit_events")
                    .find_one(doc! { "target_id": &target })
                    .await
                    .expect("find")
                    .expect("the row");
                let date = row.remove("expires_at");
                match (keep, date) {
                    (None, None) => {}
                    (Some(keep), Some(bson::Bson::DateTime(date))) => {
                        let date = date.to_system_time();
                        assert!(date >= before + keep && date <= after + keep, "{kind}");
                    }
                    (_, date) => panic!("{kind} is stored with {date:?}"),
                }
                assert!(row.remove("_id").is_some());
                assert_eq!(
                    row,
                    doc! { "target_id": target, "event_type": kind.to_string() }
                );
            }
        });
    }

    /// Mongo's own deletion takes the rows whose date has passed, and leaves
    /// those of the same age that have none, of every kind, and those whose
    /// date is to come. It runs once a minute, so this test waits for it.
    ///
    /// Controls: the date left out of `insert_ratelimit_event`, or stored as
    /// a string (nothing goes); a time in `keep_for` for the kind that stays
    /// (one that stays goes)
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn the_database_deletes_the_rows_past_their_date_and_no_other() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE the_database_deletes_the_rows_past_their_date_and_no_other: Mongo only"
                );
                return;
            };
            db.migrate_database().await.expect("schema");
            let rows = mongo.col::<bson::Document>("ratelimit_events");
            let now = SystemTime::now();
            let old = now - DAY * 31;

            let mut stay = Vec::new();
            for (kind, keep) in KINDS {
                // As every row was before there were dates
                let undated = event(kind.clone(), old);
                rows.insert_one(bson::to_document(&undated).expect("encode"))
                    .await
                    .expect("an undated row");
                stay.push(undated.id);

                let fresh = event(kind.clone(), now - keep.unwrap_or(DAY) / 2);
                db.insert_ratelimit_event(&fresh).await.expect("an event");
                stay.push(fresh.id);
            }
            let mut go = Vec::new();
            for (kind, keep) in KINDS {
                let event = event(kind, old);
                db.insert_ratelimit_event(&event).await.expect("an event");
                if keep.is_some() {
                    go.push(event.id);
                } else {
                    stay.push(event.id);
                }
            }

            let due = doc! { "_id": { "$in": go } };
            for second in 0.. {
                let left = rows.count_documents(due.clone()).await.expect("count");
                if left == 0 {
                    break;
                }
                assert!(
                    second < 90,
                    "{left} rows are past their date and still there"
                );
                tokio::time::sleep(Duration::from_secs(1)).await;
            }

            let mut left: Vec<String> = rows
                .distinct("_id", doc! {})
                .await
                .expect("the ids")
                .iter()
                .map(|id| id.as_str().expect("a string").to_string())
                .collect();
            left.sort();
            stay.sort();
            assert_eq!(left, stay);
        });
    }
}
