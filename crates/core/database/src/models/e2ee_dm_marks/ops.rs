use revolt_result::Result;

use crate::E2EEDmMark;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The encrypted mark on a direct message, one row per channel. No event is
/// sent for any of these writes.
#[async_trait]
pub trait AbstractE2EEDmMarks: Sync + Send {
    /// The channel's mark, `None` when it has none (never NotFound)
    async fn fetch_e2ee_dm_mark(&self, channel_id: &str) -> Result<Option<E2EEDmMark>>;

    /// Insert the mark when the channel has none. An existing mark is kept
    /// exactly as it is, `marked_at` included. Returns whether a row was
    /// inserted.
    async fn set_e2ee_dm_mark(&self, mark: &E2EEDmMark) -> Result<bool>;

    /// Delete the channel's mark; returns whether it existed
    async fn clear_e2ee_dm_mark(&self, channel_id: &str) -> Result<bool>;

    /// Channel ids of the marks whose `recipients` contain the user, sorted
    async fn fetch_e2ee_dm_marks_for_user(&self, user_id: &str) -> Result<Vec<String>>;

    /// Delete every mark whose `recipients` contain the user (account
    /// deletion); returns how many were deleted
    async fn delete_e2ee_dm_marks_for_user(&self, user_id: &str) -> Result<usize>;
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::Timestamp;

    use crate::E2EEDmMark;

    const C1: &str = "01DMMARKCHANNEL10000000000";
    const C2: &str = "01DMMARKCHANNEL20000000000";
    const C3: &str = "01DMMARKCHANNEL30000000000";
    const A: &str = "01DMMARKUSERA0000000000000";
    const B: &str = "01DMMARKUSERB0000000000000";
    const C: &str = "01DMMARKUSERC0000000000000";
    const D: &str = "01DMMARKUSERD0000000000000";

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("a timestamp")
    }

    fn mark(id: &str, recipients: [&str; 2], marked_at: &str) -> E2EEDmMark {
        E2EEDmMark {
            id: id.to_string(),
            recipients: recipients.iter().map(|user| user.to_string()).collect(),
            marked_at: at(marked_at),
        }
    }

    /// The first set inserts and returns true; a second set of the same
    /// channel returns false and leaves the stored row exactly as it was,
    /// `marked_at` and `recipients` included.
    ///
    /// Controls (each driver): a set that overwrites an existing row
    /// (MongoDB `$set` in place of `$setOnInsert`, reference `insert` in
    /// place of the vacant-entry check) fails the read-back; a set that
    /// always returns true fails the second assertion.
    #[tokio::test]
    async fn a_set_inserts_once_and_keeps_marked_at() {
        database_test!(|db| async move {
            let first = mark(C1, [A, B], "2026-12-01T10:00:00.000Z");
            assert!(db.set_e2ee_dm_mark(&first).await.unwrap(), "inserted");
            assert_eq!(
                db.fetch_e2ee_dm_mark(C1).await.unwrap(),
                Some(first.clone())
            );

            let later = mark(C1, [A, C], "2026-12-02T11:00:00.000Z");
            assert!(
                !db.set_e2ee_dm_mark(&later).await.unwrap(),
                "an existing mark is not inserted again"
            );
            assert_eq!(
                db.fetch_e2ee_dm_mark(C1).await.unwrap(),
                Some(first),
                "the existing mark is kept unchanged"
            );
        });
    }

    /// An absent mark reads back as `Ok(None)`, never an error; a stored one
    /// reads back whole, and only for its own channel.
    ///
    /// Controls (each driver): an absent row mapped to NotFound fails the
    /// first `unwrap`; a fetch that ignores the channel id returns C1's mark
    /// for C2.
    #[tokio::test]
    async fn a_fetch_is_none_when_absent_and_the_mark_when_set() {
        database_test!(|db| async move {
            assert_eq!(db.fetch_e2ee_dm_mark(C1).await.unwrap(), None, "absent");

            let stored = mark(C1, [A, B], "2026-12-01T10:00:00.000Z");
            assert!(db.set_e2ee_dm_mark(&stored).await.unwrap());
            assert_eq!(db.fetch_e2ee_dm_mark(C1).await.unwrap(), Some(stored));
            assert_eq!(
                db.fetch_e2ee_dm_mark(C2).await.unwrap(),
                None,
                "another channel has no mark"
            );
        });
    }

    /// A clear returns whether a mark existed: false with none, true for a
    /// stored one (which is then gone), false again after. Another channel's
    /// mark stays.
    ///
    /// Controls (each driver): a clear that never deletes fails the read-back
    /// and the second clear; a clear that always returns true fails the first
    /// assertion.
    #[tokio::test]
    async fn a_clear_reports_whether_a_mark_existed() {
        database_test!(|db| async move {
            assert!(
                !db.clear_e2ee_dm_mark(C1).await.unwrap(),
                "nothing to clear"
            );

            let other = mark(C2, [A, C], "2026-12-01T09:00:00.000Z");
            assert!(db
                .set_e2ee_dm_mark(&mark(C1, [A, B], "2026-12-01T10:00:00.000Z"))
                .await
                .unwrap());
            assert!(db.set_e2ee_dm_mark(&other).await.unwrap());

            assert!(db.clear_e2ee_dm_mark(C1).await.unwrap(), "a stored mark");
            assert_eq!(db.fetch_e2ee_dm_mark(C1).await.unwrap(), None, "gone");
            assert!(!db.clear_e2ee_dm_mark(C1).await.unwrap(), "already cleared");
            assert_eq!(
                db.fetch_e2ee_dm_mark(C2).await.unwrap(),
                Some(other),
                "another channel's mark stays"
            );

            // Cleared, the channel can be marked again with a new time
            let again = mark(C1, [A, B], "2026-12-03T12:00:00.000Z");
            assert!(db.set_e2ee_dm_mark(&again).await.unwrap());
            assert_eq!(db.fetch_e2ee_dm_mark(C1).await.unwrap(), Some(again));
        });
    }

    /// The per-user list holds exactly the channels whose `recipients`
    /// contain the user, sorted; a user in no mark gets an empty list.
    ///
    /// Control (each driver): a list that ignores the user returns all three
    /// channels for A.
    #[tokio::test]
    async fn the_user_list_holds_only_that_users_marks() {
        database_test!(|db| async move {
            assert_eq!(
                db.fetch_e2ee_dm_marks_for_user(A).await.unwrap(),
                Vec::<String>::new(),
                "no marks at all"
            );

            // Stored out of order, so the sort is exercised
            for stored in [
                mark(C3, [B, C], "2026-12-01T10:00:00.000Z"),
                mark(C2, [A, C], "2026-12-01T10:00:00.000Z"),
                mark(C1, [A, B], "2026-12-01T10:00:00.000Z"),
            ] {
                assert!(db.set_e2ee_dm_mark(&stored).await.unwrap());
            }

            assert_eq!(db.fetch_e2ee_dm_marks_for_user(A).await.unwrap(), [C1, C2]);
            assert_eq!(db.fetch_e2ee_dm_marks_for_user(B).await.unwrap(), [C1, C3]);
            assert_eq!(db.fetch_e2ee_dm_marks_for_user(C).await.unwrap(), [C2, C3]);
            assert_eq!(
                db.fetch_e2ee_dm_marks_for_user(D).await.unwrap(),
                Vec::<String>::new(),
                "a user in no mark"
            );
        });
    }

    /// The account-deletion cascade deletes every mark naming the user,
    /// returns how many, and leaves the marks that do not name the user; a
    /// second run deletes nothing.
    ///
    /// Controls (each driver): a delete that ignores the user (MongoDB
    /// `delete_many(doc! {})`, reference `clear()`) fails the count and the
    /// C3 read-back; a delete that removes nothing fails the count.
    #[tokio::test]
    async fn the_user_cascade_deletes_only_that_users_marks() {
        database_test!(|db| async move {
            assert_eq!(
                db.delete_e2ee_dm_marks_for_user(A).await.unwrap(),
                0,
                "none"
            );

            let kept = mark(C3, [B, C], "2026-12-01T10:00:00.000Z");
            for stored in [
                mark(C1, [A, B], "2026-12-01T10:00:00.000Z"),
                mark(C2, [A, C], "2026-12-01T10:00:00.000Z"),
                kept.clone(),
            ] {
                assert!(db.set_e2ee_dm_mark(&stored).await.unwrap());
            }

            assert_eq!(db.delete_e2ee_dm_marks_for_user(A).await.unwrap(), 2);
            assert_eq!(db.fetch_e2ee_dm_mark(C1).await.unwrap(), None);
            assert_eq!(db.fetch_e2ee_dm_mark(C2).await.unwrap(), None);
            assert_eq!(db.fetch_e2ee_dm_mark(C3).await.unwrap(), Some(kept));
            assert_eq!(
                db.fetch_e2ee_dm_marks_for_user(A).await.unwrap(),
                Vec::<String>::new()
            );
            assert_eq!(db.fetch_e2ee_dm_marks_for_user(B).await.unwrap(), [C3]);

            assert_eq!(
                db.delete_e2ee_dm_marks_for_user(A).await.unwrap(),
                0,
                "a second run deletes nothing"
            );
        });
    }
}
