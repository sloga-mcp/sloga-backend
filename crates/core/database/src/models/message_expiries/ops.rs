use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::MessageExpiry;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// Deadlines of timed (disappearing) messages. The send path writes a row;
/// the expiry task claims due rows and deletes the messages; a report sets
/// `keep_files`. No client route reaches these.
///
/// Hold semantics (pinned for Wave 2): a report does NOT stop the deletion.
/// The report flow copies the message into the report, and the message is
/// still deleted on schedule so its sender does not learn of the report;
/// `hold_message_expiry` only sends the task down the held file path, where
/// the files a report or Take It Down request still holds at expiry are
/// kept and the rest go (step 4 below). A
/// hold also voids a claim in progress (the row goes back to `Pending`
/// without a fence), so the task's next fenced call answers false and the
/// row is re-claimed with `keep_files` visible. Once the task has begun
/// releasing the files (`begin_file_release`, state `Releasing`) a hold
/// answers false and changes nothing: the files are no longer evidence it
/// can keep.
///
/// The expiry task's order (pinned for Wave 2). Any fenced call answering
/// `false` means the claim was voided: stop and leave the row.
///
/// 1. `claim_due_message_expiries`.
/// 2. Fetch the message. Missing: delete the row only once it is older than
///    a grace period, else leave it. Present but not a timed message in the
///    row's channel with the row's `expires_at`: delete the row and leave
///    the message alone.
/// 3. `confirm_message_expiry_claim`.
/// 4. Files. If the row's state is already `Releasing`, or `keep_files` is
///    false and `begin_file_release` answers true: mark the message's
///    attachments, and its forwarded snapshot's attachments, deleted. If
///    `keep_files` is true, the holders alive now decide
///    (`fetch_held_file_ids`: open reports and Take It Down holds): a held
///    file is hidden (`hide_attachments`: deleted and reported), so it stops
///    being served but the deletion job keeps it as evidence; any other file
///    is only marked deleted, which leaves `reported` as it is (a report
///    closed before the expiry has already released it); then the holders
///    are read again and a hidden file no longer held is released
///    (`release_attachment_hold`). Nothing is ever released on a failed
///    read. A failed second read stops the run and leaves the row. A failed
///    first read stops the run with nothing changed until the row is
///    `MESSAGE_EXPIRY_RECLAIM_AFTER` past its deadline; after that it is
///    read once more, and if that fails too every file is hidden as
///    evidence and the run goes on. If `begin_file_release` answers false:
///    stop and leave the row.
/// 5. Remove the message's mentions and unreads, in the order
///    `crond/src/tasks/history_wipes.rs` uses.
/// 6. `Message::delete_keeping_files` (the files were handled in 4).
/// 7. `finish_message_expiry`.
#[async_trait]
pub trait AbstractMessageExpiries: Sync + Send {
    /// Insert a row; a second row for the same message id is an error
    async fn insert_message_expiry(&self, expiry: &MessageExpiry) -> Result<()>;

    /// Fetch a message's row (`NotFound` when it has none)
    async fn fetch_message_expiry(&self, id: &str) -> Result<MessageExpiry>;

    /// Claim up to `limit` due rows, earliest deadline first, setting
    /// `claimed_at = now` in whole milliseconds (the fence of this claim).
    /// Due means a `Pending` row with `expires_at <= now`, or a `Claimed`
    /// or `Releasing` row whose claim is older than
    /// `MESSAGE_EXPIRY_RECLAIM_AFTER` (a crashed run is retried). A due
    /// `Pending` or `Claimed` row moves to `Claimed`; a stale `Releasing`
    /// row gets the new fence but STAYS `Releasing`, so the returned row's
    /// state tells the task the file release already began. ATOMIC per
    /// row: only rows THIS call claimed are returned, so two concurrent
    /// claimers never return the same row.
    async fn claim_due_message_expiries(
        &self,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<MessageExpiry>>;

    /// Whether the row is still `Claimed` or `Releasing` under the claim
    /// fenced by `claimed_at` (the value the claim returned). Writes
    /// nothing. `false` once a newer claim or a hold has changed the row,
    /// or it is gone.
    async fn confirm_message_expiry_claim(&self, id: &str, claimed_at: Timestamp) -> Result<bool>;

    /// Begin releasing the message's files. ATOMIC: moves the row to
    /// `Releasing`, keeping the same `claimed_at`, only when it is
    /// `Claimed` under exactly this fence and `keep_files` is false.
    /// Returns whether it did; `false` for no row, a moved fence, a held
    /// row, or a row already `Releasing` (the task reads that from the
    /// claimed row's state instead). After `true`, a hold answers false.
    async fn begin_file_release(&self, id: &str, claimed_at: Timestamp) -> Result<bool>;

    /// Delete the row only while it is still `Claimed` or `Releasing`
    /// under the claim fenced by `claimed_at`; returns whether it did. The
    /// task's last step.
    async fn finish_message_expiry(&self, id: &str, claimed_at: Timestamp) -> Result<bool>;

    /// Delete a message's row unconditionally; no row is not an error. For
    /// the send path's cleanup and for dropping a row whose message is gone.
    async fn delete_message_expiry(&self, id: &str) -> Result<()>;

    /// A report's hold: set `keep_files` and return the row to `Pending`
    /// without a fence, voiding any claim in progress. Returns whether it
    /// changed a row (`false` for no row, a row already held, or a
    /// `Releasing` row, which it leaves unchanged).
    async fn hold_message_expiry(&self, id: &str) -> Result<bool>;
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use iso8601_timestamp::{Duration, Timestamp};

    use crate::{Database, MessageExpiry, MessageExpiryState, MESSAGE_EXPIRY_RECLAIM_AFTER};

    const CHANNEL: &str = "01EXPIRYCHANNEL00000000000";

    /// A fixed instant, so every test reads the same clock
    fn t0() -> Timestamp {
        Timestamp::parse("2026-12-02T12:00:00.000Z").unwrap()
    }

    fn row(id: &str, expires_at: Timestamp) -> MessageExpiry {
        MessageExpiry {
            id: id.to_string(),
            channel: CHANNEL.to_string(),
            expires_at,
            state: MessageExpiryState::Pending,
            claimed_at: None,
            keep_files: false,
        }
    }

    fn ids(rows: &[MessageExpiry]) -> Vec<&str> {
        rows.iter().map(|row| row.id.as_str()).collect()
    }

    /// Insert a row due a second before `now`, claim it alone at `now`, and
    /// return the claim's fence
    async fn claim_one(db: &Database, id: &str, now: Timestamp) -> Timestamp {
        db.insert_message_expiry(&row(id, now - Duration::seconds(1)))
            .await
            .unwrap();
        let claimed = db.claim_due_message_expiries(now, 10).await.unwrap();
        assert_eq!(ids(&claimed), vec![id], "only this row is due");
        assert_eq!(claimed[0].state, MessageExpiryState::Claimed);
        claimed[0].claimed_at.expect("a fence")
    }

    /// The stored (serde) names are the ones the MongoDB filters spell out
    #[test]
    fn state_names_match_serde() {
        for state in [
            MessageExpiryState::Pending,
            MessageExpiryState::Claimed,
            MessageExpiryState::Releasing,
        ] {
            assert_eq!(
                serde_json::to_value(&state).unwrap(),
                serde_json::json!(state.as_str())
            );
        }
    }

    /// A claim's fence is whole milliseconds, so both drivers return the
    /// value they store
    #[test]
    fn the_claim_stamp_is_whole_milliseconds() {
        let now = t0() + Duration::nanoseconds(510_524_348);
        assert_eq!(
            MessageExpiry::claim_stamp(now),
            t0() + Duration::milliseconds(510)
        );
        assert_eq!(MessageExpiry::claim_stamp(t0()), t0());
    }

    /// Insert, fetch back unchanged, a second insert for the id refused,
    /// delete (twice: no row is not an error)
    #[tokio::test]
    async fn insert_fetch_and_delete() {
        database_test!(|db| async move {
            let expiry = row("01EXPIRYMSG000000000000001", t0());
            db.insert_message_expiry(&expiry).await.unwrap();
            assert_eq!(db.fetch_message_expiry(&expiry.id).await.unwrap(), expiry);

            assert!(
                db.insert_message_expiry(&expiry).await.is_err(),
                "one row per message"
            );

            db.delete_message_expiry(&expiry.id).await.unwrap();
            assert!(db.fetch_message_expiry(&expiry.id).await.is_err());
            db.delete_message_expiry(&expiry.id).await.unwrap();
        });
    }

    /// Only pending rows at or past their deadline are claimed, earliest
    /// first, up to the limit; a claimed row is not claimed again while its
    /// claim is fresh. A held row is still claimed (the message still goes)
    /// and carries `keep_files`.
    #[tokio::test]
    async fn claim_takes_due_pending_rows_in_deadline_order() {
        database_test!(|db| async move {
            let now = t0();
            let held = row("01EXPIRYMSG000000000000010", now - Duration::hours(1));
            let early = row("01EXPIRYMSG000000000000012", now - Duration::seconds(60));
            let late = row("01EXPIRYMSG000000000000011", now - Duration::seconds(30));
            let exact = row("01EXPIRYMSG000000000000013", now);
            let future = row("01EXPIRYMSG000000000000014", now + Duration::milliseconds(1));
            for expiry in [&held, &late, &early, &exact, &future] {
                db.insert_message_expiry(expiry).await.unwrap();
            }
            assert!(db.hold_message_expiry(&held.id).await.unwrap());

            let first = db.claim_due_message_expiries(now, 2).await.unwrap();
            assert_eq!(ids(&first), vec![held.id.as_str(), early.id.as_str()]);
            assert!(first[0].keep_files, "the hold travels with the claim");
            assert!(!first[1].keep_files);
            for claimed in &first {
                assert_eq!(claimed.state, MessageExpiryState::Claimed);
                assert_eq!(claimed.claimed_at, Some(now));
                assert_eq!(db.fetch_message_expiry(&claimed.id).await.unwrap(), *claimed);
            }

            let second = db.claim_due_message_expiries(now, 10).await.unwrap();
            assert_eq!(
                ids(&second),
                vec![late.id.as_str(), exact.id.as_str()],
                "the deadline itself is due"
            );

            assert!(
                db.claim_due_message_expiries(now, 10).await.unwrap().is_empty(),
                "fresh claims and a future row are not claimable"
            );
            assert!(db.claim_due_message_expiries(now, 0).await.unwrap().is_empty());
            assert_eq!(
                db.fetch_message_expiry(&future.id).await.unwrap().state,
                MessageExpiryState::Pending
            );
        });
    }

    /// A claim older than ten minutes is taken again (a crashed run is
    /// retried), not one a moment younger; the retry gets a new fence and
    /// the old claim's fenced calls answer false
    #[tokio::test]
    async fn stale_claims_are_reclaimed_after_ten_minutes_with_a_new_fence() {
        database_test!(|db| async move {
            assert_eq!(MESSAGE_EXPIRY_RECLAIM_AFTER, Duration::minutes(10));

            let first_at = t0();
            let expiry = row("01EXPIRYMSG000000000000021", first_at - Duration::seconds(5));
            db.insert_message_expiry(&expiry).await.unwrap();

            let claimed = db.claim_due_message_expiries(first_at, 10).await.unwrap();
            assert_eq!(ids(&claimed), vec![expiry.id.as_str()]);
            let first_fence = claimed[0].claimed_at.expect("a fence");
            assert!(db
                .confirm_message_expiry_claim(&expiry.id, first_fence)
                .await
                .unwrap());

            let almost = first_at + Duration::minutes(10) - Duration::milliseconds(1);
            assert!(
                db.claim_due_message_expiries(almost, 10).await.unwrap().is_empty(),
                "a claim younger than ten minutes stands"
            );

            let stale = first_at + Duration::minutes(10);
            let reclaimed = db.claim_due_message_expiries(stale, 10).await.unwrap();
            assert_eq!(ids(&reclaimed), vec![expiry.id.as_str()]);
            let second_fence = reclaimed[0].claimed_at.expect("a fence");
            assert_eq!(second_fence, stale, "the claim is renewed");

            assert!(!db
                .confirm_message_expiry_claim(&expiry.id, first_fence)
                .await
                .unwrap());
            assert!(
                !db.finish_message_expiry(&expiry.id, first_fence).await.unwrap(),
                "the crashed run cannot finish over the retry"
            );
            assert!(db
                .confirm_message_expiry_claim(&expiry.id, second_fence)
                .await
                .unwrap());
            assert!(db.finish_message_expiry(&expiry.id, second_fence).await.unwrap());
            assert!(db.fetch_message_expiry(&expiry.id).await.is_err(), "finished");
            assert!(
                !db.finish_message_expiry(&expiry.id, second_fence).await.unwrap(),
                "a second finish finds nothing"
            );
        });
    }

    /// A hold after a claim voids that claim: confirm and finish answer
    /// false and the row survives, back to Pending with `keep_files`; the
    /// next claim takes it again and can finish it. Hold is once only.
    ///
    /// Control: the hold leaves a claimed row's state and fence alone.
    #[tokio::test]
    async fn a_hold_voids_a_claim_in_progress_and_keeps_files() {
        database_test!(|db| async move {
            let expiry = row("01EXPIRYMSG000000000000031", t0() - Duration::seconds(1));
            db.insert_message_expiry(&expiry).await.unwrap();

            let claimed = db.claim_due_message_expiries(t0(), 10).await.unwrap();
            let fence = claimed[0].claimed_at.expect("a fence");

            assert!(db.hold_message_expiry(&expiry.id).await.unwrap());
            assert!(!db.confirm_message_expiry_claim(&expiry.id, fence).await.unwrap());
            assert!(
                !db.finish_message_expiry(&expiry.id, fence).await.unwrap(),
                "a hold after the claim: finish returns false"
            );

            let stored = db.fetch_message_expiry(&expiry.id).await.unwrap();
            assert_eq!(stored.state, MessageExpiryState::Pending);
            assert_eq!(stored.claimed_at, None);
            assert!(stored.keep_files);

            assert!(!db.hold_message_expiry(&expiry.id).await.unwrap(), "already held");
            assert!(
                !db.hold_message_expiry("01EXPIRYMSGABSENT000000000").await.unwrap(),
                "no row"
            );

            let later = t0() + Duration::seconds(5);
            let again = db.claim_due_message_expiries(later, 10).await.unwrap();
            assert_eq!(ids(&again), vec![expiry.id.as_str()]);
            assert!(again[0].keep_files);
            assert!(db.finish_message_expiry(&expiry.id, later).await.unwrap());
        });
    }

    /// A hold racing the task's finish: exactly one wins, and the row ends
    /// up either gone (finish won) or held and pending (hold won)
    #[tokio::test]
    async fn hold_and_finish_race_has_one_winner() {
        database_test!(|db| async move {
            for round in 0..8 {
                let id = format!("01EXPIRYHOLDRACE{round:010}");
                db.insert_message_expiry(&row(&id, t0() - Duration::seconds(1)))
                    .await
                    .unwrap();
                let claimed = db.claim_due_message_expiries(t0(), 1).await.unwrap();
                assert_eq!(ids(&claimed), vec![id.as_str()]);
                let fence = claimed[0].claimed_at.expect("a fence");

                let (held, finished) = tokio::join!(
                    db.hold_message_expiry(&id),
                    db.finish_message_expiry(&id, fence)
                );
                let (held, finished) = (held.unwrap(), finished.unwrap());
                assert!(held != finished, "round {round}: held {held}, finished {finished}");

                match db.fetch_message_expiry(&id).await {
                    Ok(stored) => {
                        assert!(held, "round {round}");
                        assert!(stored.keep_files && stored.state == MessageExpiryState::Pending);
                        db.delete_message_expiry(&id).await.unwrap();
                    }
                    Err(_) => assert!(finished, "round {round}"),
                }
            }
        });
    }

    /// `begin_file_release` moves a claimed row to `Releasing` under the
    /// same fence, once: a second call answers false and changes nothing
    #[tokio::test]
    async fn begin_file_release_moves_a_claimed_row_to_releasing() {
        database_test!(|db| async move {
            let id = "01EXPIRYMSG000000000000051";
            let fence = claim_one(&db, id, t0()).await;

            assert!(db.begin_file_release(id, fence).await.unwrap());
            let stored = db.fetch_message_expiry(id).await.unwrap();
            assert_eq!(stored.state, MessageExpiryState::Releasing);
            assert_eq!(stored.claimed_at, Some(fence), "the fence is kept");
            assert!(!stored.keep_files);

            assert!(
                !db.begin_file_release(id, fence).await.unwrap(),
                "already releasing"
            );
            assert_eq!(db.fetch_message_expiry(id).await.unwrap(), stored);
        });
    }

    /// `begin_file_release` refuses a pending row, a moved fence, a held
    /// row (re-claimed with `keep_files`) and no row, and changes none of
    /// them.
    ///
    /// Control: drop the `keep_files` condition (each driver).
    #[tokio::test]
    async fn begin_file_release_refuses_pending_wrong_fence_held_and_absent_rows() {
        database_test!(|db| async move {
            let now = t0();

            let pending = row("01EXPIRYMSG000000000000052", now + Duration::hours(1));
            db.insert_message_expiry(&pending).await.unwrap();
            assert!(
                !db.begin_file_release(&pending.id, now).await.unwrap(),
                "pending"
            );
            assert_eq!(db.fetch_message_expiry(&pending.id).await.unwrap(), pending);

            let fenced = "01EXPIRYMSG000000000000053";
            let fence = claim_one(&db, fenced, now).await;
            for wrong in [
                fence - Duration::milliseconds(1),
                fence + Duration::milliseconds(1),
            ] {
                assert!(
                    !db.begin_file_release(fenced, wrong).await.unwrap(),
                    "a fence other than the claim's"
                );
            }
            let stored = db.fetch_message_expiry(fenced).await.unwrap();
            assert_eq!(stored.state, MessageExpiryState::Claimed);
            assert_eq!(stored.claimed_at, Some(fence));

            let held = "01EXPIRYMSG000000000000054";
            claim_one(&db, held, now).await;
            assert!(db.hold_message_expiry(held).await.unwrap());
            let later = now + Duration::seconds(5);
            let again = db.claim_due_message_expiries(later, 10).await.unwrap();
            assert_eq!(ids(&again), vec![held]);
            assert!(again[0].keep_files);
            let held_fence = again[0].claimed_at.expect("a fence");
            assert!(
                !db.begin_file_release(held, held_fence).await.unwrap(),
                "a held row keeps its files"
            );
            let stored = db.fetch_message_expiry(held).await.unwrap();
            assert_eq!(stored.state, MessageExpiryState::Claimed);
            assert_eq!(stored.claimed_at, Some(held_fence));
            assert!(stored.keep_files);

            assert!(
                !db.begin_file_release("01EXPIRYMSGABSENT000000000", now)
                    .await
                    .unwrap(),
                "no row"
            );
        });
    }

    /// Once the file release has begun, a report's hold answers false and
    /// leaves the row exactly as it was: the files are already going, so it
    /// must not claim to have kept them. The claim then finishes normally.
    ///
    /// Control: the hold ignores the `Releasing` state (each driver).
    #[tokio::test]
    async fn a_hold_after_the_file_release_began_answers_false_and_changes_nothing() {
        database_test!(|db| async move {
            let id = "01EXPIRYMSG000000000000061";
            let fence = claim_one(&db, id, t0()).await;
            assert!(db.begin_file_release(id, fence).await.unwrap());
            let before = db.fetch_message_expiry(id).await.unwrap();

            assert!(
                !db.hold_message_expiry(id).await.unwrap(),
                "a hold after the release began must not report the files kept"
            );
            assert_eq!(
                db.fetch_message_expiry(id).await.unwrap(),
                before,
                "the hold changed nothing"
            );

            assert!(db.confirm_message_expiry_claim(id, fence).await.unwrap());
            assert!(db.finish_message_expiry(id, fence).await.unwrap());
        });
    }

    /// A hold racing `begin_file_release` on a claimed row: exactly one
    /// wins. Either the row is held and pending (its files kept) or it is
    /// releasing with the hold refused; never both answers true.
    #[tokio::test]
    async fn hold_and_begin_file_release_race_has_one_winner() {
        database_test!(|db| async move {
            for round in 0..8 {
                let id = format!("01EXPIRYRELEASERACE{round:07}");
                let fence = claim_one(&db, &id, t0()).await;

                let (held, began) = tokio::join!(
                    db.hold_message_expiry(&id),
                    db.begin_file_release(&id, fence)
                );
                let (held, began) = (held.unwrap(), began.unwrap());
                assert!(held != began, "round {round}: held {held}, began {began}");

                let stored = db.fetch_message_expiry(&id).await.unwrap();
                if held {
                    assert_eq!(stored.state, MessageExpiryState::Pending, "round {round}");
                    assert!(stored.keep_files, "round {round}");
                } else {
                    assert_eq!(stored.state, MessageExpiryState::Releasing, "round {round}");
                    assert!(!stored.keep_files, "round {round}");
                }
                db.delete_message_expiry(&id).await.unwrap();
            }
        });
    }

    /// `confirm_message_expiry_claim` and `finish_message_expiry` accept a
    /// `Releasing` row under its fence, and only under its fence
    #[tokio::test]
    async fn confirm_and_finish_accept_a_releasing_row_under_its_fence() {
        database_test!(|db| async move {
            let id = "01EXPIRYMSG000000000000062";
            let fence = claim_one(&db, id, t0()).await;
            assert!(db.begin_file_release(id, fence).await.unwrap());

            let other = fence + Duration::milliseconds(1);
            assert!(!db.confirm_message_expiry_claim(id, other).await.unwrap());
            assert!(!db.finish_message_expiry(id, other).await.unwrap());
            assert_eq!(
                db.fetch_message_expiry(id).await.unwrap().state,
                MessageExpiryState::Releasing
            );

            assert!(db.confirm_message_expiry_claim(id, fence).await.unwrap());
            assert!(db.finish_message_expiry(id, fence).await.unwrap());
            assert!(db.fetch_message_expiry(id).await.is_err(), "finished");
        });
    }

    /// A `Releasing` row whose claim went stale (the run crashed mid
    /// release) is taken again with a new fence but STAYS `Releasing`, so
    /// the retry knows the release began and a hold still answers false.
    /// The old fence is void; the new one finishes the row.
    ///
    /// Control: the re-claim sets `Claimed` (each driver).
    #[tokio::test]
    async fn a_stale_releasing_row_is_reclaimed_with_a_new_fence_and_stays_releasing() {
        database_test!(|db| async move {
            let first_at = t0();
            let id = "01EXPIRYMSG000000000000063";
            let first_fence = claim_one(&db, id, first_at).await;
            assert!(db.begin_file_release(id, first_fence).await.unwrap());

            let almost = first_at + Duration::minutes(10) - Duration::milliseconds(1);
            assert!(
                db.claim_due_message_expiries(almost, 10)
                    .await
                    .unwrap()
                    .is_empty(),
                "a release younger than ten minutes stands"
            );

            let stale = first_at + Duration::minutes(10);
            let reclaimed = db.claim_due_message_expiries(stale, 10).await.unwrap();
            assert_eq!(ids(&reclaimed), vec![id]);
            assert_eq!(
                reclaimed[0].state,
                MessageExpiryState::Releasing,
                "the re-claim keeps the release"
            );
            let second_fence = reclaimed[0].claimed_at.expect("a fence");
            assert_eq!(second_fence, stale, "the claim is renewed");
            assert!(!reclaimed[0].keep_files);
            assert_eq!(db.fetch_message_expiry(id).await.unwrap(), reclaimed[0]);

            assert!(!db
                .confirm_message_expiry_claim(id, first_fence)
                .await
                .unwrap());
            assert!(!db.begin_file_release(id, first_fence).await.unwrap());
            assert!(
                !db.finish_message_expiry(id, first_fence).await.unwrap(),
                "the crashed run cannot finish over the retry"
            );
            assert!(
                !db.hold_message_expiry(id).await.unwrap(),
                "still releasing after the re-claim"
            );

            assert!(
                !db.begin_file_release(id, second_fence).await.unwrap(),
                "already releasing: the retry reads the state instead"
            );
            assert!(db
                .confirm_message_expiry_claim(id, second_fence)
                .await
                .unwrap());
            assert!(db.finish_message_expiry(id, second_fence).await.unwrap());
            assert!(db.fetch_message_expiry(id).await.is_err(), "finished");
        });
    }

    fn attachment(id: &str) -> crate::File {
        crate::File {
            id: id.to_string(),
            tag: "attachments".to_string(),
            filename: "note.txt".to_string(),
            hash: None,
            uploaded_at: None,
            uploader_id: None,
            used_for: None,
            deleted: None,
            reported: None,
            metadata: crate::Metadata::File,
            content_type: "text/plain".to_string(),
            size: 1,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        }
    }

    /// A message with one attachment and a forward snapshot holding one
    /// attachment copy
    fn message_with_files(id: &str, own: &crate::File, copy: &crate::File) -> crate::Message {
        crate::Message {
            id: id.to_string(),
            channel: CHANNEL.to_string(),
            author: "01EXPIRYAUTHOR000000000000".to_string(),
            content: Some("timed".to_string()),
            attachments: Some(vec![own.clone()]),
            forwarded: Some(crate::ForwardedSnapshot {
                message_id: "01EXPIRYORIGINAL0000000000".to_string(),
                channel_id: "01EXPIRYORIGINALCHANNEL000".to_string(),
                server_id: None,
                author_id: None,
                content: None,
                attachments: vec![copy.clone()],
                original_sent_at: 0,
            }),
            ..Default::default()
        }
    }

    /// `delete_keeping_files` removes the message but leaves its
    /// attachments and its forward snapshot's copies unmarked; `delete`
    /// still marks both kinds deleted.
    ///
    /// Control: the shared delete path ignores its `release_files` flag.
    #[tokio::test]
    async fn delete_keeping_files_leaves_attachments_while_delete_marks_them() {
        database_test!(|db| async move {
            let kept_own = attachment("01EXPIRYFILE00000000000001");
            let kept_copy = attachment("01EXPIRYFILE00000000000002");
            let released_own = attachment("01EXPIRYFILE00000000000003");
            let released_copy = attachment("01EXPIRYFILE00000000000004");
            for file in [&kept_own, &kept_copy, &released_own, &released_copy] {
                db.insert_attachment(file).await.unwrap();
            }

            let keeping = message_with_files("01EXPIRYMSG000000000000071", &kept_own, &kept_copy);
            let deleting =
                message_with_files("01EXPIRYMSG000000000000072", &released_own, &released_copy);
            db.insert_message(&keeping).await.unwrap();
            db.insert_message(&deleting).await.unwrap();

            keeping.clone().delete_keeping_files(&db).await.unwrap();
            assert!(
                db.fetch_message(&keeping.id).await.is_err(),
                "the message is gone"
            );
            for file in [&kept_own, &kept_copy] {
                assert_eq!(
                    db.fetch_attachment("attachments", &file.id)
                        .await
                        .unwrap()
                        .deleted,
                    None,
                    "{} must stay unmarked",
                    file.id
                );
            }

            deleting.clone().delete(&db).await.unwrap();
            assert!(
                db.fetch_message(&deleting.id).await.is_err(),
                "the message is gone"
            );
            for file in [&released_own, &released_copy] {
                assert_eq!(
                    db.fetch_attachment("attachments", &file.id)
                        .await
                        .unwrap()
                        .deleted,
                    Some(true),
                    "{} must be marked deleted",
                    file.id
                );
            }
            for file in [&kept_own, &kept_copy] {
                assert_eq!(
                    db.fetch_attachment("attachments", &file.id)
                        .await
                        .unwrap()
                        .deleted,
                    None,
                    "the other message's delete leaves {} alone",
                    file.id
                );
            }
        });
    }

    /// Two claimers racing over the same due rows never both get one, and
    /// between them they take every row. Several rounds, so a claim that is
    /// read-then-write without the per-row condition shows up.
    ///
    /// Control: drop the state condition from the per-row claim (MongoDB).
    #[tokio::test]
    async fn concurrent_claims_never_return_the_same_row() {
        database_test!(|db| async move {
            const ROWS: usize = 25;
            let now = t0();

            for round in 0..4 {
                let mut all = HashSet::new();
                for index in 0..ROWS {
                    let id = format!("01EXPIRYRACE{round:02}{index:012}");
                    db.insert_message_expiry(&row(&id, now - Duration::seconds(1)))
                        .await
                        .unwrap();
                    all.insert(id);
                }

                let (left, right) = tokio::join!(
                    db.claim_due_message_expiries(now, ROWS),
                    db.claim_due_message_expiries(now, ROWS)
                );
                let (left, right) = (left.unwrap(), right.unwrap());

                let left_ids: HashSet<String> = left.iter().map(|row| row.id.clone()).collect();
                let right_ids: HashSet<String> = right.iter().map(|row| row.id.clone()).collect();
                assert_eq!(left_ids.len(), left.len(), "round {round}: a claimer repeated a row");
                assert_eq!(right_ids.len(), right.len(), "round {round}: a claimer repeated a row");
                assert!(
                    left_ids.is_disjoint(&right_ids),
                    "round {round}: both claimers got {:?}",
                    left_ids.intersection(&right_ids).collect::<Vec<_>>()
                );

                let union: HashSet<String> = left_ids.union(&right_ids).cloned().collect();
                assert_eq!(union, all, "round {round}: every due row is claimed once");

                for id in &all {
                    db.delete_message_expiry(id).await.unwrap();
                }
            }
        });
    }

    /// MongoDB stores both times as Int64 milliseconds and the state by its
    /// serde name, the encoding every hand-built filter relies on;
    /// `keep_files` is absent until a hold
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn mongo_stores_times_as_milliseconds() {
        database_test!(|db| async move {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = &db
            else {
                eprintln!("NOTE: mongo_stores_times_as_milliseconds runs on MONGODB only");
                return;
            };

            let expiry = row("01EXPIRYMSG000000000000041", t0());
            db.insert_message_expiry(&expiry).await.unwrap();
            db.claim_due_message_expiries(t0() + Duration::nanoseconds(900_000), 1)
                .await
                .unwrap();

            let stored = mongo
                .col::<bson::Document>("message_expiries")
                .find_one(doc! { "_id": &expiry.id })
                .await
                .unwrap()
                .expect("the stored row");
            let millis = t0()
                .duration_since(Timestamp::UNIX_EPOCH)
                .whole_milliseconds() as i64;
            assert_eq!(stored.get_i64("expires_at").unwrap(), millis);
            assert_eq!(stored.get_i64("claimed_at").unwrap(), millis);
            assert_eq!(stored.get_str("state").unwrap(), "claimed");
            assert_eq!(stored.get_str("channel").unwrap(), CHANNEL);
            assert!(stored.get("keep_files").is_none());
        });
    }
}
