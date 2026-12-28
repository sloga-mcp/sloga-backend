use revolt_result::Result;

use crate::{E2EEDeviceLedger, E2EEDeviceLedgerStatement};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The device ledger of an account: one document per user, keyed by the user
/// id, that holds every statement, oldest first.
#[async_trait]
pub trait AbstractE2EEDeviceLedgers: Sync + Send {
    /// Store the document as given when the user has none; the answer is
    /// `true`. When the user already has a document the answer is `false`
    /// and the stored document stays exactly as it is.
    ///
    /// An error leaves open whether the document was stored: the store may
    /// have written it and then failed to answer. A caller that has to know
    /// reads the head again.
    async fn insert_e2ee_device_ledger(&self, ledger: &E2EEDeviceLedger) -> Result<bool>;

    /// Add one statement to the end of the user's ledger, as one conditional
    /// write. It happens only when the user has a document whose `root` is
    /// `root`, whose `seq` is `statement.seq - 1` and whose `head_hash` is
    /// `prev_hash`. The write puts `statement` last in `statements` and sets
    /// `seq` to `statement.seq`, `head_hash` to `statement.hash` and
    /// `updated_at` to the current time; the answer is `true`.
    ///
    /// `false` means nothing was changed: the user has no document, or one
    /// of the three stored values differs, or `statement.seq` is below 2
    /// (which is answered without a lookup). Of several calls that would
    /// each follow the same newest statement, exactly one gets `true`.
    ///
    /// An error leaves open whether the statement was added: the store may
    /// have written it and then failed to answer. A caller that has to know
    /// reads the head again.
    async fn append_e2ee_device_ledger(
        &self,
        user_id: &str,
        root: &str,
        prev_hash: &str,
        statement: &E2EEDeviceLedgerStatement,
    ) -> Result<bool>;

    /// The user's document with only its newest statement in `statements`.
    /// `root`, `seq`, `head_hash` and `updated_at` are the stored ones.
    /// `None` when the user has no document.
    async fn fetch_e2ee_device_ledger_head(
        &self,
        user_id: &str,
    ) -> Result<Option<E2EEDeviceLedger>>;

    /// The user's document with a run of its statements: at most `limit` of
    /// them, in order, starting at the statement whose `seq` is `from_seq`.
    /// A `from_seq` of 0 starts at statement 1, the same as 1. A `limit` of
    /// 0 is read as 1. A `from_seq` above the stored `seq` gives the
    /// document with an empty `statements`. `root`, `seq`, `head_hash` and
    /// `updated_at` are always the stored ones, whatever the range. `None`
    /// when the user has no document.
    async fn fetch_e2ee_device_ledger_range(
        &self,
        user_id: &str,
        from_seq: u32,
        limit: u32,
    ) -> Result<Option<E2EEDeviceLedger>>;

    /// Delete the user's document, but only while it is still the first
    /// statement with the hash `root` and nothing else. The answer is `true`
    /// when it was deleted.
    ///
    /// `false` means nothing was changed: the user has no document, its
    /// stored `root` differs, or its stored `seq` is not 1. The comparison
    /// and the delete are one step, so a second statement stored by another
    /// call at the same time is never deleted with the first.
    ///
    /// An error leaves open whether the document was deleted.
    async fn delete_first_e2ee_device_ledger(&self, user_id: &str, root: &str) -> Result<bool>;

    /// Delete the user's document. `Ok` also when the user has none, and
    /// when no ledger was ever stored in this database.
    async fn delete_e2ee_device_ledger(&self, user_id: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mongodb")]
    use bson::{Bson, Document};
    use iso8601_timestamp::Timestamp;

    use crate::{Database, E2EEDeviceLedger, E2EEDeviceLedgerStatement};

    const INSERT_USER: &str = "01DEVLEDGERUSER00000000001";
    const INSERT_SHORT_USER: &str = "01DEVLEDGERUSER00000000002";
    const REINSERT_USER: &str = "01DEVLEDGERUSER00000000003";
    const APPEND_USER: &str = "01DEVLEDGERUSER00000000004";
    const ROOT_USER: &str = "01DEVLEDGERUSER00000000005";
    const PREV_USER: &str = "01DEVLEDGERUSER00000000006";
    const SEQ_USER: &str = "01DEVLEDGERUSER00000000007";
    const KNOWN_USER: &str = "01DEVLEDGERUSER00000000008";
    const UNKNOWN_USER: &str = "01DEVLEDGERUSER00000000009";
    const LOW_SEQ_USER: &str = "01DEVLEDGERUSER00000000010";
    const APPEND_RACE_USER: &str = "01DEVLEDGERUSER00000000011";
    const INSERT_RACE_USER: &str = "01DEVLEDGERUSER00000000012";
    const RANGE_USER: &str = "01DEVLEDGERUSER00000000013";
    const RANGE_UNKNOWN_USER: &str = "01DEVLEDGERUSER00000000014";
    const HEAD_USER: &str = "01DEVLEDGERUSER00000000015";
    const HEAD_OTHER_USER: &str = "01DEVLEDGERUSER00000000016";
    const HEAD_UNKNOWN_USER: &str = "01DEVLEDGERUSER00000000017";
    const DELETE_USER: &str = "01DEVLEDGERUSER00000000018";
    const DELETE_KEPT_USER: &str = "01DEVLEDGERUSER00000000019";
    const DELETE_NEVER_USER: &str = "01DEVLEDGERUSER00000000020";
    const FRESH_USER: &str = "01DEVLEDGERUSER00000000021";
    const FIRST_USER: &str = "01DEVLEDGERUSER00000000024";
    const FIRST_KEPT_USER: &str = "01DEVLEDGERUSER00000000025";
    #[cfg(feature = "mongodb")]
    const REFUSED_USER: &str = "01DEVLEDGERUSER00000000022";
    #[cfg(feature = "mongodb")]
    const TYPES_USER: &str = "01DEVLEDGERUSER00000000023";

    /// `updated_at` of the documents these tests insert: years in the past
    /// and in whole milliseconds, the precision of a MongoDB date
    const STORED_AT: &str = "2020-01-01T00:00:00.000Z";

    /// A `limit` above the number of statements any of these tests stores
    const ALL: u32 = 1_000;

    /// How many calls are started together in the tests with several writers
    const WRITERS: u32 = 16;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("a timestamp")
    }

    /// 64 lowercase hex characters, different for every `(variant, k)`
    fn hash(variant: u32, k: u32) -> String {
        format!("{variant:032x}{k:032x}")
    }

    /// Statement `k` of the content `variant`. Body, signature and hash
    /// differ between variants; none of them is a real signed statement.
    fn statement(variant: u32, k: u32) -> E2EEDeviceLedgerStatement {
        E2EEDeviceLedgerStatement {
            seq: k,
            body: format!("body {k} of variant {variant}"),
            signature: format!("signature {k} of variant {variant}"),
            hash: hash(variant, k),
        }
    }

    /// A document of `n` statements (`n` at least 1) of the content
    /// `variant`: statement `k` sits at index `k - 1`, `root` is the first
    /// hash, `seq` and `head_hash` are those of the newest statement.
    fn ledger_of(user: &str, variant: u32, n: u32, updated_at: &str) -> E2EEDeviceLedger {
        let statements: Vec<E2EEDeviceLedgerStatement> =
            (1..=n).map(|k| statement(variant, k)).collect();
        E2EEDeviceLedger {
            id: user.to_string(),
            root: statements.first().expect("a first statement").hash.clone(),
            seq: n,
            head_hash: statements.last().expect("a newest statement").hash.clone(),
            statements,
            updated_at: at(updated_at),
        }
    }

    /// A document of `n` statements of variant 0, stored at `STORED_AT`
    fn ledger(user: &str, n: u32) -> E2EEDeviceLedger {
        ledger_of(user, 0, n, STORED_AT)
    }

    /// `stored` the way a head read answers it: only the newest statement
    fn newest_only(stored: &E2EEDeviceLedger) -> E2EEDeviceLedger {
        E2EEDeviceLedger {
            statements: stored.statements.last().cloned().into_iter().collect(),
            ..stored.clone()
        }
    }

    /// Inserts a document for a user that has none
    async fn store(db: &Database, ledger: &E2EEDeviceLedger) {
        assert!(
            db.insert_e2ee_device_ledger(ledger).await.unwrap(),
            "a first document is inserted"
        );
    }

    /// The whole stored document, read as a range from statement 1
    async fn whole(db: &Database, user: &str) -> Option<E2EEDeviceLedger> {
        db.fetch_e2ee_device_ledger_range(user, 1, ALL)
            .await
            .unwrap()
    }

    async fn head(db: &Database, user: &str) -> Option<E2EEDeviceLedger> {
        db.fetch_e2ee_device_ledger_head(user).await.unwrap()
    }

    /// One append that must be refused: the answer is `false`, and both
    /// reads still give the user's document as it was in `before`
    async fn assert_refused(
        db: &Database,
        user: &str,
        root: &str,
        prev_hash: &str,
        statement: &E2EEDeviceLedgerStatement,
        before: &Option<E2EEDeviceLedger>,
        case: &str,
    ) {
        assert!(
            !db.append_e2ee_device_ledger(user, root, prev_hash, statement)
                .await
                .unwrap(),
            "{case}: the append is refused"
        );
        assert_eq!(
            &whole(db, user).await,
            before,
            "{case}: the stored document is unchanged"
        );
        assert_eq!(
            head(db, user).await,
            before.as_ref().map(newest_only),
            "{case}: the head is unchanged"
        );
    }

    /// One range read of the stored document `stored`: the head fields are
    /// the stored ones, the statements are exactly those with the seqs in
    /// `seqs`, and statement `i` of the answer has seq `max(from_seq, 1) + i`
    async fn assert_range(
        db: &Database,
        stored: &E2EEDeviceLedger,
        from_seq: u32,
        limit: u32,
        seqs: &[u32],
    ) {
        let case = format!("from {from_seq} limit {limit}");
        let answer = db
            .fetch_e2ee_device_ledger_range(&stored.id, from_seq, limit)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{case}: a document"));

        let expected: Vec<E2EEDeviceLedgerStatement> = stored
            .statements
            .iter()
            .filter(|statement| seqs.contains(&statement.seq))
            .cloned()
            .collect();
        assert_eq!(expected.len(), seqs.len(), "{case}: the fixture has them");
        assert_eq!(answer.statements, expected, "{case}: the statements");
        for (statement, seq) in answer.statements.iter().zip(from_seq.max(1)..) {
            assert_eq!(statement.seq, seq, "{case}: seqs count up from the start");
        }

        assert_eq!(answer.id, stored.id, "{case}: id");
        assert_eq!(answer.root, stored.root, "{case}: root");
        assert_eq!(answer.seq, stored.seq, "{case}: seq");
        assert_eq!(answer.head_hash, stored.head_hash, "{case}: head_hash");
        assert_eq!(answer.updated_at, stored.updated_at, "{case}: updated_at");
    }

    /// The user's document as MongoDB holds it, read without a type
    #[cfg(feature = "mongodb")]
    async fn raw_document(mongo: &crate::MongoDb, user: &str) -> Document {
        mongo
            .col::<Document>("e2ee_device_ledgers")
            .find_one(doc! { "_id": user })
            .await
            .unwrap()
            .expect("a document")
    }

    /// The types in one untyped read of a document whose stored `seq` is
    /// `seq`: `seq` and `updated_at` are 64-bit integers, and `statements`
    /// has one entry per sequence number from 1 to `seq`, each with the
    /// four keys of a statement in their order and a 64-bit integer `seq`
    #[cfg(feature = "mongodb")]
    fn assert_stored_types(raw: &Document, seq: u32, case: &str) {
        assert_eq!(
            raw.get("seq"),
            Some(&Bson::Int64(i64::from(seq))),
            "{case}: seq is a 64-bit integer"
        );
        assert!(
            matches!(raw.get("updated_at"), Some(Bson::Int64(_))),
            "{case}: updated_at is a 64-bit integer in {raw:?}"
        );

        let mut expected = 1..=i64::from(seq);
        for entry in raw.get_array("statements").expect("an array") {
            let k = expected
                .next()
                .unwrap_or_else(|| panic!("{case}: more statements than {seq}"));
            let entry = entry.as_document().expect("a document");
            let keys: Vec<&str> = entry.keys().map(String::as_str).collect();
            assert_eq!(
                keys,
                ["seq", "body", "signature", "hash"],
                "{case}: the keys of statement {k}, in order"
            );
            assert_eq!(
                entry.get("seq"),
                Some(&Bson::Int64(k)),
                "{case}: the seq of statement {k} is a 64-bit integer"
            );
        }
        assert_eq!(expected.next(), None, "{case}: a statement for every seq");
    }

    /// An insert stores the document as given. A head read returns it with
    /// only the newest statement, a range read from 1 returns all of it; for
    /// a document of one statement the two answers are the same.
    ///
    /// Controls (each driver): a head read that returns every statement, or
    /// the first one, fails the head read-back of the three-statement
    /// document; a range read that leaves a statement out fails the second
    /// read-back; an insert that returns false fails in `store`.
    #[tokio::test]
    async fn an_insert_stores_the_document_and_both_reads_return_it() {
        database_test!(|db| async move {
            let stored = ledger(INSERT_USER, 3);
            store(&db, &stored).await;

            let read = head(&db, INSERT_USER).await.expect("a document");
            assert_eq!(read.statements, [statement(0, 3)], "only the newest");
            assert_eq!(read, newest_only(&stored), "the head fields as stored");
            assert_eq!(whole(&db, INSERT_USER).await, Some(stored));

            let short = ledger(INSERT_SHORT_USER, 1);
            store(&db, &short).await;
            assert_eq!(head(&db, INSERT_SHORT_USER).await, Some(short.clone()));
            assert_eq!(whole(&db, INSERT_SHORT_USER).await, Some(short));
        });
    }

    /// A second insert for a user that has a document returns false and
    /// leaves the stored document as it was, both for the same document
    /// again and for one that differs in every field but the user id.
    ///
    /// Controls (each driver): a second insert that returns true fails the
    /// assertion on its result; one that writes over the stored document
    /// (MongoDB a replace or an upsert with `$set`, reference `insert`
    /// without a check) fails the read-back after the differing document.
    #[tokio::test]
    async fn a_second_insert_for_the_same_user_changes_nothing() {
        database_test!(|db| async move {
            let first = ledger(REINSERT_USER, 2);
            store(&db, &first).await;
            let before = whole(&db, REINSERT_USER).await;
            assert_eq!(before, Some(first.clone()));

            assert!(
                !db.insert_e2ee_device_ledger(&first).await.unwrap(),
                "the same document is not inserted again"
            );
            assert_eq!(whole(&db, REINSERT_USER).await, before);

            let other = ledger_of(REINSERT_USER, 7, 4, "2021-06-01T12:00:00.000Z");
            assert_ne!(other.root, first.root);
            assert_ne!(other.seq, first.seq);
            assert_ne!(other.head_hash, first.head_hash);
            assert_ne!(other.updated_at, first.updated_at);
            assert!(other
                .statements
                .iter()
                .all(|statement| !first.statements.contains(statement)));

            assert!(
                !db.insert_e2ee_device_ledger(&other).await.unwrap(),
                "another document for the same user is not inserted"
            );
            assert_eq!(
                whole(&db, REINSERT_USER).await,
                before,
                "the stored document is kept unchanged"
            );
            assert_eq!(
                head(&db, REINSERT_USER).await,
                Some(newest_only(&first)),
                "the head is kept unchanged"
            );
        });
    }

    /// An append that follows the stored newest statement returns true. The
    /// head read then shows the new `seq`, the new `head_hash` and the new
    /// statement alone; the range read has both statements in order;
    /// `root` stays; `updated_at` moves on from the years-old stored time.
    ///
    /// Controls (each driver): an append that leaves `seq`, `head_hash` or
    /// `updated_at` as it was fails the assertion on that field; one that
    /// does not put the statement last fails the order check; one that
    /// returns false fails the first assertion.
    #[tokio::test]
    async fn an_append_adds_the_statement_and_moves_the_head() {
        database_test!(|db| async move {
            let stored = ledger(APPEND_USER, 1);
            store(&db, &stored).await;

            let next = statement(0, 2);
            assert!(
                db.append_e2ee_device_ledger(APPEND_USER, &stored.root, &stored.head_hash, &next)
                    .await
                    .unwrap(),
                "the next statement is appended"
            );

            let read = head(&db, APPEND_USER).await.expect("a document");
            assert_eq!(read.id, APPEND_USER);
            assert_eq!(read.root, stored.root, "the root stays");
            assert_eq!(read.seq, 2, "the new seq");
            assert_eq!(read.head_hash, next.hash, "the new head hash");
            assert_eq!(read.statements, [next.clone()], "only the new statement");
            assert!(
                read.updated_at > stored.updated_at,
                "updated_at is set by the append"
            );

            let all = whole(&db, APPEND_USER).await.expect("a document");
            assert_eq!(
                all.statements,
                [statement(0, 1), next],
                "both statements, oldest first"
            );
            assert_eq!(newest_only(&all), read, "both reads give the same head");
        });
    }

    /// An append whose `root` is not the stored one returns false and
    /// changes nothing, also when it is the stored `head_hash`; the same
    /// append with the stored root then lands.
    ///
    /// Control (each driver): an append whose condition leaves `root` out
    /// lands the first case, since user, seq and previous hash all match.
    #[tokio::test]
    async fn an_append_with_another_root_changes_nothing() {
        database_test!(|db| async move {
            let stored = ledger(ROOT_USER, 2);
            store(&db, &stored).await;
            let before = whole(&db, ROOT_USER).await;
            assert_eq!(before, Some(stored.clone()));
            assert_ne!(stored.root, stored.head_hash);

            let next = statement(0, 3);
            for (case, root) in [
                ("the head hash as root", stored.head_hash.clone()),
                ("a root that is stored nowhere", hash(9, 1)),
                ("an empty root", String::new()),
            ] {
                assert_refused(&db, ROOT_USER, &root, &stored.head_hash, &next, &before, case)
                    .await;
            }

            assert!(
                db.append_e2ee_device_ledger(ROOT_USER, &stored.root, &stored.head_hash, &next)
                    .await
                    .unwrap(),
                "with the stored root the same append lands"
            );
        });
    }

    /// An append whose `prev_hash` is not the stored `head_hash` returns
    /// false and changes nothing, also when it is the stored `root` or the
    /// hash of the new statement itself; the same append with the stored
    /// head hash then lands.
    ///
    /// Control (each driver): an append whose condition leaves `head_hash`
    /// out lands the first case, since user, root and seq all match.
    #[tokio::test]
    async fn an_append_with_another_previous_hash_changes_nothing() {
        database_test!(|db| async move {
            let stored = ledger(PREV_USER, 2);
            store(&db, &stored).await;
            let before = whole(&db, PREV_USER).await;
            assert_eq!(before, Some(stored.clone()));
            assert_ne!(stored.root, stored.head_hash);

            let next = statement(0, 3);
            for (case, prev_hash) in [
                ("the root as previous hash", stored.root.clone()),
                ("the new statement's own hash", next.hash.clone()),
                ("a hash that is stored nowhere", hash(9, 2)),
                ("an empty previous hash", String::new()),
            ] {
                assert_refused(&db, PREV_USER, &stored.root, &prev_hash, &next, &before, case)
                    .await;
            }

            assert!(
                db.append_e2ee_device_ledger(PREV_USER, &stored.root, &stored.head_hash, &next)
                    .await
                    .unwrap(),
                "with the stored head hash the same append lands"
            );
        });
    }

    /// An append whose statement does not carry the stored `seq` + 1 returns
    /// false and changes nothing: a seq that is too high, and the stored seq
    /// again (the stored newest statement itself, and another statement with
    /// that seq). The statement with the next seq then lands.
    ///
    /// Control (each driver): an append whose condition leaves `seq` out
    /// lands the first case, since user, root and previous hash all match.
    #[tokio::test]
    async fn an_append_whose_seq_is_not_the_next_one_changes_nothing() {
        database_test!(|db| async move {
            let stored = ledger(SEQ_USER, 2);
            store(&db, &stored).await;
            let before = whole(&db, SEQ_USER).await;
            assert_eq!(before, Some(stored.clone()));

            for (case, candidate) in [
                ("one seq too high", statement(0, 4)),
                ("the highest seq there is", statement(0, u32::MAX)),
                ("the stored newest statement again", statement(0, 2)),
                ("another statement with the stored seq", statement(5, 2)),
            ] {
                assert_refused(
                    &db,
                    SEQ_USER,
                    &stored.root,
                    &stored.head_hash,
                    &candidate,
                    &before,
                    case,
                )
                .await;
            }

            assert!(
                db.append_e2ee_device_ledger(
                    SEQ_USER,
                    &stored.root,
                    &stored.head_hash,
                    &statement(0, 3),
                )
                .await
                .unwrap(),
                "the statement with the next seq lands"
            );
        });
    }

    /// An append for a user without a document returns false and creates
    /// none, even when root, seq and previous hash are those of another
    /// user's document, which stays as it was. The same append under that
    /// other user's id then lands.
    ///
    /// Controls (each driver): an append whose condition leaves the user id
    /// out lands on the other user's document; one that creates a document
    /// when none matches (an upsert) fails the `None` reads.
    #[tokio::test]
    async fn an_append_for_a_user_without_a_document_creates_none() {
        database_test!(|db| async move {
            let known = ledger(KNOWN_USER, 1);
            store(&db, &known).await;
            let known_before = whole(&db, KNOWN_USER).await;
            assert_eq!(known_before, Some(known.clone()));

            let next = statement(0, 2);
            assert_refused(
                &db,
                UNKNOWN_USER,
                &known.root,
                &known.head_hash,
                &next,
                &None,
                "a user without a document",
            )
            .await;
            assert_eq!(
                whole(&db, KNOWN_USER).await,
                known_before,
                "the other user's document is unchanged"
            );

            assert!(
                db.append_e2ee_device_ledger(KNOWN_USER, &known.root, &known.head_hash, &next)
                    .await
                    .unwrap(),
                "under the id of the user that has the document it lands"
            );
            assert_eq!(head(&db, UNKNOWN_USER).await, None);
        });
    }

    /// An append whose statement has seq 0 or seq 1 returns false and
    /// changes nothing, with the stored root and head hash and whatever the
    /// statement holds. The statement with seq 2 then lands.
    ///
    /// Control (each driver): `statement.seq - 1` computed without a check
    /// panics on seq 0 in a build with overflow checks.
    #[tokio::test]
    async fn an_append_of_seq_0_or_1_changes_nothing() {
        database_test!(|db| async move {
            let stored = ledger(LOW_SEQ_USER, 1);
            store(&db, &stored).await;
            let before = whole(&db, LOW_SEQ_USER).await;
            assert_eq!(before, Some(stored.clone()));

            for (case, candidate) in [
                ("seq 0", statement(0, 0)),
                ("seq 0 with another body", statement(5, 0)),
                ("seq 1, the stored statement again", statement(0, 1)),
                ("seq 1 with another body", statement(5, 1)),
            ] {
                assert_refused(
                    &db,
                    LOW_SEQ_USER,
                    &stored.root,
                    &stored.head_hash,
                    &candidate,
                    &before,
                    case,
                )
                .await;
            }

            assert!(
                db.append_e2ee_device_ledger(
                    LOW_SEQ_USER,
                    &stored.root,
                    &stored.head_hash,
                    &statement(0, 2),
                )
                .await
                .unwrap(),
                "the statement with seq 2 lands"
            );
        });
    }

    /// Sixteen appends started together, all with the same seq and the same
    /// previous hash but each with its own body, signature and hash: exactly
    /// one returns true. The stored document then has one statement more,
    /// that statement and `head_hash` are the winner's, and everything
    /// before it is as it was. Four rounds, for seq 2, 3, 4 and 5.
    ///
    /// `#[tokio::test]` runs on one thread, so the calls overlap only where
    /// a driver has to wait: on MongoDB the sixteen writes are in flight
    /// together; a driver that never has to wait (the reference driver,
    /// when its lock is free) runs them one after another.
    ///
    /// Control (each driver): an append whose condition holds only the user
    /// id and `root` lands all sixteen.
    #[tokio::test]
    async fn of_appends_started_together_exactly_one_lands() {
        database_test!(|db| async move {
            let first = ledger(APPEND_RACE_USER, 1);
            store(&db, &first).await;
            let mut expected = first.statements.clone();
            let mut prev_hash = first.head_hash.clone();

            for seq in 2..=5u32 {
                let candidates: Vec<E2EEDeviceLedgerStatement> = (1..=WRITERS)
                    .map(|writer| statement(seq * 100 + writer, seq))
                    .collect();

                let results = futures::future::join_all(candidates.iter().map(|candidate| {
                    db.append_e2ee_device_ledger(
                        APPEND_RACE_USER,
                        &first.root,
                        &prev_hash,
                        candidate,
                    )
                }))
                .await;
                let landed: Vec<bool> = results.into_iter().map(Result::unwrap).collect();
                let winners: Vec<&E2EEDeviceLedgerStatement> = candidates
                    .iter()
                    .zip(&landed)
                    .filter(|(_, landed)| **landed)
                    .map(|(candidate, _)| candidate)
                    .collect();
                assert_eq!(winners.len(), 1, "seq {seq}: exactly one append lands");
                let winner = winners[0];

                expected.push(winner.clone());
                let all = whole(&db, APPEND_RACE_USER).await.expect("a document");
                assert_eq!(
                    all.statements.len(),
                    expected.len(),
                    "seq {seq}: one statement more, not one per call"
                );
                assert_eq!(
                    all.statements,
                    expected,
                    "seq {seq}: the winner's statement is last, the rest is as it was"
                );
                assert_eq!(all.seq, seq, "seq {seq}: the stored seq");
                assert_eq!(all.head_hash, winner.hash, "seq {seq}: the winner's hash");
                assert_eq!(all.root, first.root, "seq {seq}: the root stays");
                assert_eq!(
                    head(&db, APPEND_RACE_USER).await,
                    Some(newest_only(&all)),
                    "seq {seq}: the head read shows the winner"
                );

                prev_hash = winner.hash.clone();
            }

            assert_eq!(expected.len(), 5);
        });
    }

    /// Sixteen inserts started together for one user, each with a document
    /// that differs from the others in every field but the user id (writer
    /// `w` brings `w` statements): exactly one returns true, and the stored
    /// document is that one.
    ///
    /// Control (each driver): an insert that writes over an existing
    /// document and returns true gives sixteen winners.
    #[tokio::test]
    async fn of_inserts_started_together_exactly_one_lands() {
        database_test!(|db| async move {
            let candidates: Vec<E2EEDeviceLedger> = (1..=WRITERS)
                .map(|writer| {
                    ledger_of(
                        INSERT_RACE_USER,
                        writer,
                        writer,
                        &format!("2020-01-01T00:00:{writer:02}.000Z"),
                    )
                })
                .collect();

            let results = futures::future::join_all(
                candidates
                    .iter()
                    .map(|candidate| db.insert_e2ee_device_ledger(candidate)),
            )
            .await;
            let landed: Vec<bool> = results.into_iter().map(Result::unwrap).collect();
            let winners: Vec<&E2EEDeviceLedger> = candidates
                .iter()
                .zip(&landed)
                .filter(|(_, landed)| **landed)
                .map(|(candidate, _)| candidate)
                .collect();
            assert_eq!(winners.len(), 1, "exactly one insert lands");
            let winner = winners[0];

            assert_eq!(
                whole(&db, INSERT_RACE_USER).await.as_ref(),
                Some(winner),
                "the stored document is the winner's, whole"
            );
            assert_eq!(head(&db, INSERT_RACE_USER).await, Some(newest_only(winner)));
        });
    }

    /// Range reads of a document of seven statements. `from_seq` 0 and 1
    /// are the same read; `from_seq` 3 with `limit` 2 gives statements 3 and
    /// 4; a `limit` of 0 gives one statement; a `limit` above what is left,
    /// up to `u32::MAX`, gives the rest; `from_seq` 7 gives the last one;
    /// `from_seq` 8 and `u32::MAX` give no statement but the stored head
    /// fields. A user without a document gets `None` for any range.
    ///
    /// Controls (each driver): a read that ignores `limit` fails `from 3
    /// limit 2`; one that takes `from_seq` as a 0-based index fails it too
    /// (statements 4 and 5); a `limit` of 0 taken as no statement at all
    /// fails the `limit` 0 cases; a read that answers `None` or an error
    /// past the end fails `from 8`. Control (MongoDB): a `limit` of
    /// `u32::MAX` turned into a 32-bit integer without a bound is -1, which
    /// fails the two `limit` `u32::MAX` cases.
    #[tokio::test]
    async fn a_range_read_returns_the_asked_statements() {
        database_test!(|db| async move {
            let stored = ledger(RANGE_USER, 7);
            store(&db, &stored).await;

            for from_seq in [0, 1] {
                assert_range(&db, &stored, from_seq, ALL, &[1, 2, 3, 4, 5, 6, 7]).await;
                assert_range(&db, &stored, from_seq, 7, &[1, 2, 3, 4, 5, 6, 7]).await;
                assert_range(&db, &stored, from_seq, 3, &[1, 2, 3]).await;
                assert_range(&db, &stored, from_seq, 1, &[1]).await;
                assert_range(&db, &stored, from_seq, 0, &[1]).await;
            }
            assert_eq!(
                db.fetch_e2ee_device_ledger_range(RANGE_USER, 0, ALL)
                    .await
                    .unwrap(),
                Some(stored.clone()),
                "from 0 is the whole document"
            );
            assert_eq!(
                db.fetch_e2ee_device_ledger_range(RANGE_USER, 1, ALL)
                    .await
                    .unwrap(),
                Some(stored.clone()),
                "from 1 is the whole document"
            );

            assert_range(&db, &stored, 3, 2, &[3, 4]).await;
            assert_range(&db, &stored, 3, 1, &[3]).await;
            assert_range(&db, &stored, 3, 0, &[3]).await;
            assert_range(&db, &stored, 2, 6, &[2, 3, 4, 5, 6, 7]).await;
            assert_range(&db, &stored, 5, 100, &[5, 6, 7]).await;
            assert_range(&db, &stored, 7, 5, &[7]).await;
            assert_range(&db, &stored, 7, 0, &[7]).await;
            assert_range(&db, &stored, 8, 5, &[]).await;
            assert_range(&db, &stored, 8, 0, &[]).await;
            assert_range(&db, &stored, u32::MAX, 5, &[]).await;
            assert_range(&db, &stored, u32::MAX, 0, &[]).await;
            assert_range(&db, &stored, 3, u32::MAX, &[3, 4, 5, 6, 7]).await;
            assert_range(&db, &stored, 0, u32::MAX, &[1, 2, 3, 4, 5, 6, 7]).await;

            for (from_seq, limit) in [(0, 0), (1, ALL), (3, 2), (8, 5), (u32::MAX, 1)] {
                assert_eq!(
                    db.fetch_e2ee_device_ledger_range(RANGE_UNKNOWN_USER, from_seq, limit)
                        .await
                        .unwrap(),
                    None,
                    "from {from_seq} limit {limit}: a user without a document"
                );
            }
        });
    }

    /// A head read gives `None` for a user without a document, and for a
    /// document of seven statements exactly statement 7 with the stored
    /// head fields. Each user gets the head of its own document.
    ///
    /// Controls (each driver): a head read that returns every statement, or
    /// the first one, fails the statement check; one that ignores the user
    /// id cannot give both users their own head and `None` to the third.
    #[tokio::test]
    async fn a_head_read_returns_only_the_newest_statement() {
        database_test!(|db| async move {
            assert_eq!(head(&db, HEAD_USER).await, None, "nothing stored yet");

            let stored = ledger(HEAD_USER, 7);
            let other = ledger_of(HEAD_OTHER_USER, 4, 2, "2021-06-01T12:00:00.000Z");
            store(&db, &stored).await;
            store(&db, &other).await;

            let read = head(&db, HEAD_USER).await.expect("a document");
            assert_eq!(read.statements, [statement(0, 7)], "exactly statement 7");
            assert_eq!(read, newest_only(&stored), "the head fields as stored");

            assert_eq!(
                head(&db, HEAD_OTHER_USER).await,
                Some(newest_only(&other)),
                "another user's own head"
            );
            assert_eq!(
                head(&db, HEAD_UNKNOWN_USER).await,
                None,
                "a user without a document"
            );
        });
    }

    /// A delete removes the user's document and leaves another user's as it
    /// was. A second delete, and a delete for a user that never had a
    /// document, are `Ok`. After the delete the user can store a first
    /// document again, and an append that follows the newest statement of
    /// the removed document is then refused and leaves the new one as it is.
    ///
    /// Controls (each driver): a delete that removes every document
    /// (MongoDB an empty filter, reference `clear()`) fails the other
    /// user's read-back; one that removes nothing fails the `None` reads; a
    /// delete that reports a missing document as an error fails the second
    /// `unwrap`; an append whose condition holds only the user id lands on
    /// the new document.
    #[tokio::test]
    async fn a_delete_removes_only_that_users_document() {
        database_test!(|db| async move {
            let removed = ledger(DELETE_USER, 3);
            let kept = ledger_of(DELETE_KEPT_USER, 4, 2, "2021-06-01T12:00:00.000Z");
            store(&db, &removed).await;
            store(&db, &kept).await;

            db.delete_e2ee_device_ledger(DELETE_USER).await.unwrap();
            assert_eq!(head(&db, DELETE_USER).await, None, "gone for the head read");
            assert_eq!(whole(&db, DELETE_USER).await, None, "gone for the range read");
            assert_eq!(
                whole(&db, DELETE_KEPT_USER).await,
                Some(kept.clone()),
                "another user's document stays"
            );

            db.delete_e2ee_device_ledger(DELETE_USER).await.unwrap();
            db.delete_e2ee_device_ledger(DELETE_NEVER_USER)
                .await
                .unwrap();
            assert_eq!(head(&db, DELETE_NEVER_USER).await, None);
            assert_eq!(
                whole(&db, DELETE_KEPT_USER).await,
                Some(kept),
                "another user's document still stays"
            );

            let again = ledger_of(DELETE_USER, 6, 1, "2021-06-01T12:00:00.000Z");
            store(&db, &again).await;
            let after = whole(&db, DELETE_USER).await;
            assert_eq!(after, Some(again));

            assert_refused(
                &db,
                DELETE_USER,
                &removed.root,
                &removed.head_hash,
                &statement(0, 4),
                &after,
                "an append that follows the removed document",
            )
            .await;
        });
    }

    /// The delete of a first document: `true`, and the document is gone,
    /// only while the stored `root` is the one named and the stored `seq` is
    /// 1. For a user without a document, for a document with another root
    /// and for one with a second statement it is `false` and the stored
    /// document stays the same. A document of another user with the same
    /// root and `seq` 1 stays after every call.
    ///
    /// Controls (each driver): a delete that does not compare the root fails
    /// the case of another root; one that does not compare `seq` fails the
    /// case of a second statement; one that always answers `true` fails the
    /// first case.
    #[tokio::test]
    async fn a_first_document_is_deleted_only_while_it_is_the_one_named() {
        database_test!(|db| async move {
            let kept = ledger(FIRST_KEPT_USER, 1);
            let root = kept.root.clone();
            store(&db, &kept).await;

            assert!(
                !db.delete_first_e2ee_device_ledger(FIRST_USER, &root)
                    .await
                    .unwrap(),
                "a user without a document"
            );
            assert_eq!(whole(&db, FIRST_KEPT_USER).await, Some(kept.clone()));

            let first = ledger(FIRST_USER, 1);
            assert_eq!(first.root, root, "both users start with the same root");
            store(&db, &first).await;
            let another_root = hash(7, 1);
            for named in [another_root.as_str(), ""] {
                assert!(
                    !db.delete_first_e2ee_device_ledger(FIRST_USER, named)
                        .await
                        .unwrap(),
                    "another root: {named:?}"
                );
                assert_eq!(
                    whole(&db, FIRST_USER).await,
                    Some(first.clone()),
                    "another root: {named:?}: the document is unchanged"
                );
            }

            assert!(
                db.append_e2ee_device_ledger(FIRST_USER, &root, &root, &statement(0, 2))
                    .await
                    .unwrap(),
                "a second statement is added"
            );
            let two = whole(&db, FIRST_USER).await.expect("a document");
            assert_eq!(two.seq, 2);
            assert_eq!(two.root, root, "the root is still the first hash");
            assert!(
                !db.delete_first_e2ee_device_ledger(FIRST_USER, &root)
                    .await
                    .unwrap(),
                "a document with a second statement"
            );
            assert_eq!(
                whole(&db, FIRST_USER).await,
                Some(two.clone()),
                "a document with a second statement is unchanged"
            );
            assert_eq!(head(&db, FIRST_USER).await, Some(newest_only(&two)));

            db.delete_e2ee_device_ledger(FIRST_USER).await.unwrap();
            store(&db, &first).await;
            assert!(
                db.delete_first_e2ee_device_ledger(FIRST_USER, &root)
                    .await
                    .unwrap(),
                "the first document with the root named"
            );
            assert_eq!(whole(&db, FIRST_USER).await, None, "gone");
            assert_eq!(head(&db, FIRST_USER).await, None, "gone for the head read");
            assert!(
                !db.delete_first_e2ee_device_ledger(FIRST_USER, &root)
                    .await
                    .unwrap(),
                "a second delete finds nothing"
            );
            assert_eq!(
                whole(&db, FIRST_KEPT_USER).await,
                Some(kept),
                "another user's document stays"
            );
        });
    }

    /// The first ledger call in a new database is a delete (on MongoDB the
    /// collection does not exist yet): the delete of a first document
    /// answers `false`, the delete of a whole ledger is `Ok`, and a head
    /// read after each gives `None`.
    ///
    /// Control (each driver): a delete that reports a missing collection or
    /// a missing document as an error fails the `unwrap`.
    #[tokio::test]
    async fn delete_on_a_database_that_never_had_a_ledger_is_ok() {
        database_test!(|db| async move {
            assert!(
                !db.delete_first_e2ee_device_ledger(FRESH_USER, &hash(0, 1))
                    .await
                    .unwrap(),
                "there is nothing to delete"
            );
            assert_eq!(head(&db, FRESH_USER).await, None);
            db.delete_e2ee_device_ledger(FRESH_USER).await.unwrap();
            assert_eq!(head(&db, FRESH_USER).await, None);
        });
    }

    /// A write the store refuses for another reason than an existing
    /// document is an error, never `false`, and stores nothing: an insert
    /// of a document above the size MongoDB allows for one document, and an
    /// append of a statement above that size. MongoDB only: the reference
    /// driver has no size limit, so there the test returns early.
    ///
    /// Controls (MongoDB): an insert that answers every failure with
    /// `false` fails the first assertion; an append that does fails the
    /// assertion on its result.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn a_write_the_store_refuses_is_an_error_and_stores_nothing() {
        database_test!(|db| async move {
            let Database::MongoDb(_) = &db else {
                return;
            };

            // A body of 17 MiB; a MongoDB document may be 16 MiB
            let oversized = |k: u32| E2EEDeviceLedgerStatement {
                body: "x".repeat(17 * 1024 * 1024),
                ..statement(0, k)
            };

            let too_large = E2EEDeviceLedger {
                statements: vec![oversized(1)],
                ..ledger(REFUSED_USER, 1)
            };
            assert!(
                db.insert_e2ee_device_ledger(&too_large).await.is_err(),
                "an insert the store refuses is an error"
            );
            assert_eq!(head(&db, REFUSED_USER).await, None, "nothing was stored");
            assert_eq!(whole(&db, REFUSED_USER).await, None, "nothing was stored");

            let stored = ledger(REFUSED_USER, 1);
            store(&db, &stored).await;
            let before = whole(&db, REFUSED_USER).await;
            assert_eq!(before, Some(stored.clone()));

            assert!(
                db.append_e2ee_device_ledger(
                    REFUSED_USER,
                    &stored.root,
                    &stored.head_hash,
                    &oversized(2),
                )
                .await
                .is_err(),
                "an append the store refuses is an error"
            );
            assert_eq!(
                whole(&db, REFUSED_USER).await,
                before,
                "the stored document is unchanged"
            );
            assert_eq!(
                head(&db, REFUSED_USER).await,
                Some(newest_only(&stored)),
                "the head is unchanged"
            );
        });
    }

    /// An append leaves the stored document with the types a typed insert
    /// writes: `seq` and `updated_at` as 64-bit integers, and the added
    /// statement with the keys of an inserted one, in the same order, its
    /// `seq` a 64-bit integer too. The document is read without a type,
    /// once after the insert and once after the append. MongoDB only: the
    /// reference driver keeps the values themselves, so there the test
    /// returns early.
    ///
    /// Controls (MongoDB): an append that writes `seq` as a 32-bit integer
    /// or `updated_at` as text fails the check after the append; one that
    /// adds the statement with other keys, or in another order, fails the
    /// key check of statement 2.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn an_append_stores_the_types_an_insert_stores() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                return;
            };

            let stored = ledger(TYPES_USER, 1);
            store(&db, &stored).await;
            assert_stored_types(
                &raw_document(mongo, TYPES_USER).await,
                1,
                "after the insert",
            );

            assert!(
                db.append_e2ee_device_ledger(
                    TYPES_USER,
                    &stored.root,
                    &stored.head_hash,
                    &statement(0, 2),
                )
                .await
                .unwrap(),
                "the next statement is appended"
            );
            assert_stored_types(
                &raw_document(mongo, TYPES_USER).await,
                2,
                "after the append",
            );
        });
    }
}
