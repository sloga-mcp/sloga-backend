//! Driver-level tests for the MLS delivery service (media E2EE, plan §2.6).
//! The concurrency tests are the definition-of-done for the arbitration
//! primitives: they must pass under BOTH `TEST_DB=REFERENCE` and
//! `TEST_DB=MONGODB` (Mongo runs are WSL-only on Windows).

use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::ErrorType;
use ulid::Ulid;

use crate::{
    mls_text_enforced_device_cap, ChannelEntitlement, ChannelEntitlementSource,
    ChannelEntitlementState, ChannelSeat, Database, E2EEContentType, E2EEEnvelope, E2EEIdentity,
    E2EESignedKey, MlsAddedProtocol, MlsCommit, MlsCommitOutcome, MlsGroup, MlsGroupCreateOutcome,
    MlsGroupKind, MlsJoinIntent, MlsKeyPackage, MlsMemberAdded, MlsMemberDevice,
    MlsPendingDeviceRemoval, MlsPendingRemoval, MlsRejoinReadd, MlsRemovalReason, MlsSignerLost,
    MlsSignerLostCause, SeatList, SeatListBody, SeatListSubmission, E2EE_PROTOCOL_VERSION,
    TEXT_REJOIN_OUTSTANDING_WINDOW_SECONDS,
};

fn group_id(seed: u8) -> String {
    format!("{:02x}", seed).repeat(32)
}

fn device(user: &str, n: u8) -> MlsMemberDevice {
    MlsMemberDevice {
        user_id: user.to_string(),
        device_id: format!("{n:02x}").repeat(16),
    }
}

fn make_group(id: &str, channel_id: &str, creator: &MlsMemberDevice) -> MlsGroup {
    MlsGroup {
        id: id.to_string(),
        channel_id: channel_id.to_string(),
        open: true,
        created_by: creator.clone(),
        created_at: Timestamp::now_utc(),
        current_epoch: 0,
        members: vec![creator.clone()],
        closed_at: None,
        superseded_by: None,
        kind: MlsGroupKind::Call,
        generation: None,
        seat_list_ad_sha256: None,
        pending_removals: vec![],
        member_added: vec![],
        pending_device_removals: vec![],
        signer_lost: None,
        rejoin_readd: vec![],
        history_visible_at_create: None,
    }
}

fn make_commit(
    group: &str,
    epoch: i64,
    committer: &MlsMemberDevice,
    added: Vec<MlsMemberDevice>,
    removed: Vec<MlsMemberDevice>,
    payload: &str,
) -> MlsCommit {
    MlsCommit {
        id: MlsCommit::composite_id(group, epoch),
        group_id: group.to_string(),
        epoch,
        committer: committer.clone(),
        commit: payload.to_string(),
        size: payload.len() as i64,
        added,
        removed,
        created_at: Timestamp::now_utc(),
        rejoin_intents: vec![],
        removed_reasons: vec![],
        welcome: None,
        history_visible: None,
        added_protocols: vec![],
    }
}

fn make_key_package(member: &MlsMemberDevice, reference: &str, last_resort: bool) -> MlsKeyPackage {
    MlsKeyPackage {
        id: MlsKeyPackage::composite_id(&member.user_id, &member.device_id, reference),
        user_id: member.user_id.clone(),
        device_id: member.device_id.clone(),
        key_package_ref: reference.to_string(),
        key_package: "b3BhcXVl".to_string(),
        mls_signature_key: "c2lna2V5".to_string(),
        binding_signature: "c2ln".to_string(),
        last_resort,
        expires_at: Timestamp::now_utc()
            .checked_add(Duration::days(30))
            .unwrap(),
        created_at: Timestamp::now_utc(),
    }
}

#[tokio::test]
async fn create_race_yields_exactly_one_open_group_per_channel() {
    database_test!(|db| async move {
        // The channel-scoped arbitration IS the partial unique index — the
        // schema must exist (database_test! drops it; a Reference migrate
        // is a no-op)
        db.migrate_database().await.expect("schema");

        let creator_a = device("alice", 1);
        let creator_b = device("bob", 2);

        // Racing creators derive DIFFERENT group ids (plan §1.2/A5) — fire
        // them concurrently; the channel-scoped arbitration must admit
        // exactly one
        let mut handles = Vec::new();
        for i in 0..8u8 {
            let db = db.clone();
            let creator = if i % 2 == 0 {
                creator_a.clone()
            } else {
                creator_b.clone()
            };
            handles.push(tokio::spawn(async move {
                let group = make_group(&group_id(i + 1), "channel_race", &creator);
                db.create_mls_group(&group, None).await
            }));
        }

        let mut created = 0;
        let mut conflicts = Vec::new();
        for handle in handles {
            match handle.await.expect("join").expect("create must not error") {
                MlsGroupCreateOutcome::Created => created += 1,
                MlsGroupCreateOutcome::Conflict {
                    open_group_id,
                    channel_id,
                } => {
                    assert_eq!(channel_id, "channel_race");
                    conflicts.push(open_group_id)
                }
            }
        }

        assert_eq!(created, 1, "exactly one creator wins");
        assert_eq!(conflicts.len(), 7);

        // Every loser was pointed at the SAME open group — the winner's
        let open = db
            .fetch_open_mls_group_for_channel("channel_race", MlsGroupKind::Call)
            .await
            .unwrap()
            .expect("open group");
        assert!(conflicts.iter().all(|id| id == &open.id));

        // A late creator still conflicts with the open group
        let late = make_group(&group_id(99), "channel_race", &creator_a);
        match db.create_mls_group(&late, None).await.unwrap() {
            MlsGroupCreateOutcome::Conflict {
                open_group_id,
                channel_id,
            } => {
                assert_eq!(open_group_id, open.id);
                assert_eq!(channel_id, open.channel_id);
            }
            _ => panic!("late creator must conflict"),
        }
    });
}

#[tokio::test]
async fn supersedes_closes_old_group_atomically() {
    database_test!(|db| async move {
        // Arbitration depends on the partial unique index (see above)
        db.migrate_database().await.expect("schema");

        let creator = device("alice", 1);

        let old = make_group(&group_id(1), "channel_super", &creator);
        assert!(matches!(
            db.create_mls_group(&old, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));

        // Successor closes the poisoned group and takes its place
        let successor = make_group(&group_id(2), "channel_super", &creator);
        assert!(matches!(
            db.create_mls_group(&successor, Some(&old.id)).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));

        let old_now = db.fetch_mls_group(&old.id).await.unwrap();
        assert!(!old_now.open);
        assert!(old_now.closed_at.is_some());
        assert_eq!(old_now.superseded_by.as_deref(), Some(successor.id.as_str()));

        let open = db
            .fetch_open_mls_group_for_channel("channel_super", MlsGroupKind::Call)
            .await
            .unwrap()
            .expect("successor open");
        assert_eq!(open.id, successor.id);

        // A racing second successor targeting the ALREADY-CLOSED group
        // conflicts with the live successor instead of forking the channel
        let stale = make_group(&group_id(3), "channel_super", &creator);
        match db.create_mls_group(&stale, Some(&old.id)).await.unwrap() {
            MlsGroupCreateOutcome::Conflict {
                open_group_id,
                channel_id,
            } => {
                assert_eq!(open_group_id, successor.id);
                assert_eq!(channel_id, successor.channel_id);
            }
            _ => panic!("stale successor must conflict"),
        }

        // Superseding a group from ANOTHER channel is refused
        let other = make_group(&group_id(4), "channel_other", &creator);
        assert!(matches!(
            db.create_mls_group(&other, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));
        let cross = make_group(&group_id(5), "channel_super", &creator);
        assert!(db.create_mls_group(&cross, Some(&other.id)).await.is_err());

        // Superseding an unknown group is refused
        let orphan = make_group(&group_id(6), "channel_orphan", &creator);
        assert!(db
            .create_mls_group(&orphan, Some(&group_id(42)))
            .await
            .is_err());
    });
}

#[tokio::test]
async fn commit_race_has_exactly_one_winner_per_epoch() {
    database_test!(|db| async move {
        let creator = device("alice", 1);
        let group = make_group(&group_id(1), "channel_commit", &creator);
        db.create_mls_group(&group, None).await.unwrap();

        // Concurrent epoch-1 commits from the creator device: the CAS must
        // admit exactly one, and every loser must receive the SAME winner
        let mut handles = Vec::new();
        for i in 0..8u8 {
            let db = db.clone();
            let commit = make_commit(
                &group.id,
                1,
                &creator,
                vec![],
                vec![],
                &format!("commit_payload_{i}"),
            );
            handles.push(tokio::spawn(async move {
                db.insert_mls_commit(&commit).await
            }));
        }

        let mut won = 0;
        let mut winners = Vec::new();
        for handle in handles {
            match handle.await.expect("join").expect("commit must not error") {
                MlsCommitOutcome::Won => won += 1,
                MlsCommitOutcome::Lost { winning } => winners.push(winning.commit),
            }
        }

        assert_eq!(won, 1, "exactly one committer wins the epoch");
        assert_eq!(winners.len(), 7);
        let stored = db.fetch_mls_commits_from(&group.id, 1, 10).await.unwrap();
        assert_eq!(stored.len(), 1);
        assert!(winners.iter().all(|commit| commit == &stored[0].commit));

        // The group advanced exactly one epoch
        let group_now = db.fetch_mls_group(&group.id).await.unwrap();
        assert_eq!(group_now.current_epoch, 1);

        // Epoch monotonicity: skip-ahead is refused (invariant 10)
        let skip = make_commit(&group.id, 5, &creator, vec![], vec![], "skip");
        assert!(db.insert_mls_commit(&skip).await.is_err());

        // A stale (already-arbitrated) epoch returns the winner to rebase on
        let stale = make_commit(&group.id, 1, &creator, vec![], vec![], "stale");
        match db.insert_mls_commit(&stale).await.unwrap() {
            MlsCommitOutcome::Lost { winning } => {
                assert_eq!(winning.commit, stored[0].commit)
            }
            _ => panic!("stale epoch must lose"),
        }

        // Non-members cannot commit
        let stranger = device("mallory", 9);
        let intruder = make_commit(&group.id, 2, &stranger, vec![], vec![], "intruder");
        assert!(db.insert_mls_commit(&intruder).await.is_err());
    });
}

#[tokio::test]
async fn one_device_per_user_is_refused_in_the_commit_cas() {
    database_test!(|db| async move {
        let creator = device("alice", 1);
        let group = make_group(&group_id(1), "channel_onedev", &creator);
        db.create_mls_group(&group, None).await.unwrap();

        // Admit bob's first device
        let bob1 = device("bob", 2);
        let add_bob = make_commit(&group.id, 1, &creator, vec![bob1.clone()], vec![], "add_bob");
        assert!(matches!(
            db.insert_mls_commit(&add_bob).await.unwrap(),
            MlsCommitOutcome::Won
        ));

        // A second bob device while the first leaf is live: refused — with
        // user-scoped identities this would silently overwrite frame keys
        // (plan §1.5, T-16 refusal-not-last-writer-wins)
        let bob2 = device("bob", 3);
        let add_bob2 = make_commit(&group.id, 2, &creator, vec![bob2.clone()], vec![], "add_bob2");
        assert!(db.insert_mls_commit(&add_bob2).await.is_err());

        // Adding an already-present device is refused too
        let dup = make_commit(&group.id, 2, &creator, vec![bob1.clone()], vec![], "dup");
        assert!(db.insert_mls_commit(&dup).await.is_err());

        // After bob's leaf is removed, a different device may join
        let remove = make_commit(&group.id, 2, &creator, vec![], vec![bob1.clone()], "rm");
        assert!(matches!(
            db.insert_mls_commit(&remove).await.unwrap(),
            MlsCommitOutcome::Won
        ));
        let rejoin = make_commit(&group.id, 3, &creator, vec![bob2], vec![], "rejoin");
        assert!(matches!(
            db.insert_mls_commit(&rejoin).await.unwrap(),
            MlsCommitOutcome::Won
        ));

        let group_now = db.fetch_mls_group(&group.id).await.unwrap();
        assert_eq!(group_now.current_epoch, 3);
        assert_eq!(group_now.members.len(), 2);
        assert!(group_now.has_member("bob", &device("bob", 3).device_id));
        assert!(!group_now.has_member("bob", &device("bob", 2).device_id));
    });
}

#[tokio::test]
async fn key_package_claims_are_atomic() {
    database_test!(|db| async move {
        let target = device("bob", 2);

        // Five one-time packages + a last-resort
        let packages: Vec<MlsKeyPackage> = (0..5)
            .map(|i| make_key_package(&target, &format!("ref{i}"), false))
            .collect();
        db.insert_mls_key_packages(&packages).await.unwrap();
        db.replace_mls_last_resort_key_package(&make_key_package(&target, "last", true))
            .await
            .unwrap();

        // Ten concurrent claimers: exactly five get distinct one-time
        // packages, never the same one twice
        let mut handles = Vec::new();
        for _ in 0..10 {
            let db = db.clone();
            let target = target.clone();
            handles.push(tokio::spawn(async move {
                db.consume_mls_key_package(&target.user_id, &target.device_id)
                    .await
            }));
        }

        let mut claimed = Vec::new();
        let mut exhausted = 0;
        for handle in handles {
            match handle.await.expect("join").expect("claim must not error") {
                Some(package) => claimed.push(package.key_package_ref),
                None => exhausted += 1,
            }
        }

        claimed.sort();
        claimed.dedup();
        assert_eq!(claimed.len(), 5, "each one-time package claimed exactly once");
        assert_eq!(exhausted, 5);

        // At exhaustion the last-resort package remains, un-consumed
        let last = db
            .fetch_mls_last_resort_key_package(&target.user_id, &target.device_id)
            .await
            .unwrap()
            .expect("last resort survives");
        assert!(last.last_resort);
        assert!(db
            .fetch_mls_last_resort_key_package(&target.user_id, &target.device_id)
            .await
            .unwrap()
            .is_some());

        // Cap accounting counts one-time packages only
        assert_eq!(
            db.count_mls_key_packages(&target.user_id, &target.device_id)
                .await
                .unwrap(),
            0
        );
    });
}

#[tokio::test]
async fn capped_insert_prunes_oldest_and_spares_batch_and_last_resort() {
    database_test!(|db| async move {
        let target = device("bob", 2);

        // Three aged packages (old0 the oldest) + a last-resort
        let aged: Vec<MlsKeyPackage> = (0..3)
            .map(|i| {
                let mut package = make_key_package(&target, &format!("old{i}"), false);
                package.created_at = Timestamp::now_utc()
                    .checked_sub(Duration::days(3 - i as i64))
                    .unwrap();
                package
            })
            .collect();
        db.insert_mls_key_packages(&aged).await.unwrap();
        db.replace_mls_last_resort_key_package(&make_key_package(&target, "last", true))
            .await
            .unwrap();

        // A fresh batch of three against cap 4: 6 stored → the TWO oldest
        // (old0, old1) go; the fresh batch survives intact
        let fresh: Vec<MlsKeyPackage> = (0..3)
            .map(|i| make_key_package(&target, &format!("new{i}"), false))
            .collect();
        let count = db
            .insert_mls_key_packages_capped(&target.user_id, &target.device_id, &fresh, 4)
            .await
            .unwrap();
        assert_eq!(count, 4, "prune converges on the cap");

        // Republishing the SAME refs is upsert-idempotent — nothing to prune
        let count = db
            .insert_mls_key_packages_capped(&target.user_id, &target.device_id, &fresh, 4)
            .await
            .unwrap();
        assert_eq!(count, 4);

        // The last-resort row lives outside the cap and is never pruned
        assert!(db
            .fetch_mls_last_resort_key_package(&target.user_id, &target.device_id)
            .await
            .unwrap()
            .is_some());

        // Exactly {old2, new0, new1, new2} survived (consume order is
        // driver-specific; set equality is not)
        let mut survivors = Vec::new();
        while let Some(package) = db
            .consume_mls_key_package(&target.user_id, &target.device_id)
            .await
            .unwrap()
        {
            survivors.push(package.key_package_ref);
        }
        survivors.sort();
        assert_eq!(survivors, vec!["new0", "new1", "new2", "old2"]);
    });
}

#[tokio::test]
async fn capped_insert_tie_breaks_equal_created_at_by_id() {
    database_test!(|db| async move {
        let target = device("bob", 2);

        // Two packages sharing ONE created_at (an intra-batch publish, or
        // two publishes within the same millisecond): the prune victim must
        // be the id-ascending one, identically in both drivers (re-audit
        // LOW-3 — Mongo sorts Int64 unix-ms, Reference full precision;
        // equal stamps must fall through to the id tie-break)
        let stamp = Timestamp::now_utc().checked_sub(Duration::days(1)).unwrap();
        let tied: Vec<MlsKeyPackage> = ["tie_a", "tie_b"]
            .iter()
            .map(|reference| {
                let mut package = make_key_package(&target, reference, false);
                package.created_at = stamp;
                package
            })
            .collect();
        db.insert_mls_key_packages(&tied).await.unwrap();

        let fresh = vec![make_key_package(&target, "fresh", false)];
        let count = db
            .insert_mls_key_packages_capped(&target.user_id, &target.device_id, &fresh, 2)
            .await
            .unwrap();
        assert_eq!(count, 2);

        let mut survivors = Vec::new();
        while let Some(package) = db
            .consume_mls_key_package(&target.user_id, &target.device_id)
            .await
            .unwrap()
        {
            survivors.push(package.key_package_ref);
        }
        survivors.sort();
        assert_eq!(survivors, vec!["fresh", "tie_b"], "tie_a (id-ascending) is the victim");
    });
}

#[tokio::test]
async fn capped_insert_converges_under_concurrent_claims() {
    database_test!(|db| async move {
        let target = device("bob", 2);

        // Ten aged packages fill the cap exactly
        let aged: Vec<MlsKeyPackage> = (0..10)
            .map(|i| {
                let mut package = make_key_package(&target, &format!("seed{i:02}"), false);
                package.created_at = Timestamp::now_utc()
                    .checked_sub(Duration::days(1))
                    .unwrap();
                package
            })
            .collect();
        db.insert_mls_key_packages(&aged).await.unwrap();

        // A full replenish (8 fresh, cap 10) racing five concurrent claims:
        // claims must never serve the same package twice, and the directory
        // must converge at (or under — claims shrink it) the cap
        let mut claim_handles = Vec::new();
        for _ in 0..5 {
            let db = db.clone();
            let target = target.clone();
            claim_handles.push(tokio::spawn(async move {
                db.consume_mls_key_package(&target.user_id, &target.device_id)
                    .await
            }));
        }
        let fresh: Vec<MlsKeyPackage> = (0..8)
            .map(|i| make_key_package(&target, &format!("fresh{i}"), false))
            .collect();
        let insert_handle = {
            let db = db.clone();
            let target = target.clone();
            tokio::spawn(async move {
                db.insert_mls_key_packages_capped(&target.user_id, &target.device_id, &fresh, 10)
                    .await
            })
        };

        let mut claimed = Vec::new();
        for handle in claim_handles {
            if let Some(package) = handle.await.expect("join").expect("claim must not error") {
                claimed.push(package.key_package_ref);
            }
        }
        let reported = insert_handle
            .await
            .expect("join")
            .expect("capped insert must not error");

        let mut distinct = claimed.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), claimed.len(), "no package served twice");

        assert!(reported <= 10, "reported count converges on the cap");
        let count = db
            .count_mls_key_packages(&target.user_id, &target.device_id)
            .await
            .unwrap();
        assert!(count <= 10, "stored count converges on the cap");
    });
}

#[tokio::test]
async fn expired_key_packages_are_swept() {
    database_test!(|db| async move {
        let target = device("bob", 2);

        let mut fresh = make_key_package(&target, "fresh", false);
        fresh.expires_at = Timestamp::now_utc()
            .checked_add(Duration::days(10))
            .unwrap();

        let mut stale = make_key_package(&target, "stale", false);
        stale.expires_at = Timestamp::now_utc()
            .checked_sub(Duration::days(1))
            .unwrap();

        db.insert_mls_key_packages(&[fresh, stale]).await.unwrap();

        let swept = db
            .delete_expired_mls_key_packages(Timestamp::now_utc())
            .await
            .unwrap();
        assert_eq!(swept, 1);
        assert_eq!(
            db.count_mls_key_packages(&target.user_id, &target.device_id)
                .await
                .unwrap(),
            1
        );
    });
}

#[tokio::test]
async fn group_sweep_cascades_to_commits_and_intents() {
    database_test!(|db| async move {
        let creator = device("alice", 1);

        // An old closed group with a commit and an intent
        let mut old = make_group(&group_id(1), "channel_sweep_a", &creator);
        old.created_at = Timestamp::now_utc()
            .checked_sub(Duration::days(2))
            .unwrap();
        db.create_mls_group(&old, None).await.unwrap();
        db.insert_mls_commit(&make_commit(&old.id, 1, &creator, vec![], vec![], "c1"))
            .await
            .unwrap();
        db.upsert_mls_join_intent(&MlsJoinIntent {
            id: MlsJoinIntent::composite_id(&old.id, "bob", &device("bob", 2).device_id),
            group_id: old.id.clone(),
            user_id: "bob".to_string(),
            device_id: device("bob", 2).device_id,
            key_package_ref: "ref0".to_string(),
            signature: "c2ln".to_string(),
            created_at: Timestamp::now_utc(),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .await
        .unwrap();
        db.close_mls_group(&old.id).await.unwrap();

        // A live group on another channel survives
        let live = make_group(&group_id(2), "channel_sweep_b", &creator);
        db.create_mls_group(&live, None).await.unwrap();

        // Sweep: closed-before-now catches the old group (closed_at is set
        // to now, so use a future threshold to simulate 24h passing)
        let swept = db
            .sweep_mls_groups(
                Timestamp::now_utc().checked_add(Duration::hours(1)).unwrap(),
                Timestamp::now_utc().checked_sub(Duration::days(7)).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(swept, 1);

        assert!(db.fetch_mls_group(&old.id).await.is_err());
        assert!(db.fetch_mls_group(&live.id).await.is_ok());
        assert!(db
            .fetch_mls_commits_from(&old.id, 0, 10)
            .await
            .unwrap()
            .is_empty());

        // Backstop: ANY group older than the created threshold goes, even
        // if still open (missed room_finished)
        let mut ancient = make_group(&group_id(3), "channel_sweep_c", &creator);
        ancient.created_at = Timestamp::now_utc()
            .checked_sub(Duration::days(8))
            .unwrap();
        db.create_mls_group(&ancient, None).await.unwrap();

        let swept = db
            .sweep_mls_groups(
                Timestamp::now_utc().checked_sub(Duration::hours(24)).unwrap(),
                Timestamp::now_utc().checked_sub(Duration::days(7)).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(swept, 1);
        assert!(db.fetch_mls_group(&ancient.id).await.is_err());
    });
}

#[tokio::test]
async fn admission_consumes_the_added_devices_join_intent() {
    database_test!(|db| async move {
        let creator = device("alice", 1);
        let joiner = device("bob", 2);

        let make_intent = |group_id: &str| MlsJoinIntent {
            id: MlsJoinIntent::composite_id(group_id, &joiner.user_id, &joiner.device_id),
            group_id: group_id.to_string(),
            user_id: joiner.user_id.clone(),
            device_id: joiner.device_id.clone(),
            key_package_ref: "ref0".to_string(),
            signature: "c2ln".to_string(),
            created_at: Timestamp::now_utc(),
            generation: None,
            issued_at: None,
            protocol: None,
        };

        let group = make_group(&group_id(1), "channel_consume_a", &creator);
        db.create_mls_group(&group, None).await.unwrap();
        db.upsert_mls_join_intent(&make_intent(&group.id)).await.unwrap();

        // The same device's intent on ANOTHER group must survive the Add
        let other = make_group(&group_id(2), "channel_consume_b", &creator);
        db.create_mls_group(&other, None).await.unwrap();
        db.upsert_mls_join_intent(&make_intent(&other.id)).await.unwrap();

        assert_eq!(
            db.fetch_mls_join_intents_for_group(&group.id)
                .await
                .unwrap()
                .len(),
            1
        );

        // The commit that ADDS the joiner consumes its intent row —
        // afterwards, an intent held by a member can only mean a rejoin
        let outcome = db
            .insert_mls_commit(&make_commit(
                &group.id,
                1,
                &creator,
                vec![joiner.clone()],
                vec![],
                "add bob",
            ))
            .await
            .unwrap();
        assert!(matches!(outcome, MlsCommitOutcome::Won));

        assert!(db
            .fetch_mls_join_intents_for_group(&group.id)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.fetch_mls_join_intents_for_group(&other.id)
                .await
                .unwrap()
                .len(),
            1
        );
    });
}

#[tokio::test]
async fn envelope_byte_budget_is_summed_per_device() {
    database_test!(|db| async move {
        let make_envelope = |size: usize| E2EEEnvelope {
            id: Ulid::new().to_string(),
            recipient_user_id: "bob".to_string(),
            recipient_device_id: device("bob", 2).device_id,
            sender_user_id: "alice".to_string(),
            sender_device_id: device("alice", 1).device_id,
            protocol_version: E2EE_PROTOCOL_VERSION,
            sequence: 0,
            ciphertext: "A".repeat(size),
            timestamp: Timestamp::now_utc(),
            content_type: E2EEContentType::MlsCommit,
            group_id: Some(group_id(1)),
            epoch: Some(1),
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            control: false,
            scope: None,
        };

        db.insert_e2ee_envelopes(&[make_envelope(1000), make_envelope(500)])
            .await
            .unwrap();

        // Another device's queue must not count toward this budget
        let mut other = make_envelope(4096);
        other.recipient_device_id = device("bob", 3).device_id;
        db.insert_e2ee_envelopes(&[other]).await.unwrap();

        assert_eq!(
            db.sum_e2ee_envelope_bytes("bob", &device("bob", 2).device_id)
                .await
                .unwrap(),
            1500
        );
        assert_eq!(
            db.sum_e2ee_envelope_bytes("bob", &device("bob", 9).device_id)
                .await
                .unwrap(),
            0
        );
    });
}

// ---------------------------------------------------------------------------
// Protected-channel Text groups (protected channels design §2.5, §3.12.2,
// §6.1, §11). Every test below runs under BOTH drivers. Text user and
// channel ids are ULID-shaped because the stored seat-list body goes through
// the strict §4.1 parser.
// ---------------------------------------------------------------------------

/// A ULID-shaped id (26 Crockford digits) for Text-path users and channels
fn ulid(n: u32) -> String {
    format!("{n:0>26}")
}

const ALICE: u32 = 1;
const BOB: u32 = 2;
const CAROL: u32 = 3;
const DAVE: u32 = 4;
const EVE: u32 = 5;

fn text_device(user: u32, n: u8) -> MlsMemberDevice {
    device(&ulid(user), n)
}

fn identity_row(member: &MlsMemberDevice) -> E2EEIdentity {
    E2EEIdentity {
        id: E2EEIdentity::composite_id(&member.user_id, &member.device_id),
        user_id: member.user_id.clone(),
        device_id: member.device_id.clone(),
        protocol_version: 1,
        ed25519_key: "ed25519".to_string(),
        curve25519_key: "curve25519".to_string(),
        signature: "signature".to_string(),
        fallback_key: E2EESignedKey {
            key_id: "fallback0".to_string(),
            key: "key".to_string(),
            signature: "signature".to_string(),
        },
        previous_fallback_key: None,
        created_at: Timestamp::now_utc(),
        last_seen_at: Timestamp::now_utc(),
        last_session_id: "session".to_string(),
        features: 0,
        features_signature: None,
    }
}

fn seconds_from_now(seconds: i64) -> Timestamp {
    if seconds >= 0 {
        Timestamp::now_utc()
            .checked_add(Duration::seconds(seconds))
            .unwrap()
    } else {
        Timestamp::now_utc()
            .checked_sub(Duration::seconds(-seconds))
            .unwrap()
    }
}

/// A Text group to seed: `members` hold leaves (each added `added_secs_ago`,
/// an hour by default, except `no_added_entry`), the newest stored seat
/// list is signed by `signer` and seats `seats`, every member device has a
/// live E2EE identity except `revoked`. S2: `pending_devices` are stored as
/// `pending_device_removals` as given (a non-member entry included), and
/// `signer_lost` marks the signer's device lost.
struct TextSeed {
    seed: u8,
    signer: MlsMemberDevice,
    members: Vec<MlsMemberDevice>,
    seats: Vec<u32>,
    device_cap: u32,
    pending: Vec<u32>,
    revoked: Vec<MlsMemberDevice>,
    no_added_entry: Vec<MlsMemberDevice>,
    created_at: Timestamp,
    added_secs_ago: i64,
    pending_devices: Vec<MlsMemberDevice>,
    signer_lost: bool,
}

fn text_seed(
    seed: u8,
    signer: &MlsMemberDevice,
    members: &[MlsMemberDevice],
    seats: &[u32],
) -> TextSeed {
    TextSeed {
        seed,
        signer: signer.clone(),
        members: members.to_vec(),
        seats: seats.to_vec(),
        device_cap: 0,
        pending: vec![],
        revoked: vec![],
        no_added_entry: vec![],
        created_at: Timestamp::now_utc(),
        added_secs_ago: 3600,
        pending_devices: vec![],
        signer_lost: false,
    }
}

struct TextFixture {
    channel_id: String,
    group: MlsGroup,
    hash: String,
}

fn seat_list_row(
    channel_id: &str,
    version: i64,
    device_cap: u32,
    signer: &MlsMemberDevice,
    seats: &[u32],
) -> SeatList {
    let mut seats: Vec<String> = seats.iter().map(|user| ulid(*user)).collect();
    seats.sort();
    seats.dedup();
    let body = format!(
        "sloga-seat-list-v1\nv:1\nchannel_id:{channel_id}\nversion:{version}\ndevice_cap:{device_cap}\nissued_at:0\nsigner_user_id:{}\nsigner_device_id:{}\nseats:{}",
        signer.user_id,
        signer.device_id,
        seats.join(",")
    );

    SeatList {
        id: channel_id.to_string(),
        version,
        body,
        signer_user_id: signer.user_id.clone(),
        signer_device_id: signer.device_id.clone(),
        signature: "A".repeat(86),
        handovers: vec![],
        updated_at: Timestamp::now_utc(),
        authority: None,
        handover_floor: 0,
    }
}

/// Store a GENESIS seat-list row directly, with the ACTIVE `channel_seats`
/// rows protect would claim for its seats. Fixture-only: the genesis path
/// (`protect_channel`) also needs a real channel document, which these
/// data-layer tests do not have. Every LATER list in these tests goes
/// through the real seat PUT ([`put_next_seat_list`]).
async fn store_genesis_seat_list(db: &Database, row: &SeatList) {
    let seats: Vec<ChannelSeat> = SeatListBody::parse(&row.body)
        .expect("genesis body")
        .seats
        .iter()
        .map(|user_id| ChannelSeat {
            id: ChannelSeat::composite_id(&row.id, user_id),
            channel_id: row.id.clone(),
            user_id: user_id.clone(),
            seated_at: Timestamp::now_utc(),
            released_at: None,
            cooldown_until: None,
            release_cause: None,
            keys_received_at: None,
        })
        .collect();

    match db {
        Database::Reference(reference) => {
            reference
                .channel_seat_lists
                .lock()
                .await
                .insert(row.id.clone(), row.clone());
            let mut stored = reference.channel_seats.lock().await;
            for seat in seats {
                stored.insert(seat.id.clone(), seat);
            }
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<SeatList>("channel_seat_lists")
                .replace_one(bson::doc! { "_id": &row.id }, row)
                .with_options(
                    mongodb::options::ReplaceOptions::builder()
                        .upsert(true)
                        .build(),
                )
                .await
                .expect("seat list row");
            for seat in &seats {
                mongo
                    .col::<ChannelSeat>("channel_seats")
                    .insert_one(seat)
                    .await
                    .expect("seat row");
            }
        }
    }
}

/// The REAL seat PUT (`AbstractProtectedChannels::put_seat_list_unchecked`): stores
/// list `version` (seats `seats`, signed by `signer`), claims and releases
/// the seats, and writes the open Text group's new `seat_list_ad_sha256`
/// and pending removals, all in ONE transaction. Returns the new AD hash.
async fn put_next_seat_list(
    db: &Database,
    channel_id: &str,
    version: i64,
    signer: &MlsMemberDevice,
    seats: &[u32],
) -> String {
    try_put_next_seat_list(db, channel_id, version, signer, seats)
        .await
        .expect("seat PUT")
}

/// [`put_next_seat_list`] without the unwrap: a racing PUT may exhaust its
/// transaction attempts and return the database error (design §2.5 (a))
async fn try_put_next_seat_list(
    db: &Database,
    channel_id: &str,
    version: i64,
    signer: &MlsMemberDevice,
    seats: &[u32],
) -> revolt_result::Result<String> {
    let row = seat_list_row(channel_id, version, 0, signer, seats);
    let outcome = db
        .put_seat_list_unchecked(
            channel_id,
            &SeatListSubmission {
                body: row.body.clone(),
                signature: row.signature.clone(),
                signer_device_id: signer.device_id.clone(),
                handover: None,
                authority: None,
            },
            true,
            Timestamp::now_utc(),
            // 4.3 step 4d: a list that drops a seat carries a reason
            Some("seat PUT"),
        )
        .await?;
    // `unchanged` = a re-PUT of bytes an earlier (errored-but-committed)
    // attempt already stored: the idempotent success of 4.3 step 4
    Ok(outcome.list.commit_ad_sha256().expect("stored list hash"))
}

/// Insert a Text group document directly. Fixture-only: the real create
/// path (`create_text_mls_group`) only makes a creator-only group at epoch
/// 0, while these tests need rosters, `member_added` entries and pending
/// removals that only a sequence of commits and seat PUTs could otherwise
/// build. `create_mls_group` refuses Text groups (tested below).
async fn insert_raw_group(db: &Database, group: &MlsGroup) {
    match db {
        Database::Reference(reference) => {
            reference
                .mls_groups
                .lock()
                .await
                .insert(group.id.clone(), group.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<MlsGroup>("mls_groups")
                .insert_one(group)
                .await
                .expect("raw group");
        }
    }
}

/// Whether the test runs against MongoDB. Concurrency properties (write
/// conflicts, transaction retries, field-level vs whole-document writes) are
/// only REALLY exercised there: the Reference driver serializes every
/// operation under its mutexes. Tests that depend on this say so, still
/// assert what is meaningful under Reference, and print a note.
fn is_mongo(db: &Database) -> bool {
    match db {
        Database::Reference(_) => false,
        #[cfg(feature = "mongodb")]
        Database::MongoDb(_) => true,
    }
}

fn reference_note(db: &Database, test: &str, what: &str) {
    if !is_mongo(db) {
        eprintln!(
            "NOTE {test}: under TEST_DB=REFERENCE {what} is structural (mutex-serialized, \
             in-place); the race / field-level property is exercised under TEST_DB=MONGODB"
        );
    }
}

/// An Active entitlement for a fixture channel (the real seat PUT claims
/// seats against it)
async fn grant_entitlement(db: &Database, channel_id: &str) {
    db.upsert_channel_entitlement(
        &ChannelEntitlement {
            id: Ulid::new().to_string(),
            channel_id: channel_id.to_string(),
            server_id: "server".to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            slot_cap: 100,
            device_cap: None,
            state: ChannelEntitlementState::Active,
            granted_by: "admin".to_string(),
            created_at: Timestamp::now_utc(),
            server_scope: false,
        },
        Timestamp::now_utc(),
    )
    .await
    .expect("entitlement");
}

/// Store a commit row directly, bypassing every rule (a crashed or foreign
/// writer)
async fn insert_raw_commit(db: &Database, commit: &MlsCommit) {
    match db {
        Database::Reference(reference) => {
            reference
                .mls_commits
                .lock()
                .await
                .insert(commit.id.clone(), commit.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<MlsCommit>("mls_commits")
                .insert_one(commit)
                .await
                .expect("raw commit");
        }
    }
}

async fn seed_text_group(db: &Database, seed: &TextSeed) -> TextFixture {
    let channel_id = ulid(1000 + seed.seed as u32);
    let genesis = seat_list_row(&channel_id, 1, seed.device_cap, &seed.signer, &seed.seats);
    // The one source of truth for the AD hash (shared with the seat PUT)
    let hash = genesis.commit_ad_sha256().expect("genesis hash");
    let an_hour_ago = seconds_from_now(-3600);
    let added_at = seconds_from_now(-seed.added_secs_ago);

    let group = MlsGroup {
        id: group_id(seed.seed),
        channel_id: channel_id.clone(),
        open: true,
        created_by: seed.signer.clone(),
        created_at: seed.created_at,
        current_epoch: 0,
        members: seed.members.clone(),
        closed_at: None,
        superseded_by: None,
        kind: MlsGroupKind::Text,
        generation: Some(0),
        seat_list_ad_sha256: Some(hash.clone()),
        pending_removals: seed
            .pending
            .iter()
            .map(|user| MlsPendingRemoval {
                user_id: ulid(*user),
                created_at: an_hour_ago,
            })
            .collect(),
        member_added: seed
            .members
            .iter()
            .filter(|member| !seed.no_added_entry.contains(member))
            .map(|member| MlsMemberAdded {
                user_id: member.user_id.clone(),
                device_id: member.device_id.clone(),
                epoch: 0,
                at: added_at,
            })
            .collect(),
        pending_device_removals: seed
            .pending_devices
            .iter()
            .map(|device| MlsPendingDeviceRemoval {
                user_id: device.user_id.clone(),
                device_id: device.device_id.clone(),
                created_at: an_hour_ago,
            })
            .collect(),
        signer_lost: seed.signer_lost.then(|| MlsSignerLost {
            user_id: seed.signer.user_id.clone(),
            device_id: seed.signer.device_id.clone(),
            cause: MlsSignerLostCause::DeviceRevoked,
            at: an_hour_ago,
        }),
        rejoin_readd: vec![],
        history_visible_at_create: None,
    };

    insert_raw_group(db, &group).await;
    store_genesis_seat_list(db, &genesis).await;
    grant_entitlement(db, &channel_id).await;
    // Identities are per (user, device), not per group, and one test seeds
    // several fixtures with the same devices: bring the directory to THIS
    // fixture's state (live unless `revoked`) rather than blindly inserting
    for member in &seed.members {
        let exists = db
            .fetch_e2ee_identity(&member.user_id, &member.device_id)
            .await
            .is_ok();
        if seed.revoked.contains(member) {
            if exists {
                db.delete_e2ee_device(&member.user_id, &member.device_id)
                    .await
                    .expect("revoke identity");
            }
        } else if !exists {
            db.insert_e2ee_identity(&identity_row(member))
                .await
                .expect("identity");
        }
    }

    // The stored form (Mongo truncates timestamps to milliseconds)
    let group = db.fetch_mls_group(&group.id).await.expect("seeded group");
    TextFixture {
        channel_id,
        group,
        hash,
    }
}

fn text_commit(
    fixture: &TextFixture,
    epoch: i64,
    committer: &MlsMemberDevice,
    added: Vec<MlsMemberDevice>,
    removed: Vec<MlsMemberDevice>,
    at: Timestamp,
) -> MlsCommit {
    let mut commit = make_commit(
        &fixture.group.id,
        epoch,
        committer,
        added,
        removed,
        &format!("text_commit_{epoch}_{}", committer.device_id),
    );
    commit.created_at = at;
    commit
}

fn rejoin_intent(group: &str, member: &MlsMemberDevice, at: Timestamp) -> MlsJoinIntent {
    MlsJoinIntent {
        id: MlsJoinIntent::composite_id(group, &member.user_id, &member.device_id),
        group_id: group.to_string(),
        user_id: member.user_id.clone(),
        device_id: member.device_id.clone(),
        key_package_ref: "ref0".to_string(),
        signature: format!(
            "sig_{}",
            at.duration_since(Timestamp::UNIX_EPOCH).whole_seconds()
        ),
        created_at: at,
        generation: None,
        issued_at: None,
        protocol: None,
    }
}

fn assert_won(result: revolt_result::Result<MlsCommitOutcome>, what: &str) {
    match result {
        Ok(MlsCommitOutcome::Won) => {}
        other => panic!("{what}: expected Won, got {other:?}"),
    }
}

fn assert_failed_validation(result: revolt_result::Result<MlsCommitOutcome>, what: &str) {
    match result {
        Err(error) => match error.error_type {
            ErrorType::FailedValidation { .. } => {}
            other => panic!("{what}: expected FailedValidation, got {other:?}"),
        },
        Ok(outcome) => panic!("{what}: expected FailedValidation, got {outcome:?}"),
    }
}

/// The error type of a refused commit
fn refusal_type(result: revolt_result::Result<MlsCommitOutcome>, what: &str) -> ErrorType {
    match result {
        Err(error) => error.error_type,
        Ok(outcome) => panic!("{what}: expected a refusal, got {outcome:?}"),
    }
}

fn assert_not_seated(result: revolt_result::Result<MlsCommitOutcome>, what: &str) {
    match result {
        Err(error) => match error.error_type {
            ErrorType::NotSeated => {}
            other => panic!("{what}: expected NotSeated, got {other:?}"),
        },
        Ok(outcome) => panic!("{what}: expected NotSeated, got {outcome:?}"),
    }
}

fn assert_resecuring(result: revolt_result::Result<MlsCommitOutcome>, reason: &str, what: &str) {
    match result {
        Err(error) => match error.error_type {
            ErrorType::ProtectedChannelResecuring { reason: actual } => {
                assert_eq!(actual, reason, "{what}")
            }
            other => panic!("{what}: expected ProtectedChannelResecuring({reason}), got {other:?}"),
        },
        Ok(outcome) => {
            panic!("{what}: expected ProtectedChannelResecuring({reason}), got {outcome:?}")
        }
    }
}

/// A refused Text commit stored nothing and moved nothing
async fn assert_untouched(db: &Database, fixture: &TextFixture, epoch: i64) {
    let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
    assert_eq!(
        group.current_epoch, epoch,
        "a refused commit never advances the epoch"
    );
    assert!(db
        .fetch_mls_commits_from(&fixture.group.id, epoch + 1, 10)
        .await
        .unwrap()
        .is_empty());
}

/// Register the E2EE identity of devices a test ADDS (S2-D17c: the Text
/// commit transaction refuses an added device with no identity)
async fn register_identities(db: &Database, devices: &[&MlsMemberDevice]) {
    for device in devices {
        if db
            .fetch_e2ee_identity(&device.user_id, &device.device_id)
            .await
            .is_err()
        {
            db.insert_e2ee_identity(&identity_row(device))
                .await
                .expect("identity");
        }
    }
}

/// The stored Text-marked commit row at `epoch`
async fn stored_text_commit(db: &Database, group: &str, epoch: i64) -> MlsCommit {
    db.fetch_mls_text_commits_from(group, epoch, 1)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.epoch == epoch)
        .expect("the stored Text commit")
}

/// The stored advisory reasons of a commit row, as (device, reason)
fn reasons_of(row: &MlsCommit) -> Vec<(MlsMemberDevice, MlsRemovalReason)> {
    row.removed_reasons
        .iter()
        .map(|entry| {
            (
                MlsMemberDevice {
                    user_id: entry.user_id.clone(),
                    device_id: entry.device_id.clone(),
                },
                entry.reason,
            )
        })
        .collect()
}

/// A user's seat row in a channel
async fn seat_of(db: &Database, channel_id: &str, user_id: &str) -> ChannelSeat {
    db.fetch_channel_seats(channel_id)
        .await
        .unwrap()
        .into_iter()
        .find(|seat| seat.user_id == user_id)
        .expect("the seat row")
}

/// A Text group document as stored, BSON keys included (Mongo only)
#[cfg(feature = "mongodb")]
async fn raw_document(db: &Database, collection: &str, id: &str) -> Option<bson::Document> {
    match db {
        Database::Reference(_) => None,
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>(collection)
            .find_one(bson::doc! { "_id": id })
            .await
            .expect("raw read"),
    }
}

#[tokio::test]
async fn call_and_text_groups_coexist_per_channel() {
    database_test!(|db| async move {
        // The (channel_id, kind) partial unique index is the arbitration
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let channel = ulid(1001);
        // The newest seat list, which the real Text create reads
        store_genesis_seat_list(&db, &seat_list_row(&channel, 1, 0, &alice, &[ALICE])).await;

        let call = make_group(&group_id(1), &channel, &alice);
        assert!(matches!(
            db.create_mls_group(&call, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));

        let text_group = |seed: u8, generation: u32| {
            let mut group = make_group(&group_id(seed), &channel, &alice);
            group.kind = MlsGroupKind::Text;
            group.generation = Some(generation);
            group
        };

        // The Call create path refuses a Text group outright
        match db.create_mls_group(&text_group(2, 0), None).await {
            Err(error) => assert!(matches!(error.error_type, ErrorType::InvalidOperation)),
            Ok(outcome) => panic!("create_mls_group accepted a Text group: {outcome:?}"),
        }
        assert!(db
            .fetch_open_mls_group_for_channel(&channel, MlsGroupKind::Text)
            .await
            .unwrap()
            .is_none());

        // The real Text create coexists with the channel's open Call group
        let text = text_group(2, 0);
        assert!(matches!(
            db.create_text_mls_group(&text, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));

        // A second creator of each kind conflicts with ITS kind's group
        match db
            .create_text_mls_group(&text_group(3, 0), None)
            .await
            .unwrap()
        {
            MlsGroupCreateOutcome::Conflict { open_group_id, .. } => {
                assert_eq!(open_group_id, text.id)
            }
            _ => panic!("second Text group must conflict"),
        }
        match db
            .create_mls_group(&make_group(&group_id(4), &channel, &alice), None)
            .await
            .unwrap()
        {
            MlsGroupCreateOutcome::Conflict { open_group_id, .. } => {
                assert_eq!(open_group_id, call.id)
            }
            _ => panic!("second Call group must conflict"),
        }

        let open_call = db
            .fetch_open_mls_group_for_channel(&channel, MlsGroupKind::Call)
            .await
            .unwrap()
            .expect("open call group");
        assert_eq!(open_call.id, call.id);
        let open_text = db
            .fetch_open_mls_group_for_channel(&channel, MlsGroupKind::Text)
            .await
            .unwrap()
            .expect("open text group");
        assert_eq!(open_text.id, text.id);

        // Superseding across kinds is refused and closes nothing
        let call_successor = make_group(&group_id(5), &channel, &alice);
        assert!(db
            .create_mls_group(&call_successor, Some(&text.id))
            .await
            .is_err());
        assert!(db.fetch_mls_group(&text.id).await.unwrap().open);

        // A Text successor closes the Text group and leaves the Call group
        // open
        let text_successor = text_group(6, 1);
        assert!(matches!(
            db.create_text_mls_group(&text_successor, Some(&text.id))
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Created
        ));
        assert!(!db.fetch_mls_group(&text.id).await.unwrap().open);
        assert_eq!(
            db.fetch_open_mls_group_for_channel(&channel, MlsGroupKind::Call)
                .await
                .unwrap()
                .expect("call group survives")
                .id,
            call.id
        );
        assert_eq!(
            db.fetch_open_mls_group_for_channel(&channel, MlsGroupKind::Text)
                .await
                .unwrap()
                .expect("text successor")
                .id,
            text_successor.id
        );
    });
}

#[tokio::test]
async fn text_groups_are_never_swept_and_text_commits_age_out() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);

        // An 8-day-old Text group and an 8-day-old Call group
        let mut seed = text_seed(10, &alice, &[alice.clone()], &[ALICE]);
        seed.created_at = seconds_from_now(-8 * 86400);
        let old_text = seed_text_group(&db, &seed).await;

        let mut old_call = make_group(&group_id(11), &ulid(1011), &alice);
        old_call.created_at = seconds_from_now(-8 * 86400);
        db.create_mls_group(&old_call, None).await.unwrap();

        let swept = db
            .sweep_mls_groups(seconds_from_now(-86400), seconds_from_now(-7 * 86400))
            .await
            .unwrap();
        assert_eq!(swept, 1, "only the Call group is swept");
        assert!(db.fetch_mls_group(&old_call.id).await.is_err());
        assert!(db.fetch_mls_group(&old_text.group.id).await.is_ok());

        // Even a CLOSED Text group is never swept. Text groups close only by
        // supersession (close_mls_group refuses them), so supersede it
        let mut successor = make_group(&group_id(14), &old_text.channel_id, &alice);
        successor.kind = MlsGroupKind::Text;
        successor.generation = Some(1);
        assert!(matches!(
            db.create_text_mls_group(&successor, Some(&old_text.group.id))
                .await
                .unwrap(),
            MlsGroupCreateOutcome::Created
        ));
        assert!(!db.fetch_mls_group(&old_text.group.id).await.unwrap().open);
        let swept = db
            .sweep_mls_groups(seconds_from_now(3600), seconds_from_now(-7 * 86400))
            .await
            .unwrap();
        assert_eq!(swept, 0);
        assert!(db.fetch_mls_group(&old_text.group.id).await.is_ok());

        // Retention: a 40-day-old and a 1-day-old Text commit, and a
        // 40-day-old Call commit
        let text = seed_text_group(&db, &text_seed(12, &alice, &[alice.clone()], &[ALICE])).await;
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &text,
                    1,
                    &alice,
                    vec![],
                    vec![],
                    seconds_from_now(-40 * 86400),
                ),
                &text.hash,
                0,
            )
            .await,
            "old text commit",
        );
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(&text, 2, &alice, vec![], vec![], seconds_from_now(-86400)),
                &text.hash,
                0,
            )
            .await,
            "recent text commit",
        );

        let call = make_group(&group_id(13), &ulid(1013), &alice);
        db.create_mls_group(&call, None).await.unwrap();
        let mut old_call_commit = make_commit(&call.id, 1, &alice, vec![], vec![], "old call");
        old_call_commit.created_at = seconds_from_now(-40 * 86400);
        assert!(matches!(
            db.insert_mls_commit(&old_call_commit).await.unwrap(),
            MlsCommitOutcome::Won
        ));

        let pruned = db
            .prune_mls_text_commits(seconds_from_now(-30 * 86400))
            .await
            .unwrap();
        assert_eq!(pruned, 1, "only the old TEXT commit is pruned");

        let kept: Vec<i64> = db
            .fetch_mls_commits_from(&text.group.id, 0, 10)
            .await
            .unwrap()
            .iter()
            .map(|commit| commit.epoch)
            .collect();
        assert_eq!(kept, vec![2]);
        assert_eq!(
            db.fetch_mls_commits_from(&call.id, 0, 10)
                .await
                .unwrap()
                .len(),
            1,
            "Call commits are never pruned by Text retention"
        );
        assert_eq!(
            db.prune_mls_text_commits(seconds_from_now(-30 * 86400))
                .await
                .unwrap(),
            0
        );
    });
}

#[tokio::test]
async fn text_commit_existing_row_returns_lost_before_any_validity_check() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let fixture = seed_text_group(
            &db,
            &text_seed(20, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]),
        )
        .await;

        let bobs = text_commit(&fixture, 1, &bob, vec![], vec![], Timestamp::now_utc());
        assert_won(
            db.insert_mls_text_commit(&bobs, &fixture.hash, 0).await,
            "bob's epoch 1",
        );

        // An identical resubmit is idempotent: it gets its own row back
        match db
            .insert_mls_text_commit(&bobs, &fixture.hash, 0)
            .await
            .unwrap()
        {
            MlsCommitOutcome::Lost { winning } => {
                assert_eq!(winning.commit, bobs.commit);
                assert_eq!(winning.committer, bob);
            }
            _ => panic!("identical resubmit must return the stored row"),
        }

        // The owner unseats bob through the real seat PUT (bob pending),
        // then alice removes bob
        let new_hash = put_next_seat_list(&db, &fixture.channel_id, 2, &alice, &[ALICE]).await;
        assert!(db
            .fetch_mls_group(&fixture.group.id)
            .await
            .unwrap()
            .has_pending_removal(&bob.user_id));
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    2,
                    &alice,
                    vec![],
                    vec![bob.clone()],
                    Timestamp::now_utc(),
                ),
                &new_hash,
                0,
            )
            .await,
            "alice removes pending bob",
        );

        // Bob's resubmit STILL returns his own row: removed, a stale AD and
        // an old epoch would each refuse it, but the existing row comes first
        match db
            .insert_mls_text_commit(&bobs, &fixture.hash, 0)
            .await
            .unwrap()
        {
            MlsCommitOutcome::Lost { winning } => {
                assert_eq!(winning.commit, bobs.commit);
                assert_eq!(winning.committer, bob);
            }
            _ => panic!("resubmit after removal must return the stored row"),
        }

        // A NEW epoch from the removed device is refused as not_member
        assert_resecuring(
            db.insert_mls_text_commit(
                &text_commit(&fixture, 3, &bob, vec![], vec![], Timestamp::now_utc()),
                &new_hash,
                0,
            )
            .await,
            "not_member",
            "removed device commits",
        );
        assert_untouched(&db, &fixture, 2).await;
    });
}

#[tokio::test]
async fn text_commit_with_a_stale_ad_is_refused_and_writes_nothing() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let fixture =
            seed_text_group(&db, &text_seed(21, &alice, &[alice.clone()], &[ALICE, BOB])).await;
        register_identities(&db, &[&bob]).await;

        // The joiner's intent must survive an aborted Add
        db.upsert_mls_join_intent(&rejoin_intent(
            &fixture.group.id,
            &bob,
            Timestamp::now_utc(),
        ))
        .await
        .unwrap();

        // A well-formed hash of some other list
        let stale = "0".repeat(64);
        assert_resecuring(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    1,
                    &alice,
                    vec![bob.clone()],
                    vec![],
                    Timestamp::now_utc(),
                ),
                &stale,
                0,
            )
            .await,
            "stale_seat_list",
            "stale AD",
        );
        assert_untouched(&db, &fixture, 0).await;
        assert_eq!(
            db.fetch_mls_join_intents_for_group(&fixture.group.id)
                .await
                .unwrap()
                .len(),
            1,
            "an aborted commit consumes no intent"
        );

        // The same Add with the current AD wins and consumes the intent
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    1,
                    &alice,
                    vec![bob.clone()],
                    vec![],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "add bob",
        );
        assert!(db
            .fetch_mls_join_intents_for_group(&fixture.group.id)
            .await
            .unwrap()
            .is_empty());

        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert!(group.has_member(&bob.user_id, &bob.device_id));
        let entry = group
            .member_added
            .iter()
            .find(|entry| entry.user_id == bob.user_id && entry.device_id == bob.device_id)
            .expect("member_added entry for the added device");
        assert_eq!(entry.epoch, 1);
    });
}

/// §11 W0-fix3/fix4: the REAL seat PUT (`put_seat_list_unchecked`, one transaction
/// writing the list row, the seat rows, the group's `seat_list_ad_sha256` and
/// its pending removals) racing Text commits that carry the OLD list's AD.
/// MONGODB is where this is a real race (write-conflict detection between
/// two multi-document transactions); under REFERENCE both sides run under
/// the same collection mutexes, so it checks the same invariants against a
/// serialized interleaving.
#[tokio::test]
async fn seat_list_write_racing_text_commits_never_lets_a_stale_ad_win() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        reference_note(
            &db,
            "seat_list_write_racing_text_commits_never_lets_a_stale_ad_win",
            "the commit/PUT interleaving",
        );

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let carol = text_device(CAROL, 1);

        for round in 0..8u8 {
            let fixture = seed_text_group(
                &db,
                &text_seed(
                    40 + round,
                    &alice,
                    &[alice.clone(), bob.clone(), carol.clone()],
                    &[ALICE, BOB, CAROL],
                ),
            )
            .await;

            // Bob keeps committing Updates with the OLD list's AD until the
            // DS refuses it. A DS that ignored the AD would never refuse.
            // No pacing: commits go back to back. The seat PUT claims the
            // group document first (protected-channels `claim_groups_first`);
            // measured in isolation against this exact back-to-back committer
            // its first write conflicted 1 in 40 and the real PUT landed 8 of
            // 8. Under heavy parallel load on the same mongod (the rest of
            // this suite), a PUT can still exhaust its 5 attempts; per design
            // 4.9 the owner then re-PUTs the same bytes, which the writer
            // does (bounded) and reports. Safety is asserted below either way.
            let committer = {
                let db = db.clone();
                let bob = bob.clone();
                let old_hash = fixture.hash.clone();
                let group = fixture.group.id.clone();
                tokio::spawn(async move {
                    let mut epoch = 1;
                    for _ in 0..2_000 {
                        let commit = make_commit(&group, epoch, &bob, vec![], vec![], "update");
                        match db.insert_mls_text_commit(&commit, &old_hash, 0).await {
                            Ok(MlsCommitOutcome::Won) => epoch += 1,
                            Ok(MlsCommitOutcome::Lost { .. }) => panic!("single committer lost"),
                            Err(error) => match error.error_type {
                                ErrorType::ProtectedChannelResecuring { reason }
                                    if reason == "stale_seat_list" =>
                                {
                                    return epoch - 1
                                }
                                other => panic!("unexpected refusal {other:?}"),
                            },
                        }
                        tokio::task::yield_now().await;
                    }
                    panic!("a commit with the old AD was never refused");
                })
            };

            // The owner's real seat PUT (unseating carol) lands once the
            // group reaches a round-dependent epoch, mid-stream
            let writer = {
                let db = db.clone();
                let alice = alice.clone();
                let group = fixture.group.id.clone();
                let channel = fixture.channel_id.clone();
                let target = (round % 4) as i64;
                tokio::spawn(async move {
                    loop {
                        let group_now = db.fetch_mls_group(&group).await.unwrap();
                        if group_now.current_epoch >= target {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                    // A PUT that loses every transaction attempt returns the
                    // database error; the owner re-PUTs the same bytes
                    // (design 4.9). Bounded, and counted.
                    let mut failed_puts = 0u32;
                    loop {
                        match try_put_next_seat_list(&db, &channel, 2, &alice, &[ALICE, BOB]).await
                        {
                            Ok(hash) => break (hash, failed_puts),
                            Err(error)
                                if matches!(error.error_type, ErrorType::DatabaseError { .. })
                                    && failed_puts < 20 =>
                            {
                                failed_puts += 1
                            }
                            Err(error) => panic!("seat PUT: {error:?}"),
                        }
                    }
                })
            };

            let (new_hash, failed_puts) = writer.await.expect("writer");
            let last_won = committer.await.expect("committer");
            if failed_puts > 0 {
                eprintln!("NOTE round {round}: the racing seat PUT exhausted its transaction attempts {failed_puts} time(s) before landing");
            }

            // No commit landed after the committer was refused: every
            // accepted old-AD commit was sequenced BEFORE the PUT
            let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
            assert_eq!(group.current_epoch, last_won, "round {round}");
            assert!(db
                .fetch_mls_commits_from(&fixture.group.id, last_won + 1, 10)
                .await
                .unwrap()
                .is_empty());

            // The PUT's writes were never lost or reverted by a commit
            assert_eq!(
                group.seat_list_ad_sha256.as_deref(),
                Some(new_hash.as_str()),
                "round {round}"
            );
            assert!(group.has_pending_removal(&carol.user_id), "round {round}");

            // ... and the new list's AD is now the binding one
            assert_won(
                db.insert_mls_text_commit(
                    &make_commit(&fixture.group.id, last_won + 1, &bob, vec![], vec![], "new"),
                    &new_hash,
                    0,
                )
                .await,
                "commit embedding the new list",
            );
        }
    });
}

/// Racing Text commits at the SAME epoch: exactly one wins and every other
/// committer gets `Lost` with that winner. Under MONGODB the losers' inserts
/// hit write conflicts (`TransientTransactionError`), so this exercises the
/// whole-transaction retry branch (with backoff), which then returns `Lost`
/// from the existing-row check; the retry counter proves the branch ran.
/// Under REFERENCE the commits are serialized by the mutexes (no retries)
/// and the one-winner property is what is checked.
#[tokio::test]
async fn racing_text_commits_retry_and_lose_cleanly() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        reference_note(
            &db,
            "racing_text_commits_retry_and_lose_cleanly",
            "the retry branch",
        );

        let alice = text_device(ALICE, 1);
        let roster: Vec<MlsMemberDevice> = std::iter::once(alice.clone())
            .chain((1..=7u8).map(|n| text_device(BOB, n)))
            .collect();

        #[cfg(feature = "mongodb")]
        let retries_before =
            super::ops::TEXT_COMMIT_RETRIES.load(std::sync::atomic::Ordering::SeqCst);

        for round in 0..6u8 {
            let fixture =
                seed_text_group(&db, &text_seed(60 + round, &alice, &roster, &[ALICE, BOB])).await;

            let mut handles = Vec::new();
            for committer in roster.clone() {
                let db = db.clone();
                let commit = text_commit(
                    &fixture,
                    1,
                    &committer,
                    vec![],
                    vec![],
                    Timestamp::now_utc(),
                );
                let hash = fixture.hash.clone();
                handles.push(tokio::spawn(async move {
                    db.insert_mls_text_commit(&commit, &hash, 0).await
                }));
            }

            let mut won = 0;
            let mut winners = Vec::new();
            for handle in handles {
                match handle
                    .await
                    .expect("join")
                    .expect("a racing commit must not error")
                {
                    MlsCommitOutcome::Won => won += 1,
                    MlsCommitOutcome::Lost { winning } => winners.push(winning),
                }
            }
            assert_eq!(won, 1, "round {round}: exactly one winner");
            let stored = db
                .fetch_mls_commits_from(&fixture.group.id, 1, 10)
                .await
                .unwrap();
            assert_eq!(stored.len(), 1);
            assert!(winners
                .iter()
                .all(|winning| winning.commit == stored[0].commit
                    && winning.committer == stored[0].committer));
            assert_eq!(
                db.fetch_mls_group(&fixture.group.id)
                    .await
                    .unwrap()
                    .current_epoch,
                1
            );
        }

        #[cfg(feature = "mongodb")]
        if is_mongo(&db) {
            let retries = super::ops::TEXT_COMMIT_RETRIES.load(std::sync::atomic::Ordering::SeqCst)
                - retries_before;
            assert!(
                retries > 0,
                "racing same-epoch Text commits never took the retry branch"
            );
        }
    });
}

/// N1 (re-audit): a forced seat release (kick, ban, leave) racing a Text Add
/// of that user's device must never end with the user a member while their
/// seat is released and no pending removal exists. The release leaves the
/// user ON the signed list and, for a not-yet-member, writes no document the
/// Add writes except the seat row, so the Add's in-transaction seat check
/// is what closes it.
///
/// Even rounds: the release lands strictly BEFORE the Add, the exact hole
/// (must be `NotSeated`). Odd rounds: the two run concurrently; either order
/// is fine, but an Add that wins must leave a pending removal behind it.
/// The concurrent rounds are a real race only under MONGODB (write conflict
/// on the seat row); under REFERENCE the mutexes serialize them.
#[tokio::test]
async fn seat_release_racing_a_text_add_never_admits_a_released_user() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        reference_note(
            &db,
            "seat_release_racing_a_text_add_never_admits_a_released_user",
            "the concurrent release/Add interleaving",
        );

        let alice = text_device(ALICE, 1);
        let carol = text_device(CAROL, 1);
        register_identities(&db, &[&carol]).await;
        let mut won_rounds = 0;
        let mut refused_rounds = 0;

        for round in 0..24u8 {
            let fixture = seed_text_group(
                &db,
                &text_seed(120 + round, &alice, &[alice.clone()], &[ALICE, CAROL]),
            )
            .await;
            let add = text_commit(
                &fixture,
                1,
                &alice,
                vec![carol.clone()],
                vec![],
                Timestamp::now_utc(),
            );

            let outcome = if round % 2 == 0 {
                db.release_channel_seats_for_user(&carol.user_id, None, Timestamp::now_utc())
                    .await
                    .expect("release");
                db.insert_mls_text_commit(&add, &fixture.hash, 0).await
            } else {
                let adder = {
                    let db = db.clone();
                    let hash = fixture.hash.clone();
                    tokio::spawn(async move { db.insert_mls_text_commit(&add, &hash, 0).await })
                };
                let releaser = {
                    let db = db.clone();
                    let user = carol.user_id.clone();
                    tokio::spawn(async move {
                        db.release_channel_seats_for_user(&user, None, Timestamp::now_utc())
                            .await
                    })
                };
                releaser.await.expect("join").expect("release");
                adder.await.expect("join")
            };

            let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
            let seat = db
                .fetch_channel_seats(&fixture.channel_id)
                .await
                .unwrap()
                .into_iter()
                .find(|seat| seat.user_id == carol.user_id)
                .expect("carol's seat row");
            assert!(seat.released_at.is_some(), "round {round}: release ran");

            match outcome {
                Ok(MlsCommitOutcome::Won) => {
                    won_rounds += 1;
                    assert!(round % 2 == 1, "round {round}: Add after the release WON");
                    assert!(group.has_member(&carol.user_id, &carol.device_id));
                }
                Err(error) if matches!(error.error_type, ErrorType::NotSeated) => {
                    refused_rounds += 1;
                    assert!(!group.has_member(&carol.user_id, &carol.device_id));
                }
                other => panic!("round {round}: unexpected outcome {other:?}"),
            }

            // The invariant: a released user is never a member without a
            // pending removal that makes the group evict them
            assert!(
                group.member_devices_of(&carol.user_id).next().is_none()
                    || group.has_pending_removal(&carol.user_id),
                "round {round}: carol is a member, seat released, no pending removal"
            );
        }

        eprintln!("seat release vs Add: {won_rounds} Add-first, {refused_rounds} refused");
    });
}

/// Close paths touch Call groups only (design §2.5): `close_mls_group`
/// keeps its Call semantics and REFUSES a Text group (`InvalidOperation`),
/// leaving it open, on both drivers.
#[tokio::test]
async fn close_mls_group_refuses_text_groups_and_keeps_call_semantics() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);

        // Call: unchanged (true, then idempotent false; unknown = NotFound)
        let call = make_group(&group_id(110), &ulid(1110), &alice);
        db.create_mls_group(&call, None).await.unwrap();
        assert!(db.close_mls_group(&call.id).await.unwrap());
        assert!(!db.close_mls_group(&call.id).await.unwrap());
        let closed = db.fetch_mls_group(&call.id).await.unwrap();
        assert!(!closed.open);
        assert!(closed.closed_at.is_some());
        match db.close_mls_group(&group_id(119)).await {
            Err(error) => assert!(matches!(error.error_type, ErrorType::NotFound)),
            Ok(result) => panic!("closing an unknown group returned {result}"),
        }

        // Text: refused loudly and left exactly as it was
        let fixture =
            seed_text_group(&db, &text_seed(111, &alice, &[alice.clone()], &[ALICE])).await;
        match db.close_mls_group(&fixture.group.id).await {
            Err(error) => assert!(matches!(error.error_type, ErrorType::InvalidOperation)),
            Ok(result) => panic!("close_mls_group touched a Text group (returned {result})"),
        }
        assert_eq!(
            db.fetch_mls_group(&fixture.group.id).await.unwrap(),
            fixture.group
        );
        assert_eq!(
            db.fetch_open_mls_group_for_channel(&fixture.channel_id, MlsGroupKind::Text)
                .await
                .unwrap()
                .expect("still open")
                .id,
            fixture.group.id
        );
    });
}

#[tokio::test]
async fn text_remove_rule_accepts_each_permitted_case() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let carol = text_device(CAROL, 1);
        let dave = text_device(DAVE, 1);
        let eve = text_device(EVE, 1);
        let roster = vec![
            alice.clone(),
            bob.clone(),
            bob2.clone(),
            carol.clone(),
            dave.clone(),
            eve.clone(),
        ];
        // EVE holds a leaf but is OFF the newest list
        let seats = [ALICE, BOB, CAROL, DAVE];
        let remove = |fixture: &TextFixture, by: &MlsMemberDevice, target: &MlsMemberDevice| {
            text_commit(
                fixture,
                1,
                by,
                vec![],
                vec![target.clone()],
                Timestamp::now_utc(),
            )
        };

        // Rule 2: a device of the committer's own user
        let fixture = seed_text_group(&db, &text_seed(50, &alice, &roster, &seats)).await;
        assert_won(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &bob2), &fixture.hash, 0)
                .await,
            "own-user device",
        );
        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert!(!group.has_member(&bob2.user_id, &bob2.device_id));
        assert!(!group
            .member_added
            .iter()
            .any(|entry| entry.user_id == bob2.user_id && entry.device_id == bob2.device_id));

        // Rule 3: a pending user, still on the list, by a NON-owner member
        let mut seed = text_seed(51, &alice, &roster, &seats);
        seed.pending = vec![CAROL];
        let fixture = seed_text_group(&db, &seed).await;
        assert_won(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &carol), &fixture.hash, 0)
                .await,
            "pending user",
        );
        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert!(
            group.pending_removals.is_empty(),
            "the pending entry clears once the user has no device left"
        );

        // Rule 4: a revoked device (no identity row)
        let mut seed = text_seed(52, &alice, &roster, &seats);
        seed.revoked = vec![dave.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        assert_won(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &dave), &fixture.hash, 0)
                .await,
            "revoked device",
        );

        // Rule 5: an off-list user, by the current list signer's device
        let fixture = seed_text_group(&db, &text_seed(53, &alice, &roster, &seats)).await;
        assert_won(
            db.insert_mls_text_commit(&remove(&fixture, &alice, &eve), &fixture.hash, 0)
                .await,
            "owner removes an off-list user",
        );

        // Rule 6 for an ordinary member: a fresh rejoin intent from it
        let fixture = seed_text_group(&db, &text_seed(54, &alice, &roster, &seats)).await;
        let intent = rejoin_intent(&fixture.group.id, &carol, seconds_from_now(-5));
        db.upsert_mls_join_intent(&intent).await.unwrap();
        assert_won(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &carol), &fixture.hash, 0)
                .await,
            "rejoin intent for an ordinary member",
        );
        let stored = db
            .fetch_mls_commits_from(&fixture.group.id, 1, 1)
            .await
            .unwrap();
        assert_eq!(stored[0].rejoin_intents.len(), 1);
        assert_eq!(stored[0].rejoin_intents[0].id, intent.id);
    });
}

#[tokio::test]
async fn text_remove_rule_refuses_everything_else() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let alice2 = text_device(ALICE, 2);
        let bob = text_device(BOB, 1);
        let carol = text_device(CAROL, 1);
        let dave = text_device(DAVE, 1);
        let eve = text_device(EVE, 1);
        let roster = vec![
            alice.clone(),
            alice2.clone(),
            bob.clone(),
            carol.clone(),
            dave.clone(),
            eve.clone(),
        ];
        let seats = [ALICE, BOB, CAROL, DAVE];
        let remove = |fixture: &TextFixture, by: &MlsMemberDevice, target: &MlsMemberDevice| {
            text_commit(
                fixture,
                1,
                by,
                vec![],
                vec![target.clone()],
                Timestamp::now_utc(),
            )
        };

        let fixture = seed_text_group(&db, &text_seed(60, &alice, &roster, &seats)).await;

        // Off-list, not pending, live identity, by a NON-owner: refused
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &eve), &fixture.hash, 0)
                .await,
            "non-owner removes an off-list user",
        );
        // On the list, not pending, live identity: refused
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &carol), &fixture.hash, 0)
                .await,
            "plain member",
        );
        // A device never removes itself
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &bob), &fixture.hash, 0)
                .await,
            "self-removal",
        );
        // A non-member
        assert_failed_validation(
            db.insert_mls_text_commit(
                &remove(&fixture, &bob, &text_device(BOB, 9)),
                &fixture.hash,
                0,
            )
            .await,
            "non-member",
        );
        // The signer's device by another device of the owner user
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &alice2, &alice), &fixture.hash, 0)
                .await,
            "signer device by own user",
        );
        assert_untouched(&db, &fixture, 0).await;

        // The signer's device while the owner is pending
        let mut seed = text_seed(61, &alice, &roster, &seats);
        seed.pending = vec![ALICE];
        let fixture = seed_text_group(&db, &seed).await;
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &alice), &fixture.hash, 0)
                .await,
            "signer device while pending",
        );

        // The signer's device while revoked
        let mut seed = text_seed(62, &alice, &roster, &seats);
        seed.revoked = vec![alice.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &alice), &fixture.hash, 0)
                .await,
            "signer device while revoked",
        );

        // Revoked case: the identity RE-EXISTS at transaction time
        let mut seed = text_seed(63, &alice, &roster, &seats);
        seed.revoked = vec![dave.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        db.insert_e2ee_identity(&identity_row(&dave)).await.unwrap();
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(&fixture, &bob, &dave), &fixture.hash, 0)
                .await,
            "re-registered identity",
        );
        assert_untouched(&db, &fixture, 0).await;
    });
}

#[tokio::test]
async fn rejoin_remove_of_the_signer_device_is_one_shot_per_add() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        // Added three days ago, so an intent older than the Text window is
        // still newer than the Add: refused by the window alone
        let mut seed = text_seed(70, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]);
        seed.added_secs_ago = 3 * 86400;
        let fixture = seed_text_group(&db, &seed).await;
        let group = fixture.group.id.clone();
        let remove_alice = |epoch: i64, at: Timestamp| {
            text_commit(&fixture, epoch, &bob, vec![], vec![alice.clone()], at)
        };
        let readd_alice = |epoch: i64, at: Timestamp| {
            text_commit(&fixture, epoch, &bob, vec![alice.clone()], vec![], at)
        };

        // No intent: refused
        assert_failed_validation(
            db.insert_mls_text_commit(&remove_alice(1, Timestamp::now_utc()), &fixture.hash, 0)
                .await,
            "no intent",
        );

        // A stale intent: refused. S2 (S2-D28) replaced the 30 s Text
        // window with `text_rejoin_window_secs` (24 h by default), so a
        // 60 s-old intent is now outstanding (tested in
        // `text_rule_6_uses_the_configured_text_window`); this one is a
        // minute past the 24 h window
        db.upsert_mls_join_intent(&rejoin_intent(
            &group,
            &alice,
            seconds_from_now(-(TEXT_REJOIN_OUTSTANDING_WINDOW_SECONDS + 60)),
        ))
        .await
        .unwrap();
        assert_failed_validation(
            db.insert_mls_text_commit(&remove_alice(1, Timestamp::now_utc()), &fixture.hash, 0)
                .await,
            "stale intent",
        );

        // A fresh intent: accepted, copied into the row, consumed
        let intent = rejoin_intent(&group, &alice, seconds_from_now(-5));
        db.upsert_mls_join_intent(&intent).await.unwrap();
        assert_won(
            db.insert_mls_text_commit(&remove_alice(1, Timestamp::now_utc()), &fixture.hash, 0)
                .await,
            "fresh rejoin intent",
        );
        let row = db.fetch_mls_commits_from(&group, 1, 1).await.unwrap();
        assert_eq!(row[0].rejoin_intents.len(), 1);
        assert_eq!(row[0].rejoin_intents[0].id, intent.id);
        assert_eq!(row[0].rejoin_intents[0].signature, intent.signature);
        assert!(db
            .fetch_mls_join_intents_for_group(&group)
            .await
            .unwrap()
            .is_empty());

        // Re-Add one second from now
        assert_won(
            db.insert_mls_text_commit(&readd_alice(2, seconds_from_now(1)), &fixture.hash, 0)
                .await,
            "re-add",
        );

        // The consumed intent cannot evict again
        assert_failed_validation(
            db.insert_mls_text_commit(&remove_alice(3, seconds_from_now(3)), &fixture.hash, 0)
                .await,
            "consumed intent",
        );

        // An intent created BEFORE the re-Add cannot evict either
        db.upsert_mls_join_intent(&rejoin_intent(&group, &alice, seconds_from_now(-1)))
            .await
            .unwrap();
        assert_failed_validation(
            db.insert_mls_text_commit(&remove_alice(3, seconds_from_now(3)), &fixture.hash, 0)
                .await,
            "intent older than member_added.at",
        );

        // A fresh post-re-Add intent evicts exactly once
        db.upsert_mls_join_intent(&rejoin_intent(&group, &alice, seconds_from_now(2)))
            .await
            .unwrap();
        assert_won(
            db.insert_mls_text_commit(&remove_alice(3, seconds_from_now(3)), &fixture.hash, 0)
                .await,
            "fresh post-re-add intent",
        );
        assert_won(
            db.insert_mls_text_commit(&readd_alice(4, seconds_from_now(4)), &fixture.hash, 0)
                .await,
            "second re-add",
        );
        assert_failed_validation(
            db.insert_mls_text_commit(&remove_alice(5, seconds_from_now(5)), &fixture.hash, 0)
                .await,
            "the same intent twice",
        );

        // A current member with NO member_added entry is never evicted by
        // rule 6
        let mut seed = text_seed(71, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]);
        seed.no_added_entry = vec![alice.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        db.upsert_mls_join_intent(&rejoin_intent(
            &fixture.group.id,
            &alice,
            seconds_from_now(-5),
        ))
        .await
        .unwrap();
        assert_failed_validation(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    1,
                    &bob,
                    vec![],
                    vec![alice.clone()],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "missing member_added entry",
        );
    });
}

#[tokio::test]
async fn text_add_rules_refuse_readd_members_unseated_and_pending() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let carol = text_device(CAROL, 1);
        register_identities(&db, &[&bob2]).await;
        let commit = |fixture: &TextFixture,
                      epoch: i64,
                      by: &MlsMemberDevice,
                      added: &[&MlsMemberDevice],
                      removed: &[&MlsMemberDevice]| {
            text_commit(
                fixture,
                epoch,
                by,
                added.iter().map(|device| (*device).clone()).collect(),
                removed.iter().map(|device| (*device).clone()).collect(),
                Timestamp::now_utc(),
            )
        };

        let fixture = seed_text_group(
            &db,
            &text_seed(80, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]),
        )
        .await;

        // Same-commit Remove + re-Add of one device
        assert_failed_validation(
            db.insert_mls_text_commit(
                &commit(&fixture, 1, &alice, &[&bob], &[&bob]),
                &fixture.hash,
                0,
            )
            .await,
            "remove and re-add in one commit",
        );
        // Adding a current member
        assert_failed_validation(
            db.insert_mls_text_commit(&commit(&fixture, 1, &alice, &[&bob], &[]), &fixture.hash, 0)
                .await,
            "add a current member",
        );
        // Adding an unseated user (no active seat row, off the list)
        assert_not_seated(
            db.insert_mls_text_commit(
                &commit(&fixture, 1, &alice, &[&carol], &[]),
                &fixture.hash,
                0,
            )
            .await,
            "add an unseated user",
        );
        assert_untouched(&db, &fixture, 0).await;

        // Adds are refused while a removal is pending; removals still run
        let mut seed = text_seed(
            81,
            &alice,
            &[alice.clone(), bob.clone(), carol.clone()],
            &[ALICE, BOB, CAROL],
        );
        seed.pending = vec![CAROL];
        let fixture = seed_text_group(&db, &seed).await;
        assert_resecuring(
            db.insert_mls_text_commit(
                &commit(&fixture, 1, &alice, &[&bob2], &[]),
                &fixture.hash,
                0,
            )
            .await,
            "pending_removal",
            "add while pending",
        );
        assert_won(
            db.insert_mls_text_commit(&commit(&fixture, 1, &bob, &[], &[&carol]), &fixture.hash, 0)
                .await,
            "remove the pending user",
        );
        assert_won(
            db.insert_mls_text_commit(
                &commit(&fixture, 2, &alice, &[&bob2], &[]),
                &fixture.hash,
                0,
            )
            .await,
            "add once nothing is pending",
        );
    });
}

#[test]
fn text_enforced_device_cap_is_the_min_with_zero_as_unlimited() {
    assert_eq!(mls_text_enforced_device_cap(0, 0), 0);
    assert_eq!(mls_text_enforced_device_cap(0, 5), 5);
    assert_eq!(mls_text_enforced_device_cap(5, 0), 5);
    assert_eq!(mls_text_enforced_device_cap(2, 3), 2);
    assert_eq!(mls_text_enforced_device_cap(3, 2), 2);
}

#[tokio::test]
async fn text_device_cap_is_enforced_inside_the_commit() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = |n: u8| text_device(BOB, n);
        register_identities(&db, &[&bob(2), &bob(3)]).await;
        let add_bob = |fixture: &TextFixture, epoch: i64, n: u8| {
            text_commit(
                fixture,
                epoch,
                &alice,
                vec![bob(n)],
                vec![],
                Timestamp::now_utc(),
            )
        };

        // Signed 2, entitlement unlimited: the signed cap binds
        let mut seed = text_seed(90, &alice, &[alice.clone(), bob(1)], &[ALICE, BOB]);
        seed.device_cap = 2;
        let fixture = seed_text_group(&db, &seed).await;
        assert_won(
            db.insert_mls_text_commit(&add_bob(&fixture, 1, 2), &fixture.hash, 0)
                .await,
            "second device within the signed cap",
        );
        // A5: the route's own typed errors, not FailedValidation
        let refused = refusal_type(
            db.insert_mls_text_commit(&add_bob(&fixture, 2, 3), &fixture.hash, 0)
                .await,
            "third device over the signed cap",
        );
        assert!(
            matches!(refused, ErrorType::DeviceCapReached { max: 2 }),
            "third device over the signed cap: {refused:?}"
        );

        // Signed 3, entitlement 1: the entitlement binds
        let mut seed = text_seed(91, &alice, &[alice.clone(), bob(1)], &[ALICE, BOB]);
        seed.device_cap = 3;
        let fixture = seed_text_group(&db, &seed).await;
        let refused = refusal_type(
            db.insert_mls_text_commit(&add_bob(&fixture, 1, 2), &fixture.hash, 1)
                .await,
            "over the entitlement cap",
        );
        assert!(
            matches!(refused, ErrorType::DeviceCapReached { max: 1 }),
            "over the entitlement cap: {refused:?}"
        );

        // Both unlimited: bounded only by the leaf cap
        let fixture = seed_text_group(
            &db,
            &text_seed(92, &alice, &[alice.clone(), bob(1)], &[ALICE, BOB]),
        )
        .await;
        assert_won(
            db.insert_mls_text_commit(&add_bob(&fixture, 1, 2), &fixture.hash, 0)
                .await,
            "unlimited 2",
        );
        assert_won(
            db.insert_mls_text_commit(&add_bob(&fixture, 2, 3), &fixture.hash, 0)
                .await,
            "unlimited 3",
        );

        // The 100-leaf ceiling counts every device
        let mut roster: Vec<MlsMemberDevice> = (1..=99u8).map(|n| text_device(ALICE, n)).collect();
        roster.push(bob(1));
        let fixture = seed_text_group(&db, &text_seed(93, &alice, &roster, &[ALICE, BOB])).await;
        let refused = refusal_type(
            db.insert_mls_text_commit(&add_bob(&fixture, 1, 2), &fixture.hash, 0)
                .await,
            "101st leaf",
        );
        assert!(
            matches!(refused, ErrorType::MlsCallFull { max: 100 }),
            "101st leaf: {refused:?}"
        );
    });
}

#[tokio::test]
async fn call_path_preserves_text_fields_and_never_touches_text_groups() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        // The byte-identical field check guards against a whole-document
        // `replace_one`, which only the Mongo driver could do; the Text
        // refusal and the no-repair checks below are meaningful on both
        reference_note(
            &db,
            "call_path_preserves_text_fields_and_never_touches_text_groups",
            "field preservation",
        );

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);

        // A Call group document carrying every new field
        let mut call = make_group(&group_id(100), &ulid(1100), &alice);
        call.generation = Some(7);
        call.seat_list_ad_sha256 = Some("ab".repeat(32));
        call.pending_removals = vec![MlsPendingRemoval {
            user_id: ulid(CAROL),
            created_at: seconds_from_now(-60),
        }];
        call.member_added = vec![MlsMemberAdded {
            user_id: alice.user_id.clone(),
            device_id: alice.device_id.clone(),
            epoch: 0,
            at: seconds_from_now(-60),
        }];
        // ... and every S2 field
        call.pending_device_removals = vec![MlsPendingDeviceRemoval {
            user_id: ulid(DAVE),
            device_id: "d".repeat(32),
            created_at: seconds_from_now(-60),
        }];
        call.signer_lost = Some(MlsSignerLost {
            user_id: ulid(EVE),
            device_id: "e".repeat(32),
            cause: MlsSignerLostCause::DeviceRevoked,
            at: seconds_from_now(-60),
        });
        call.rejoin_readd = vec![MlsRejoinReadd {
            user_id: ulid(CAROL),
            device_id: "c".repeat(32),
            at: seconds_from_now(-60),
            protocol: Some(2),
        }];
        db.create_mls_group(&call, None).await.unwrap();
        let before = db.fetch_mls_group(&call.id).await.unwrap();
        #[cfg(feature = "mongodb")]
        let raw_before = raw_document(&db, "mls_groups", &call.id).await;

        let call_commit = make_commit(&call.id, 1, &alice, vec![bob.clone()], vec![], "add");
        assert!(matches!(
            db.insert_mls_commit(&call_commit).await.unwrap(),
            MlsCommitOutcome::Won
        ));

        // Only current_epoch and members changed; every other field is
        // byte-identical (no replace_one of a clone on either kind)
        let after = db.fetch_mls_group(&call.id).await.unwrap();
        assert_eq!(after.current_epoch, 1);
        assert!(after.has_member(&bob.user_id, &bob.device_id));
        let mut expected = before.clone();
        expected.current_epoch = after.current_epoch;
        expected.members = after.members.clone();
        assert_eq!(after, expected);

        // S2 (§2.5 "S2 additions"): the stored Call row is exactly the
        // submitted one, with no Text-only field (no `welcome`, no
        // declarations), and on Mongo the group document keeps exactly its
        // keys, each byte-identical except `current_epoch` and `members`
        let stored_call = db.fetch_mls_commits_from(&call.id, 1, 1).await.unwrap();
        assert_eq!(stored_call.len(), 1);
        assert_eq!(stored_call[0].welcome, None);
        assert!(stored_call[0].removed_reasons.is_empty());
        assert!(stored_call[0].rejoin_intents.is_empty());
        #[cfg(feature = "mongodb")]
        if let Some(raw_commit) =
            raw_document(&db, "mls_commits", &MlsCommit::composite_id(&call.id, 1)).await
        {
            assert_eq!(
                raw_commit.keys().collect::<Vec<_>>(),
                [
                    "_id",
                    "group_id",
                    "epoch",
                    "committer",
                    "commit",
                    "size",
                    "added",
                    "removed",
                    "created_at"
                ],
                "a Call commit row carries no Text-only key"
            );
            let mut raw_after = raw_document(&db, "mls_groups", &call.id)
                .await
                .expect("raw group");
            let mut raw_before = raw_before.expect("raw group");
            for changed in ["current_epoch", "members"] {
                raw_after.remove(changed);
                raw_before.remove(changed);
            }
            assert_eq!(
                raw_after, raw_before,
                "the Call commit rewrote another field"
            );
        }

        // The Call path refuses a Text group outright
        let fixture = seed_text_group(
            &db,
            &text_seed(101, &alice, &[alice.clone()], &[ALICE, BOB]),
        )
        .await;
        let add_bob = text_commit(
            &fixture,
            1,
            &alice,
            vec![bob.clone()],
            vec![],
            Timestamp::now_utc(),
        );
        match db.insert_mls_commit(&add_bob).await {
            Err(error) => assert!(matches!(error.error_type, ErrorType::InvalidOperation)),
            Ok(outcome) => panic!("Call path accepted a Text commit: {outcome:?}"),
        }
        assert_untouched(&db, &fixture, 0).await;

        // A stored-but-unapplied row on a Text group is NEVER absorbed by
        // the Call repair loop (it would skip every Text rule)
        insert_raw_commit(&db, &add_bob).await;
        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert_eq!(group.current_epoch, 0);
        assert!(!group.has_member(&bob.user_id, &bob.device_id));
        assert_eq!(group, fixture.group);
    });
}

/// R22 (W2 audit A1): a Call-shaped row at a Text group's `{group}:{epoch}`
/// id (a Call-plane stray left by a squat at the derived id, written by the
/// non-transactional Call insert) never answers the Text existing-row check
/// and is never served by the Text fetch; the first Text commit at that
/// epoch WINS and replaces it, at the first epoch and at a later one. A
/// genuine Text row still answers `Lost` (N3), and a refused Text commit
/// leaves the stray where it was.
#[tokio::test]
async fn a_call_shaped_stray_never_wins_a_text_epoch() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let squatter = text_device(EVE, 9);
        let fixture = seed_text_group(
            &db,
            &text_seed(110, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]),
        )
        .await;
        let group = &fixture.group.id;
        let stray = |epoch: i64| make_commit(group, epoch, &squatter, vec![], vec![], "stray");
        let epochs = |rows: Vec<MlsCommit>| -> Vec<(i64, String)> {
            rows.into_iter()
                .map(|row| (row.epoch, row.commit))
                .collect()
        };

        // The stray at epoch 1, after the Text create: never served
        insert_raw_commit(&db, &stray(1)).await;
        assert!(db
            .fetch_mls_text_commits_from(group, 0, 10)
            .await
            .unwrap()
            .is_empty());

        // The first Text commit at epoch 1 wins (not `Lost { stray }`)
        let alices = text_commit(&fixture, 1, &alice, vec![], vec![], Timestamp::now_utc());
        assert_won(
            db.insert_mls_text_commit(&alices, &fixture.hash, 0).await,
            "the first Text commit over a stray",
        );
        assert_eq!(
            epochs(db.fetch_mls_text_commits_from(group, 0, 10).await.unwrap()),
            vec![(1, alices.commit.clone())]
        );
        // The stray is gone: the one row at the id is the Text row
        assert_eq!(
            epochs(db.fetch_mls_commits_from(group, 0, 10).await.unwrap()),
            vec![(1, alices.commit.clone())]
        );

        // N3: the genuine Text row answers an identical resubmit
        match db
            .insert_mls_text_commit(&alices, &fixture.hash, 0)
            .await
            .unwrap()
        {
            MlsCommitOutcome::Lost { winning } => {
                assert_eq!(winning.commit, alices.commit);
                assert_eq!(winning.committer, alice);
            }
            other => panic!("identical resubmit must return the Text row: {other:?}"),
        }

        // A later epoch: a stray at 2 is not served, a refused commit at 2
        // leaves it in place, and the first valid one wins over it
        insert_raw_commit(&db, &stray(2)).await;
        assert_eq!(
            epochs(db.fetch_mls_text_commits_from(group, 0, 10).await.unwrap()),
            vec![(1, alices.commit.clone())]
        );
        assert_resecuring(
            db.insert_mls_text_commit(
                &text_commit(&fixture, 2, &bob, vec![], vec![], Timestamp::now_utc()),
                &"00".repeat(32),
                0,
            )
            .await,
            "stale_seat_list",
            "a refused commit over a stray",
        );
        assert_eq!(
            epochs(db.fetch_mls_commits_from(group, 2, 10).await.unwrap()),
            vec![(2, "stray".to_string())],
            "a refused commit removes nothing"
        );
        let bobs = text_commit(&fixture, 2, &bob, vec![], vec![], Timestamp::now_utc());
        assert_won(
            db.insert_mls_text_commit(&bobs, &fixture.hash, 0).await,
            "a later Text commit over a stray",
        );
        assert_eq!(
            epochs(db.fetch_mls_text_commits_from(group, 0, 10).await.unwrap()),
            vec![(1, alices.commit.clone()), (2, bobs.commit.clone())]
        );
        assert_eq!(
            epochs(db.fetch_mls_commits_from(group, 0, 10).await.unwrap()),
            vec![(1, alices.commit.clone()), (2, bobs.commit.clone())]
        );
        match db
            .insert_mls_text_commit(&bobs, &fixture.hash, 0)
            .await
            .unwrap()
        {
            MlsCommitOutcome::Lost { winning } => assert_eq!(winning.commit, bobs.commit),
            other => panic!("identical resubmit must return the Text row: {other:?}"),
        }
        assert_eq!(db.fetch_mls_group(group).await.unwrap().current_epoch, 2);
    });
}

/// W2 audit A3: a Call create never overwrites a stored group, whatever
/// its kind, channel or state; both drivers answer `InvalidOperation`
/// (Mongo's `_id` insert fails and no open group of the kind is on the
/// channel). The Text group at the id is intact afterwards.
#[tokio::test]
async fn a_call_create_never_overwrites_an_existing_group_id() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let text_channel = ulid(1120);
        store_genesis_seat_list(&db, &seat_list_row(&text_channel, 1, 0, &alice, &[ALICE])).await;
        let mut text = make_group(&group_id(120), &text_channel, &alice);
        text.kind = MlsGroupKind::Text;
        text.generation = Some(0);
        assert!(matches!(
            db.create_text_mls_group(&text, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));
        let before = db.fetch_mls_group(&text.id).await.unwrap();
        assert!(before.is_text() && before.open);

        fn refused(result: revolt_result::Result<MlsGroupCreateOutcome>, case: &str) {
            match result {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::InvalidOperation),
                    "{case}: {error:?}"
                ),
                Ok(outcome) => panic!("{case}: a Call create over a stored id: {outcome:?}"),
            }
        }

        // At the Text id, on another channel and on the Text group's own
        // channel (neither has an open Call group)
        for channel in [ulid(1121), text_channel.clone()] {
            refused(
                db.create_mls_group(&make_group(&text.id, &channel, &alice), None)
                    .await,
                &format!("Call create at the Text id on {channel}"),
            );
        }

        // As the successor of a channel's open Call group
        let call_channel = ulid(1122);
        let call = make_group(&group_id(121), &call_channel, &alice);
        assert!(matches!(
            db.create_mls_group(&call, None).await.unwrap(),
            MlsGroupCreateOutcome::Created
        ));
        refused(
            db.create_mls_group(&make_group(&text.id, &call_channel, &alice), Some(&call.id))
                .await,
            "Call successor at the Text id",
        );

        assert_eq!(db.fetch_mls_group(&text.id).await.unwrap(), before);
        assert_eq!(
            db.fetch_open_mls_group_for_channel(&text_channel, MlsGroupKind::Text)
                .await
                .unwrap()
                .expect("the Text group is still the channel's open group"),
            before
        );

        // A closed Call group's id is not reusable either
        let closed_channel = ulid(1123);
        let closed = make_group(&group_id(122), &closed_channel, &alice);
        db.create_mls_group(&closed, None).await.unwrap();
        assert!(db.close_mls_group(&closed.id).await.unwrap());
        let stored = db.fetch_mls_group(&closed.id).await.unwrap();
        refused(
            db.create_mls_group(&make_group(&closed.id, &closed_channel, &alice), None)
                .await,
            "Call create at a closed Call group's id",
        );
        assert_eq!(db.fetch_mls_group(&closed.id).await.unwrap(), stored);
    });
}

// ---------------------------------------------------------------------------
// S2 Delivery Service rules in the Text commit transaction (design §2.5 "S2
// additions" and "Clearing", §6.1 "S2 additions to the Delivery Service
// rules"). Every test runs under both drivers.
// ---------------------------------------------------------------------------

/// Rule 3a (S2-D17a): ANY committer may remove a device listed in
/// `pending_device_removals`, labelled `pending_device`; never the current
/// list signer's device (rule 1), even if it were listed; a device of the
/// same user that is not listed stays protected
#[tokio::test]
async fn text_rule_3a_lets_any_committer_remove_a_pending_device() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let carol = text_device(CAROL, 1);
        let carol2 = text_device(CAROL, 2);
        let mut seed = text_seed(
            130,
            &alice,
            &[alice.clone(), bob.clone(), carol.clone(), carol2.clone()],
            &[ALICE, BOB, CAROL],
        );
        // The signer's device is listed only to prove rule 1 still wins
        // (a release primitive never queues it, S2-D15)
        seed.pending_devices = vec![carol2.clone(), alice.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        let remove = |epoch: i64, by: &MlsMemberDevice, target: &MlsMemberDevice| {
            text_commit(
                &fixture,
                epoch,
                by,
                vec![],
                vec![target.clone()],
                Timestamp::now_utc(),
            )
        };

        // Bob is not carol's user, not the signer, and carol is seated with
        // a live identity: only rule 3a admits this
        assert_won(
            db.insert_mls_text_commit(&remove(1, &bob, &carol2), &fixture.hash, 0)
                .await,
            "rule 3a by an unrelated member",
        );
        let row = stored_text_commit(&db, &fixture.group.id, 1).await;
        assert_eq!(
            reasons_of(&row),
            vec![(carol2.clone(), MlsRemovalReason::PendingDevice)]
        );
        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert!(!group.has_member(&carol2.user_id, &carol2.device_id));
        assert_eq!(
            group
                .pending_device_removals
                .iter()
                .map(|pending| (pending.user_id.clone(), pending.device_id.clone()))
                .collect::<Vec<_>>(),
            vec![(alice.user_id.clone(), alice.device_id.clone())],
            "the removed device's entry is cleared, the member's stays"
        );

        // The same user's unlisted device: no rule admits it
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(2, &bob, &carol), &fixture.hash, 0)
                .await,
            "unlisted device of the same user",
        );
        // The signer's device, listed or not: rule 1
        assert_failed_validation(
            db.insert_mls_text_commit(&remove(2, &bob, &alice), &fixture.hash, 0)
                .await,
            "the signer's device through rule 3a",
        );
        assert_untouched(&db, &fixture, 1).await;
    });
}

/// Add-clears-pending (S2-D17b): an Add is allowed only when the same
/// commit removes EVERY member device that either pending list names; a
/// partial clear is `pending_removal` and writes nothing
#[tokio::test]
async fn text_add_clears_pending_only_when_every_named_device_goes() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let carol = text_device(CAROL, 1);
        let carol2 = text_device(CAROL, 2);
        let dave = text_device(DAVE, 1);
        let mut seed = text_seed(
            131,
            &alice,
            &[
                alice.clone(),
                bob.clone(),
                bob2.clone(),
                carol.clone(),
                carol2.clone(),
            ],
            &[ALICE, BOB, CAROL, DAVE],
        );
        seed.pending = vec![CAROL];
        seed.pending_devices = vec![bob2.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        register_identities(&db, &[&dave]).await;
        let add_dave = |removed: &[&MlsMemberDevice]| {
            text_commit(
                &fixture,
                1,
                &alice,
                vec![dave.clone()],
                removed.iter().map(|device| (*device).clone()).collect(),
                Timestamp::now_utc(),
            )
        };

        for (removed, case) in [
            (vec![], "nothing removed"),
            (vec![&carol], "one of the pending user's devices"),
            (
                vec![&carol, &carol2],
                "the pending user but not the pending device",
            ),
            (
                vec![&carol2, &bob2],
                "the pending device but not every user device",
            ),
        ] {
            assert_resecuring(
                db.insert_mls_text_commit(&add_dave(&removed), &fixture.hash, 0)
                    .await,
                "pending_removal",
                case,
            );
        }
        assert_untouched(&db, &fixture, 0).await;

        // The full clear and the Add in one commit
        assert_won(
            db.insert_mls_text_commit(&add_dave(&[&carol, &carol2, &bob2]), &fixture.hash, 0)
                .await,
            "Add with every pending device removed",
        );
        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert!(group.has_member(&dave.user_id, &dave.device_id));
        assert!(group.pending_removals.is_empty());
        assert!(group.pending_device_removals.is_empty());
        let row = stored_text_commit(&db, &fixture.group.id, 1).await;
        assert_eq!(
            reasons_of(&row),
            vec![
                (carol.clone(), MlsRemovalReason::PendingRemoval),
                (carol2.clone(), MlsRemovalReason::PendingRemoval),
                (bob2.clone(), MlsRemovalReason::PendingDevice),
            ]
        );
    });
}

/// `signer_lost` (S2-D17d): other users' Adds are refused with
/// `owner_device_lost`; the signer USER's Adds, Removes and Updates go on;
/// the lost device's leaf still counts toward the cap (#212); no commit
/// clears the flag
#[tokio::test]
async fn signer_lost_refuses_other_users_adds_only() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let alice2 = text_device(ALICE, 2);
        let alice3 = text_device(ALICE, 3);
        let bob = text_device(BOB, 1);
        let bob3 = text_device(BOB, 3);
        let carol = text_device(CAROL, 1);
        let mut seed = text_seed(
            132,
            &alice,
            &[alice.clone(), bob.clone(), bob3.clone()],
            &[ALICE, BOB, CAROL],
        );
        seed.signer_lost = true;
        seed.device_cap = 2;
        let fixture = seed_text_group(&db, &seed).await;
        // carol's Add passes every other rule, so only signer_lost refuses it
        register_identities(&db, &[&alice2, &alice3, &carol]).await;
        let commit = |epoch: i64,
                      by: &MlsMemberDevice,
                      added: &[&MlsMemberDevice],
                      removed: &[&MlsMemberDevice]| {
            text_commit(
                &fixture,
                epoch,
                by,
                added.iter().map(|device| (*device).clone()).collect(),
                removed.iter().map(|device| (*device).clone()).collect(),
                Timestamp::now_utc(),
            )
        };

        assert_resecuring(
            db.insert_mls_text_commit(&commit(1, &bob, &[&carol], &[]), &fixture.hash, 0)
                .await,
            "owner_device_lost",
            "another user's Add",
        );
        assert_resecuring(
            db.insert_mls_text_commit(&commit(1, &bob, &[&alice2, &carol], &[]), &fixture.hash, 0)
                .await,
            "owner_device_lost",
            "a mixed Add",
        );
        assert_untouched(&db, &fixture, 0).await;

        assert_won(
            db.insert_mls_text_commit(&commit(1, &bob, &[], &[]), &fixture.hash, 0)
                .await,
            "an Update",
        );
        assert_won(
            db.insert_mls_text_commit(&commit(2, &bob, &[], &[&bob3]), &fixture.hash, 0)
                .await,
            "a Remove",
        );
        assert_won(
            db.insert_mls_text_commit(&commit(3, &bob, &[&alice2], &[]), &fixture.hash, 0)
                .await,
            "the signer user's replacement device",
        );
        // alice's lost device and alice2 hold two leaves: a third is over
        // the cap of 2 (the lost leaf is not excluded)
        let refused = refusal_type(
            db.insert_mls_text_commit(&commit(4, &bob, &[&alice3], &[]), &fixture.hash, 0)
                .await,
            "a third device of the signer user",
        );
        assert!(
            matches!(refused, ErrorType::DeviceCapReached { max: 2 }),
            "the lost leaf counts: {refused:?}"
        );

        let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
        assert_eq!(group.current_epoch, 3);
        assert_eq!(
            group
                .signer_lost
                .as_ref()
                .map(|lost| lost.device_id.clone()),
            Some(alice.device_id.clone()),
            "only the seat-list write of 4.3 step 7 clears it"
        );
    });
}

/// The added-identity claim (S2-D17c): an added device whose E2EE identity
/// is absent inside the transaction is refused (`FailedValidation`, nothing
/// written); a registered one is admitted, and on Mongo its identity
/// document was CLAIMED (`txn_serial` bumped), not just read
#[tokio::test]
async fn text_add_requires_and_claims_the_added_identity() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        reference_note(
            &db,
            "text_add_requires_and_claims_the_added_identity",
            "the identity write claim",
        );

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let fixture = seed_text_group(
            &db,
            &text_seed(133, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]),
        )
        .await;
        let add_bob2 = text_commit(
            &fixture,
            1,
            &alice,
            vec![bob2.clone()],
            vec![],
            Timestamp::now_utc(),
        );

        assert_failed_validation(
            db.insert_mls_text_commit(&add_bob2, &fixture.hash, 0).await,
            "an unregistered added device",
        );
        assert_untouched(&db, &fixture, 0).await;

        register_identities(&db, &[&bob2]).await;
        assert_won(
            db.insert_mls_text_commit(&add_bob2, &fixture.hash, 0).await,
            "a registered added device",
        );

        #[cfg(feature = "mongodb")]
        if let Some(identity) = raw_document(
            &db,
            "e2ee_identity",
            &E2EEIdentity::composite_id(&bob2.user_id, &bob2.device_id),
        )
        .await
        {
            assert_eq!(
                identity.get_i64("txn_serial").ok(),
                Some(1),
                "the added identity is claimed by a write"
            );
        }
        // The claim leaves the identity readable and unchanged
        let stored = db
            .fetch_e2ee_identity(&bob2.user_id, &bob2.device_id)
            .await
            .expect("identity");
        assert_eq!(stored.ed25519_key, "ed25519");
    });
}

/// `removed_reasons` are stamped INSIDE the transaction from its own reads,
/// with the S2 rank (`pending_removal` > `rejoin` > `own_user` >
/// `pending_device` > `revoked` > `idle` > `off_list`), whatever the
/// submitter sent. Every pair below is ranked the other way by the S1
/// order. An admitting rejoin intent is copied and consumed even when
/// another rule admits too
#[tokio::test]
async fn removed_reasons_are_stamped_in_the_transaction_with_the_s2_rank() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let bob3 = text_device(BOB, 3);
        let carol = text_device(CAROL, 1);
        let eve = text_device(EVE, 1);
        let mut seed = text_seed(
            134,
            &alice,
            &[
                alice.clone(),
                bob.clone(),
                bob2.clone(),
                bob3.clone(),
                carol.clone(),
                eve.clone(),
            ],
            &[ALICE, BOB, CAROL],
        );
        seed.revoked = vec![bob2.clone(), eve.clone()];
        seed.pending = vec![CAROL];
        let fixture = seed_text_group(&db, &seed).await;
        let group = fixture.group.id.clone();
        let remove = |epoch: i64, by: &MlsMemberDevice, target: &MlsMemberDevice| {
            let mut commit = text_commit(
                &fixture,
                epoch,
                by,
                vec![],
                vec![target.clone()],
                Timestamp::now_utc(),
            );
            // A submitter's label is never stored
            commit.removed_reasons = vec![crate::MlsRemovedReason {
                user_id: target.user_id.clone(),
                device_id: target.device_id.clone(),
                reason: MlsRemovalReason::Idle,
            }];
            commit
        };

        // own_user + revoked (S1: revoked)
        assert_won(
            db.insert_mls_text_commit(&remove(1, &bob, &bob2), &fixture.hash, 0)
                .await,
            "own_user + revoked",
        );
        assert_eq!(
            reasons_of(&stored_text_commit(&db, &group, 1).await),
            vec![(bob2.clone(), MlsRemovalReason::OwnUser)]
        );

        // off_list + revoked, by the signer (S1: off_list)
        assert_won(
            db.insert_mls_text_commit(&remove(2, &alice, &eve), &fixture.hash, 0)
                .await,
            "off_list + revoked",
        );
        assert_eq!(
            reasons_of(&stored_text_commit(&db, &group, 2).await),
            vec![(eve.clone(), MlsRemovalReason::Revoked)]
        );

        // rejoin + own_user (S1: own_user, and the intent kept)
        let intent = rejoin_intent(&group, &bob3, seconds_from_now(-5));
        db.upsert_mls_join_intent(&intent).await.unwrap();
        assert_won(
            db.insert_mls_text_commit(&remove(3, &bob, &bob3), &fixture.hash, 0)
                .await,
            "rejoin + own_user",
        );
        let row = stored_text_commit(&db, &group, 3).await;
        assert_eq!(
            reasons_of(&row),
            vec![(bob3.clone(), MlsRemovalReason::Rejoin)]
        );
        assert_eq!(row.rejoin_intents.len(), 1);
        assert_eq!(row.rejoin_intents[0].id, intent.id);

        // pending_removal + rejoin: pending_removal still wins
        let intent = rejoin_intent(&group, &carol, seconds_from_now(-5));
        db.upsert_mls_join_intent(&intent).await.unwrap();
        assert_won(
            db.insert_mls_text_commit(&remove(4, &bob, &carol), &fixture.hash, 0)
                .await,
            "pending_removal + rejoin",
        );
        let row = stored_text_commit(&db, &group, 4).await;
        assert_eq!(
            reasons_of(&row),
            vec![(carol.clone(), MlsRemovalReason::PendingRemoval)]
        );
        assert_eq!(row.rejoin_intents.len(), 1);
        assert!(db
            .fetch_mls_join_intents_for_group(&group)
            .await
            .unwrap()
            .is_empty());
    });
}

/// Rule 6 on Text uses `text_rejoin_window_secs` (24 h by default, S2-D28),
/// not the 30 s Call window
#[tokio::test]
async fn text_rule_6_uses_the_configured_text_window() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let seed_for = |seed: u8| {
            let mut seed = text_seed(seed, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]);
            seed.added_secs_ago = 3 * 86400;
            seed
        };
        let remove_bob = |fixture: &TextFixture| {
            text_commit(
                fixture,
                1,
                &alice,
                vec![],
                vec![bob.clone()],
                Timestamp::now_utc(),
            )
        };

        // A minute old: past the Call window, well inside the Text one
        let fixture = seed_text_group(&db, &seed_for(135)).await;
        db.upsert_mls_join_intent(&rejoin_intent(
            &fixture.group.id,
            &bob,
            seconds_from_now(-60),
        ))
        .await
        .unwrap();
        assert_won(
            db.insert_mls_text_commit(&remove_bob(&fixture), &fixture.hash, 0)
                .await,
            "a 60 s old Text intent",
        );
        assert_eq!(
            reasons_of(&stored_text_commit(&db, &fixture.group.id, 1).await),
            vec![(bob.clone(), MlsRemovalReason::Rejoin)]
        );

        // A minute past the Text window, still newer than the Add
        let fixture = seed_text_group(&db, &seed_for(136)).await;
        db.upsert_mls_join_intent(&rejoin_intent(
            &fixture.group.id,
            &bob,
            seconds_from_now(-(TEXT_REJOIN_OUTSTANDING_WINDOW_SECONDS + 60)),
        ))
        .await
        .unwrap();
        assert_failed_validation(
            db.insert_mls_text_commit(&remove_bob(&fixture), &fixture.hash, 0)
                .await,
            "an intent past the Text window",
        );
        assert_untouched(&db, &fixture, 0).await;
    });
}

/// `rejoin_readd` (S2-D32): a rule-6 eviction writes an entry for the
/// device, any other Remove writes none, and that device's re-Add consumes
/// it
#[tokio::test]
async fn rejoin_readd_is_written_by_the_eviction_and_consumed_by_the_readd() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let fixture = seed_text_group(
            &db,
            &text_seed(
                137,
                &alice,
                &[alice.clone(), bob.clone(), bob2.clone()],
                &[ALICE, BOB],
            ),
        )
        .await;
        let group = fixture.group.id.clone();
        let entries = |group: &MlsGroup| -> Vec<(String, String)> {
            group
                .rejoin_readd
                .iter()
                .map(|entry| (entry.user_id.clone(), entry.device_id.clone()))
                .collect()
        };

        db.upsert_mls_join_intent(&rejoin_intent(&group, &alice, seconds_from_now(-5)))
            .await
            .unwrap();
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    1,
                    &bob,
                    vec![],
                    vec![alice.clone()],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "rule-6 eviction",
        );
        let after_eviction = db.fetch_mls_group(&group).await.unwrap();
        assert_eq!(
            entries(&after_eviction),
            vec![(alice.user_id.clone(), alice.device_id.clone())]
        );

        // An own-user Remove is no eviction
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    2,
                    &bob,
                    vec![],
                    vec![bob2.clone()],
                    seconds_from_now(1),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "own-user Remove",
        );
        assert_eq!(
            db.fetch_mls_group(&group).await.unwrap().rejoin_readd,
            after_eviction.rejoin_readd
        );

        // The re-Add consumes it; an emptied list is stored as absent
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    3,
                    &bob,
                    vec![alice.clone()],
                    vec![],
                    seconds_from_now(2),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "re-Add",
        );
        assert!(db
            .fetch_mls_group(&group)
            .await
            .unwrap()
            .rejoin_readd
            .is_empty());
        #[cfg(feature = "mongodb")]
        if let Some(raw) = raw_document(&db, "mls_groups", &group).await {
            assert!(!raw.contains_key("rejoin_readd"));
        }
    });
}

/// S4: a rule-6 eviction's `rejoin_readd` entry carries the `protocol` of
/// the rejoin intent it consumed, `Some(2)` or `None` as the intent had
/// it; a later rewrite of the list (another device's re-Add) keeps it. On
/// Mongo the stored entry has the key only when set, as an Int64
///
/// Controls: the planner writes `protocol: None`; the Mongo builder drops
/// `protocol`.
#[tokio::test]
async fn rejoin_readd_carries_the_consumed_intents_protocol() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let carol = text_device(CAROL, 1);
        let fixture = seed_text_group(
            &db,
            &text_seed(
                138,
                &bob,
                &[alice.clone(), bob.clone(), carol.clone()],
                &[ALICE, BOB, CAROL],
            ),
        )
        .await;
        let group = fixture.group.id.clone();
        let protocols = |group: &MlsGroup| -> Vec<(String, Option<u32>)> {
            let mut entries: Vec<(String, Option<u32>)> = group
                .rejoin_readd
                .iter()
                .map(|entry| (entry.user_id.clone(), entry.protocol))
                .collect();
            entries.sort();
            entries
        };

        let v2_intent = MlsJoinIntent {
            protocol: Some(2),
            ..rejoin_intent(&group, &alice, seconds_from_now(-5))
        };
        db.upsert_mls_join_intent(&v2_intent).await.unwrap();
        db.upsert_mls_join_intent(&rejoin_intent(&group, &carol, seconds_from_now(-5)))
            .await
            .unwrap();
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    1,
                    &bob,
                    vec![],
                    vec![alice.clone(), carol.clone()],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "two rule-6 evictions",
        );
        assert_eq!(
            protocols(&db.fetch_mls_group(&group).await.unwrap()),
            vec![
                (alice.user_id.clone(), Some(2)),
                (carol.user_id.clone(), None)
            ]
        );
        #[cfg(feature = "mongodb")]
        if let Some(raw) = raw_document(&db, "mls_groups", &group).await {
            let entries = raw.get_array("rejoin_readd").expect("stored entries");
            assert_eq!(entries.len(), 2);
            for entry in entries {
                let entry = entry.as_document().expect("an entry document");
                let user = entry.get_str("user_id").unwrap();
                if user == alice.user_id {
                    assert_eq!(entry.get("protocol"), Some(&bson::Bson::Int64(2)));
                } else {
                    assert_eq!(user, carol.user_id);
                    assert!(!entry.contains_key("protocol"), "{entry:?}");
                }
            }
        }

        // Carol's re-Add rewrites the list from the stored entries
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    2,
                    &bob,
                    vec![carol.clone()],
                    vec![],
                    seconds_from_now(1),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "carol's re-Add",
        );
        assert_eq!(
            protocols(&db.fetch_mls_group(&group).await.unwrap()),
            vec![(alice.user_id.clone(), Some(2))]
        );
        #[cfg(feature = "mongodb")]
        if let Some(raw) = raw_document(&db, "mls_groups", &group).await {
            let entries = raw.get_array("rejoin_readd").expect("stored entries");
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].as_document().unwrap().get("protocol"),
                Some(&bson::Bson::Int64(2))
            );
        }
    });
}

/// S4: `added_protocols` is stored as the commit route gives it through
/// the Text commit transaction, and served back by the commit fetch and
/// the Welcome lookup, on both drivers. A commit with no entry stores no
/// key (Mongo)
///
/// Controls: the Mongo commit insert drops `added_protocols`; the planner
/// clears it.
#[tokio::test]
async fn added_protocols_are_stored_as_given_by_the_text_commit() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let carol = text_device(CAROL, 1);
        let fixture = seed_text_group(
            &db,
            &text_seed(139, &alice, &[alice.clone()], &[ALICE, BOB, CAROL]),
        )
        .await;
        let group = fixture.group.id.clone();
        register_identities(&db, &[&bob, &carol]).await;

        let mut add = text_commit(
            &fixture,
            1,
            &alice,
            vec![bob.clone(), carol.clone()],
            vec![],
            Timestamp::now_utc(),
        );
        add.welcome = Some("d2VsY29tZQ".to_string());
        add.added_protocols = vec![
            MlsAddedProtocol {
                user_id: bob.user_id.clone(),
                device_id: bob.device_id.clone(),
                protocol: Some(2),
            },
            MlsAddedProtocol {
                user_id: carol.user_id.clone(),
                device_id: carol.device_id.clone(),
                protocol: None,
            },
        ];
        assert_won(
            db.insert_mls_text_commit(&add, &fixture.hash, 0).await,
            "Add",
        );

        assert_eq!(
            stored_text_commit(&db, &group, 1).await.added_protocols,
            add.added_protocols
        );
        let welcome = db
            .fetch_mls_text_welcome(&group, &bob.user_id, &bob.device_id)
            .await
            .unwrap()
            .expect("the Welcome row");
        assert_eq!(welcome.added_protocols, add.added_protocols);
        #[cfg(feature = "mongodb")]
        if let Some(raw) =
            raw_document(&db, "mls_commits", &MlsCommit::composite_id(&group, 1)).await
        {
            let stored = raw.get_array("added_protocols").expect("stored entries");
            assert_eq!(stored.len(), 2);
            assert_eq!(
                stored[0].as_document().unwrap().get("protocol"),
                Some(&bson::Bson::Int64(2))
            );
            assert!(!stored[1].as_document().unwrap().contains_key("protocol"));
        }

        // No entry, no key
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(&fixture, 2, &alice, vec![], vec![], seconds_from_now(1)),
                &fixture.hash,
                0,
            )
            .await,
            "an empty commit",
        );
        assert!(stored_text_commit(&db, &group, 2)
            .await
            .added_protocols
            .is_empty());
        #[cfg(feature = "mongodb")]
        if let Some(raw) =
            raw_document(&db, "mls_commits", &MlsCommit::composite_id(&group, 2)).await
        {
            assert!(!raw.contains_key("added_protocols"));
        }
    });
}

/// `keys_received_at` (design §2.3): the Text commit transaction sets it on
/// the user's active seat row when the user's first device is added, and
/// never moves it on a later Add; other users' seat rows are untouched
#[tokio::test]
async fn keys_received_at_is_stamped_once_when_the_first_device_is_added() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let carol = text_device(CAROL, 1);
        let carol2 = text_device(CAROL, 2);
        let fixture = seed_text_group(
            &db,
            &text_seed(
                138,
                &alice,
                &[alice.clone(), bob.clone()],
                &[ALICE, BOB, CAROL],
            ),
        )
        .await;
        register_identities(&db, &[&carol, &carol2]).await;
        let channel = fixture.channel_id.clone();
        assert_eq!(
            seat_of(&db, &channel, &carol.user_id)
                .await
                .keys_received_at,
            None
        );

        // An Update sets nothing
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(&fixture, 1, &alice, vec![], vec![], Timestamp::now_utc()),
                &fixture.hash,
                0,
            )
            .await,
            "an Update",
        );
        assert_eq!(
            seat_of(&db, &channel, &carol.user_id)
                .await
                .keys_received_at,
            None
        );

        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    2,
                    &alice,
                    vec![carol.clone()],
                    vec![],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "carol's first device",
        );
        let first = seat_of(&db, &channel, &carol.user_id)
            .await
            .keys_received_at
            .expect("set by the first Add");

        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    3,
                    &alice,
                    vec![carol2.clone()],
                    vec![],
                    seconds_from_now(5),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "carol's second device",
        );
        assert_eq!(
            seat_of(&db, &channel, &carol.user_id)
                .await
                .keys_received_at,
            Some(first),
            "a later Add never moves it"
        );
        assert_eq!(
            seat_of(&db, &channel, &bob.user_id).await.keys_received_at,
            None
        );
    });
}

/// Clearing (2.5, #224): after EVERY won commit, an Update included, every
/// `pending_device_removals` entry whose device holds no leaf is dropped,
/// and an entry whose device is a member is kept until that device goes
#[tokio::test]
async fn clearing_drops_pending_device_entries_without_a_leaf_after_every_commit() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let ghost = text_device(BOB, 9);
        let mut seed = text_seed(
            139,
            &alice,
            &[alice.clone(), bob.clone(), bob2.clone()],
            &[ALICE, BOB],
        );
        seed.pending_devices = vec![ghost.clone(), bob2.clone()];
        let fixture = seed_text_group(&db, &seed).await;
        let pending = |group: &MlsGroup| -> Vec<(String, String)> {
            group
                .pending_device_removals
                .iter()
                .map(|entry| (entry.user_id.clone(), entry.device_id.clone()))
                .collect()
        };

        assert_won(
            db.insert_mls_text_commit(
                &text_commit(&fixture, 1, &alice, vec![], vec![], Timestamp::now_utc()),
                &fixture.hash,
                0,
            )
            .await,
            "an Update",
        );
        assert_eq!(
            pending(&db.fetch_mls_group(&fixture.group.id).await.unwrap()),
            vec![(bob2.user_id.clone(), bob2.device_id.clone())],
            "the non-member entry is dropped, the member's kept"
        );

        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    2,
                    &alice,
                    vec![],
                    vec![bob2.clone()],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "rule 3a removes the listed member",
        );
        assert!(pending(&db.fetch_mls_group(&fixture.group.id).await.unwrap()).is_empty());
    });
}

/// The stored Welcome (S2-D29): stored on the commit row as given, served
/// by `fetch_mls_text_welcome` from the NEWEST Text-marked row that added
/// the device (never an unmarked Call-plane row, never another device's);
/// `fetch_mls_text_oldest_epoch` is the oldest Text-marked epoch, moving
/// up with retention pruning
#[tokio::test]
async fn welcome_is_stored_as_given_and_served_per_device() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let fixture = seed_text_group(
            &db,
            &text_seed(140, &alice, &[alice.clone(), bob.clone()], &[ALICE, BOB]),
        )
        .await;
        register_identities(&db, &[&bob2]).await;
        let group = fixture.group.id.clone();
        let with_welcome = |mut commit: MlsCommit, welcome: &str| {
            commit.welcome = Some(welcome.to_string());
            commit
        };

        assert_eq!(db.fetch_mls_text_oldest_epoch(&group).await.unwrap(), None);
        assert!(db
            .fetch_mls_text_welcome(&group, &bob2.user_id, &bob2.device_id)
            .await
            .unwrap()
            .is_none());

        // An unmarked (Call-plane) row at epoch 0 that "added" bob2
        insert_raw_commit(
            &db,
            &make_commit(&group, 0, &alice, vec![bob2.clone()], vec![], "stray"),
        )
        .await;

        // Epoch 1 adds bob2 with a Welcome (50 minutes ago: pruned below)
        assert_won(
            db.insert_mls_text_commit(
                &with_welcome(
                    text_commit(
                        &fixture,
                        1,
                        &alice,
                        vec![bob2.clone()],
                        vec![],
                        seconds_from_now(-3000),
                    ),
                    "d2VsY29tZTE",
                ),
                &fixture.hash,
                0,
            )
            .await,
            "Add with a Welcome",
        );
        assert_eq!(
            stored_text_commit(&db, &group, 1).await.welcome.as_deref(),
            Some("d2VsY29tZTE"),
            "stored as given"
        );
        let served = db
            .fetch_mls_text_welcome(&group, &bob2.user_id, &bob2.device_id)
            .await
            .unwrap()
            .expect("the Welcome row");
        assert_eq!(
            (served.epoch, served.welcome.as_deref()),
            (1, Some("d2VsY29tZTE"))
        );

        // Removed (own user) and re-added: the newest row serves
        assert_won(
            db.insert_mls_text_commit(
                &text_commit(
                    &fixture,
                    2,
                    &bob,
                    vec![],
                    vec![bob2.clone()],
                    Timestamp::now_utc(),
                ),
                &fixture.hash,
                0,
            )
            .await,
            "remove bob2",
        );
        assert_won(
            db.insert_mls_text_commit(
                &with_welcome(
                    text_commit(
                        &fixture,
                        3,
                        &bob,
                        vec![bob2.clone()],
                        vec![],
                        seconds_from_now(1),
                    ),
                    "d2VsY29tZTM",
                ),
                &fixture.hash,
                0,
            )
            .await,
            "re-add bob2",
        );
        let served = db
            .fetch_mls_text_welcome(&group, &bob2.user_id, &bob2.device_id)
            .await
            .unwrap()
            .expect("the newest Welcome row");
        assert_eq!(
            (served.epoch, served.welcome.as_deref()),
            (3, Some("d2VsY29tZTM"))
        );

        // Never another device's or another user's row
        for (user_id, device_id) in [
            (bob.user_id.clone(), bob.device_id.clone()),
            (alice.user_id.clone(), bob2.device_id.clone()),
        ] {
            assert!(db
                .fetch_mls_text_welcome(&group, &user_id, &device_id)
                .await
                .unwrap()
                .is_none());
        }

        // The unmarked epoch-0 row is not the oldest Text epoch
        assert_eq!(
            db.fetch_mls_text_oldest_epoch(&group).await.unwrap(),
            Some(1)
        );
        db.prune_mls_text_commits(seconds_from_now(-60))
            .await
            .unwrap();
        assert_eq!(
            db.fetch_mls_text_oldest_epoch(&group).await.unwrap(),
            Some(2)
        );
        let served = db
            .fetch_mls_text_welcome(&group, &bob2.user_id, &bob2.device_id)
            .await
            .unwrap()
            .expect("still the newest row");
        assert_eq!(served.epoch, 3);
    });
}

/// S2-D17c with the revocation of 6.3 (pending pass, identity delete,
/// pending pass again): every ordering of a device revocation and an Add of
/// that device ends with the device NOT a member, or a member that a
/// pending device entry names. Even rounds revoke strictly first (the Add
/// must be refused); odd rounds race the two. A real race only under
/// MONGODB (the Add's identity claim write-conflicts with the delete);
/// under REFERENCE the mutexes serialize them
#[tokio::test]
async fn device_revocation_racing_a_text_add_never_leaves_an_unqueued_member() {
    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        reference_note(
            &db,
            "device_revocation_racing_a_text_add_never_leaves_an_unqueued_member",
            "the concurrent revocation/Add interleaving",
        );

        let alice = text_device(ALICE, 1);
        let bob = text_device(BOB, 1);
        let bob2 = text_device(BOB, 2);
        let mut won_rounds = 0;
        let mut refused_rounds = 0;

        for round in 0..24u8 {
            let fixture = seed_text_group(
                &db,
                &text_seed(
                    150 + round,
                    &alice,
                    &[alice.clone(), bob.clone()],
                    &[ALICE, BOB],
                ),
            )
            .await;
            // The previous round revoked it
            register_identities(&db, &[&bob2]).await;
            let add = text_commit(
                &fixture,
                1,
                &alice,
                vec![bob2.clone()],
                vec![],
                Timestamp::now_utc(),
            );
            let revoke = {
                let db = db.clone();
                let bob2 = bob2.clone();
                move || async move {
                    db.add_pending_device_removal(
                        &bob2.user_id,
                        &bob2.device_id,
                        Timestamp::now_utc(),
                    )
                    .await?;
                    db.delete_e2ee_device(&bob2.user_id, &bob2.device_id)
                        .await?;
                    db.add_pending_device_removal(
                        &bob2.user_id,
                        &bob2.device_id,
                        Timestamp::now_utc(),
                    )
                    .await
                }
            };

            let outcome = if round % 2 == 0 {
                revoke().await.expect("revocation");
                db.insert_mls_text_commit(&add, &fixture.hash, 0).await
            } else {
                let adder = {
                    let db = db.clone();
                    let hash = fixture.hash.clone();
                    tokio::spawn(async move { db.insert_mls_text_commit(&add, &hash, 0).await })
                };
                let revoker = tokio::spawn(revoke());
                revoker.await.expect("join").expect("revocation");
                adder.await.expect("join")
            };

            let group = db.fetch_mls_group(&fixture.group.id).await.unwrap();
            match outcome {
                Ok(MlsCommitOutcome::Won) => {
                    won_rounds += 1;
                    assert!(
                        round % 2 == 1,
                        "round {round}: Add after the revocation WON"
                    );
                }
                Err(error) if matches!(error.error_type, ErrorType::FailedValidation { .. }) => {
                    refused_rounds += 1;
                    assert!(!group.has_member(&bob2.user_id, &bob2.device_id));
                }
                other => panic!("round {round}: unexpected outcome {other:?}"),
            }

            assert!(
                !group.has_member(&bob2.user_id, &bob2.device_id)
                    || group.pending_device_removals.iter().any(|pending| {
                        pending.user_id == bob2.user_id && pending.device_id == bob2.device_id
                    }),
                "round {round}: the revoked device is a member with no pending entry"
            );
        }

        eprintln!("revocation vs Add: {won_rounds} Add-first, {refused_rounds} refused");
    });
}

/// S4 history links (design 2.8, 3.14.6): the driver half of the
/// acceptance algorithm (design 3.14.7) the native search relies on:
/// per-user slots, the five-candidate cap, the byte caps, the page order and
/// whole epochs per page
mod history_link_tests {
    use std::collections::BTreeMap;

    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::ErrorType;

    use super::super::ops::{history_link_page_limit, trim_history_link_page, HistoryLinkCaps};
    use super::{
        assert_won, group_id, insert_raw_group, is_mongo, make_group, reference_note,
        seconds_from_now, seed_text_group, text_commit, text_device, text_seed, ulid, ALICE, BOB,
        CAROL, DAVE, EVE,
    };
    use crate::{Database, InsertOutcome, MlsGroupKind, MlsHistoryLink, MlsMemberDevice};

    type LinkResult = revolt_result::Result<InsertOutcome>;

    /// A fixed, millisecond-aligned base time, so `created_at` orders the
    /// same on both drivers (Mongo stores milliseconds)
    fn at(ms: i64) -> Timestamp {
        let base: Timestamp = serde_json::from_str(r#""2026-11-01T00:00:00.000Z""#).unwrap();
        base.checked_add(Duration::milliseconds(ms)).unwrap()
    }

    fn writer(user: u32) -> MlsMemberDevice {
        text_device(user, 1)
    }

    /// A well-shaped link of `bytes` decoded ciphertext bytes; `fill`
    /// varies its bytes
    fn link(
        group: &str,
        epoch: i64,
        writer: &MlsMemberDevice,
        fill: u8,
        bytes: usize,
        created_at: Timestamp,
    ) -> MlsHistoryLink {
        MlsHistoryLink {
            id: MlsHistoryLink::composite_id(group, epoch, &writer.user_id),
            group_id: group.to_string(),
            epoch,
            prev_group_id: group.to_string(),
            prev_epoch: (epoch - 1).max(0),
            nonce: STANDARD_NO_PAD.encode([fill; 24]),
            ciphertext: STANDARD_NO_PAD.encode(vec![fill; bytes]),
            writer_user_id: writer.user_id.clone(),
            writer_device_id: writer.device_id.clone(),
            signature: STANDARD_NO_PAD.encode([fill; 64]),
            size: bytes as i64,
            created_at,
        }
    }

    /// A Text group (open unless `open` is false) on its own channel
    async fn link_group(db: &Database, seed: u8, open: bool) -> String {
        let mut group = make_group(&group_id(seed), &ulid(5000 + seed as u32), &writer(ALICE));
        group.kind = MlsGroupKind::Text;
        group.generation = Some(0);
        group.open = open;
        insert_raw_group(db, &group).await;
        group.id
    }

    /// `insert_mls_history_link` with explicit caps, on either driver
    async fn insert_capped(
        db: Database,
        link: MlsHistoryLink,
        caps: HistoryLinkCaps,
    ) -> LinkResult {
        match &db {
            Database::Reference(reference) => {
                reference.insert_mls_history_link_capped(&link, caps).await
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => mongo.insert_mls_history_link_capped(&link, caps).await,
        }
    }

    /// Store a link row directly, bypassing every rule (a fixture for the
    /// stored byte sums). Mongo: the row's bytes also join the holder
    /// group's running sums, the state a series of inserts leaves
    async fn insert_raw_link(db: &Database, link: &MlsHistoryLink) {
        match db {
            Database::Reference(reference) => {
                reference
                    .mls_history_links
                    .lock()
                    .await
                    .insert(link.id.clone(), link.clone());
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                mongo
                    .col::<MlsHistoryLink>("mls_history_links")
                    .insert_one(link)
                    .await
                    .expect("raw link");
                let mut sums = bson::Document::new();
                sums.insert("history_link_bytes", link.size);
                sums.insert(
                    format!("history_link_user_bytes.{}", link.writer_user_id),
                    link.size,
                );
                mongo
                    .col::<bson::Document>("mls_groups")
                    .update_one(
                        bson::doc! { "_id": &link.group_id },
                        bson::doc! { "$inc": sums },
                    )
                    .await
                    .expect("raw link sums");
            }
        }
    }

    async fn stored(db: &Database, group: &str) -> Vec<MlsHistoryLink> {
        db.fetch_mls_history_links(group, None, 200).await.unwrap()
    }

    /// (epoch, writer user) of a page
    async fn page(
        db: &Database,
        group: &str,
        before: Option<i64>,
        limit: i64,
    ) -> Vec<(i64, String)> {
        db.fetch_mls_history_links(group, before, limit)
            .await
            .unwrap()
            .into_iter()
            .map(|link| (link.epoch, link.writer_user_id))
            .collect()
    }

    fn entry(epoch: i64, user: u32) -> (i64, String) {
        (epoch, ulid(user))
    }

    fn refusal(result: LinkResult, what: &str) -> ErrorType {
        match result {
            Err(error) => error.error_type,
            Ok(outcome) => panic!("{what}: expected a refusal, got {outcome:?}"),
        }
    }

    fn assert_exists(result: LinkResult, what: &str) {
        let refused = refusal(result, what);
        assert!(
            matches!(refused, ErrorType::HistoryLinkExists),
            "{what}: expected HistoryLinkExists, got {refused:?}"
        );
    }

    fn assert_failed(result: LinkResult, expected: &str, what: &str) {
        match refusal(result, what) {
            ErrorType::FailedValidation { error } => assert_eq!(error, expected, "{what}"),
            other => panic!("{what}: expected FailedValidation, got {other:?}"),
        }
    }

    /// Design 2.8 / 3.14.6: the writer user's first write wins its slot; a
    /// byte-identical re-insert (only `created_at` and `id` differ) is
    /// `Identical` and keeps the first row; any other bytes from that user,
    /// from any of its devices, are `HistoryLinkExists`
    #[tokio::test]
    async fn history_link_first_write_wins_per_writer_user() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let group = link_group(&db, 0x41, true).await;
            let alice = writer(ALICE);

            let first = link(&group, 8, &alice, 1, 100, at(0));
            assert_eq!(
                db.insert_mls_history_link(&first).await.unwrap(),
                InsertOutcome::Inserted
            );

            // The slot id is derived, never taken from the caller
            let again = MlsHistoryLink {
                id: "not-the-slot".to_string(),
                created_at: at(5000),
                ..first.clone()
            };
            assert_eq!(
                db.insert_mls_history_link(&again).await.unwrap(),
                InsertOutcome::Identical
            );

            let other_nonce = MlsHistoryLink {
                nonce: STANDARD_NO_PAD.encode([9u8; 24]),
                ..first.clone()
            };
            assert_exists(
                db.insert_mls_history_link(&other_nonce).await,
                "other nonce",
            );
            let other_signature = MlsHistoryLink {
                signature: STANDARD_NO_PAD.encode([9u8; 64]),
                ..first.clone()
            };
            assert_exists(
                db.insert_mls_history_link(&other_signature).await,
                "other signature",
            );
            let other_device = link(&group, 8, &text_device(ALICE, 2), 1, 100, at(10));
            assert_exists(
                db.insert_mls_history_link(&other_device).await,
                "the same user's other device",
            );

            let rows = stored(&db, &group).await;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].id, format!("{group}:8:{}", alice.user_id));
            assert_eq!(rows[0], first, "the first write is kept as written");

            // Another epoch is another slot
            assert_eq!(
                db.insert_mls_history_link(&link(&group, 9, &alice, 2, 100, at(20)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted
            );
        });
    }

    /// Design 3.14.6 "Slots" (S4-RR-1): one user with five devices takes
    /// ONE slot, so four other users still fit and a sixth user does not
    ///
    /// Control: key the slot per device (`history_link_slot_id`).
    #[tokio::test]
    async fn history_link_one_user_with_five_devices_takes_one_slot() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let group = link_group(&db, 0x42, true).await;

            for device in 1..=5u8 {
                let row = link(&group, 8, &text_device(ALICE, device), device, 100, at(0));
                let result = db.insert_mls_history_link(&row).await;
                if device == 1 {
                    assert_eq!(result.unwrap(), InsertOutcome::Inserted);
                } else {
                    assert_exists(result, &format!("alice's device {device}"));
                }
            }
            for user in [BOB, CAROL, DAVE, EVE] {
                assert_eq!(
                    db.insert_mls_history_link(&link(&group, 8, &writer(user), 7, 100, at(1)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted,
                    "user {user}"
                );
            }
            assert_exists(
                db.insert_mls_history_link(&link(&group, 8, &writer(6), 7, 100, at(2)))
                    .await,
                "a sixth user",
            );

            let rows = stored(&db, &group).await;
            let mut users: Vec<String> =
                rows.iter().map(|row| row.writer_user_id.clone()).collect();
            users.sort();
            assert_eq!(
                users,
                [ALICE, BOB, CAROL, DAVE, EVE].map(ulid).to_vec(),
                "one row per user"
            );
            let alice = rows
                .iter()
                .find(|row| row.writer_user_id == ulid(ALICE))
                .unwrap();
            assert_eq!(alice.writer_device_id, text_device(ALICE, 1).device_id);
        });
    }

    /// Design 2.8: a sixth distinct writer user for one holder epoch is
    /// `HistoryLinkExists`; the count is per holder epoch and per group, and
    /// a stored candidate's identical re-insert is still `Identical`
    #[tokio::test]
    async fn history_link_sixth_writer_user_is_refused_per_holder_epoch() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let group = link_group(&db, 0x43, true).await;
            let other = link_group(&db, 0x44, true).await;

            for user in 1..=5 {
                assert_eq!(
                    db.insert_mls_history_link(&link(&group, 3, &writer(user), 1, 50, at(0)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            assert_exists(
                db.insert_mls_history_link(&link(&group, 3, &writer(6), 1, 50, at(1)))
                    .await,
                "sixth user",
            );
            assert_eq!(
                db.insert_mls_history_link(&link(&group, 3, &writer(2), 1, 50, at(9)))
                    .await
                    .unwrap(),
                InsertOutcome::Identical,
                "a stored candidate's re-insert is not a sixth"
            );
            assert_eq!(
                db.insert_mls_history_link(&link(&group, 4, &writer(6), 1, 50, at(1)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted,
                "another epoch"
            );
            assert_eq!(
                db.insert_mls_history_link(&link(&other, 3, &writer(6), 1, 50, at(1)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted,
                "another group"
            );
            assert_eq!(stored(&db, &group).await.len(), 6);
        });
    }

    /// Design 2.8 / 7.1 "S4": the configured byte caps over the stored
    /// `size`s of the holder group, per group and per writer user in that
    /// group; refused only when `sum + size > cap` (equal fits)
    #[tokio::test]
    async fn history_link_byte_caps_per_group_and_per_user() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let protected = revolt_config::config().await.features.protected_channels;
            let group_cap = protected.history_link_group_cap_bytes as i64;
            let user_cap = protected.history_link_user_cap_bytes as i64;
            assert!(
                user_cap > 1000 && group_cap > user_cap + 1000,
                "config caps"
            );

            // Per user: Alice already stores user_cap - 100 bytes in A
            let a = link_group(&db, 0x45, true).await;
            let b = link_group(&db, 0x46, true).await;
            insert_raw_link(
                &db,
                &MlsHistoryLink {
                    size: user_cap - 100,
                    ..link(&a, 1, &writer(ALICE), 1, 100, at(0))
                },
            )
            .await;
            assert_failed(
                db.insert_mls_history_link(&link(&a, 2, &writer(ALICE), 2, 101, at(1)))
                    .await,
                "history link user byte cap reached",
                "one byte over the user cap",
            );
            let fits = link(&a, 2, &writer(ALICE), 2, 100, at(1));
            assert_eq!(
                db.insert_mls_history_link(&fits).await.unwrap(),
                InsertOutcome::Inserted,
                "exactly at the user cap"
            );
            assert_failed(
                db.insert_mls_history_link(&link(&a, 3, &writer(ALICE), 3, 17, at(2)))
                    .await,
                "history link user byte cap reached",
                "a full user",
            );
            assert_eq!(
                db.insert_mls_history_link(&fits).await.unwrap(),
                InsertOutcome::Identical,
                "an identical re-insert at the cap"
            );
            assert_eq!(
                db.insert_mls_history_link(&link(&a, 2, &writer(BOB), 4, 17, at(3)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted,
                "the user cap is per user"
            );
            assert_eq!(
                db.insert_mls_history_link(&link(&b, 1, &writer(ALICE), 5, 17, at(4)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted,
                "the user cap is per holder group"
            );

            // Per group: Bob stores group_cap - 200 bytes in C
            let c = link_group(&db, 0x47, true).await;
            insert_raw_link(
                &db,
                &MlsHistoryLink {
                    size: group_cap - 200,
                    ..link(&c, 1, &writer(BOB), 1, 100, at(0))
                },
            )
            .await;
            assert_failed(
                db.insert_mls_history_link(&link(&c, 2, &writer(CAROL), 2, 201, at(1)))
                    .await,
                "history link group byte cap reached",
                "one byte over the group cap",
            );
            assert_eq!(
                db.insert_mls_history_link(&link(&c, 2, &writer(CAROL), 2, 200, at(1)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted,
                "exactly at the group cap"
            );
            assert_failed(
                db.insert_mls_history_link(&link(&c, 3, &writer(DAVE), 3, 17, at(2)))
                    .await,
                "history link group byte cap reached",
                "a full group",
            );
        });
    }

    /// Design 2.8: epoch descending, then `created_at`, then the writer
    /// user; `before` excludes; `limit` is clamped to 5 ..= 200 and caps
    /// rows, and an epoch that does not fit whole is dropped from the page
    ///
    /// Control: cut the page at `limit` without dropping the split epoch.
    #[tokio::test]
    async fn history_link_fetch_orders_and_never_splits_an_epoch() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let group = link_group(&db, 0x48, true).await;
            let other = link_group(&db, 0x49, true).await;

            let rows: Vec<(i64, u32, i64)> = vec![
                (10, CAROL, 1),
                (10, ALICE, 2),
                (10, BOB, 0),
                (9, 5, 3),
                (9, 3, 1),
                (9, 4, 1),
                (9, 2, 5),
                (9, 1, 2),
                (8, 2, 0),
                (8, 1, 0),
                (7, 1, 0),
            ];
            for (epoch, user, ms) in rows {
                assert_eq!(
                    db.insert_mls_history_link(&link(&group, epoch, &writer(user), 1, 40, at(ms)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            db.insert_mls_history_link(&link(&other, 9, &writer(9), 1, 40, at(0)))
                .await
                .unwrap();

            let top = vec![entry(10, BOB), entry(10, CAROL), entry(10, ALICE)];
            let nine = vec![
                entry(9, 3),
                entry(9, 4),
                entry(9, 1),
                entry(9, 5),
                entry(9, 2),
            ];
            let eight = vec![entry(8, 1), entry(8, 2)];
            let both = [top.clone(), nine.clone()].concat();

            // 5 rows would split epoch 9 (3 + 2 of its 5): it is dropped
            assert_eq!(page(&db, &group, None, 5).await, top);
            for small in [i64::MIN, -7, 0, 1, 4] {
                assert_eq!(page(&db, &group, None, small).await, top, "limit {small}");
            }
            assert_eq!(page(&db, &group, None, 8).await, both);
            assert_eq!(page(&db, &group, None, 9).await, both, "epoch 8 split");
            assert_eq!(
                page(&db, &group, None, 10).await,
                [both.clone(), eight.clone()].concat()
            );
            assert_eq!(
                page(&db, &group, None, i64::MAX).await,
                [both.clone(), eight.clone(), vec![entry(7, 1)]].concat()
            );
            assert_eq!(page(&db, &group, Some(10), 5).await, nine);
            assert_eq!(
                page(&db, &group, Some(9), 200).await,
                [eight, vec![entry(7, 1)]].concat()
            );
            assert!(page(&db, &group, Some(7), 5).await.is_empty());
            assert!(page(&db, &group, Some(0), 5).await.is_empty());
            assert_eq!(page(&db, &other, None, 5).await, vec![entry(9, 9)]);
        });
    }

    /// The pure page helpers: the clamp and the epoch-preserving cut
    #[test]
    fn history_link_page_limit_and_trim() {
        for (asked, used) in [
            (i64::MIN, 5),
            (-1, 5),
            (0, 5),
            (4, 5),
            (5, 5),
            (37, 37),
            (200, 200),
            (201, 200),
            (i64::MAX, 200),
        ] {
            assert_eq!(history_link_page_limit(asked), used, "{asked}");
        }

        let group = group_id(0x4a);
        let rows = |epochs: &[i64]| -> Vec<MlsHistoryLink> {
            epochs
                .iter()
                .enumerate()
                .map(|(n, epoch)| link(&group, *epoch, &writer(n as u32 + 1), 1, 20, at(0)))
                .collect()
        };
        let epochs = |rows: Vec<MlsHistoryLink>| -> Vec<i64> {
            rows.into_iter().map(|row| row.epoch).collect()
        };
        assert_eq!(
            epochs(trim_history_link_page(rows(&[3, 3, 2, 2, 2, 1]), 5)),
            [3, 3, 2, 2, 2]
        );
        assert_eq!(
            epochs(trim_history_link_page(rows(&[3, 3, 2, 2, 2]), 4)),
            [3, 3]
        );
        assert_eq!(
            epochs(trim_history_link_page(rows(&[3, 3, 2]), 5)),
            [3, 3, 2]
        );
        assert_eq!(
            epochs(trim_history_link_page(rows(&[3, 3, 2, 2, 2]), 5)),
            [3, 3, 2, 2, 2]
        );
    }

    /// Design 2.8: the five-candidate count and both byte caps are checked
    /// in the same atomic unit as the insert, so racing inserts cannot both
    /// pass the fifth slot or a cap (Mongo: the holder-group claim)
    ///
    /// Control: drop the claim from `history_link_attempt`.
    #[tokio::test]
    async fn history_link_inserts_racing_for_a_slot_or_a_cap_admit_exactly_one() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            reference_note(&db, "history_link_race", "the claim");
            let open = HistoryLinkCaps {
                group_bytes: u64::MAX,
                user_bytes: u64::MAX,
            };

            async fn race(
                db: &Database,
                links: Vec<MlsHistoryLink>,
                caps: HistoryLinkCaps,
            ) -> Vec<LinkResult> {
                let handles: Vec<_> = links
                    .into_iter()
                    .map(|link| tokio::spawn(insert_capped(db.clone(), link, caps)))
                    .collect();
                let mut results = Vec::new();
                for handle in handles {
                    results.push(handle.await.expect("join"));
                }
                results
            }

            fn tally(results: Vec<LinkResult>, refused: &str, what: &str) -> usize {
                let mut inserted = 0;
                for result in results {
                    match result {
                        Ok(InsertOutcome::Inserted) => inserted += 1,
                        Err(error) => {
                            let matches = match (&error.error_type, refused) {
                                (ErrorType::HistoryLinkExists, "exists") => true,
                                (ErrorType::FailedValidation { error }, expected) => {
                                    error == expected
                                }
                                _ => false,
                            };
                            assert!(matches, "{what}: unexpected refusal {error:?}");
                        }
                        other => panic!("{what}: unexpected outcome {other:?}"),
                    }
                }
                inserted
            }

            // The fifth slot: four users stored, eight more race for it
            let group = link_group(&db, 0x50, true).await;
            for round in 0..6i64 {
                let epoch = 100 + round;
                for user in 1..=4 {
                    insert_capped(
                        db.clone(),
                        link(&group, epoch, &writer(user), 1, 30, at(0)),
                        open,
                    )
                    .await
                    .unwrap();
                }
                let racers = (10..18)
                    .map(|user| link(&group, epoch, &writer(user), 2, 30, at(1)))
                    .collect();
                let inserted = tally(race(&db, racers, open).await, "exists", "slot race");
                assert_eq!(
                    inserted, 1,
                    "round {round}: exactly one takes the fifth slot"
                );
                let at_epoch = stored(&db, &group)
                    .await
                    .into_iter()
                    .filter(|row| row.epoch == epoch)
                    .count();
                assert_eq!(at_epoch, 5, "round {round}");
            }

            // The user cap: room for exactly one more 100-byte link
            for round in 0..4u32 {
                let user = writer(20 + round);
                let caps = HistoryLinkCaps {
                    group_bytes: u64::MAX,
                    user_bytes: 100,
                };
                let racers = (0..8)
                    .map(|n| {
                        link(
                            &group,
                            200 + i64::from(round) * 10 + n,
                            &user,
                            3,
                            100,
                            at(2),
                        )
                    })
                    .collect();
                let inserted = tally(
                    race(&db, racers, caps).await,
                    "history link user byte cap reached",
                    "user cap race",
                );
                assert_eq!(inserted, 1, "round {round}: exactly one fits the user cap");
            }

            // The group cap: a fresh group per round, room for one link
            for round in 0..4u8 {
                let fresh = link_group(&db, 0x60 + round, true).await;
                let caps = HistoryLinkCaps {
                    group_bytes: 100,
                    user_bytes: u64::MAX,
                };
                let racers = (0..8)
                    .map(|n| link(&fresh, n + 1, &writer(30 + n as u32), 4, 100, at(3)))
                    .collect();
                let inserted = tally(
                    race(&db, racers, caps).await,
                    "history link group byte cap reached",
                    "group cap race",
                );
                assert_eq!(inserted, 1, "round {round}: exactly one fits the group cap");
            }

            #[cfg(feature = "mongodb")]
            {
                if is_mongo(&db) {
                    eprintln!(
                        "history link race: {} transaction retries",
                        super::super::ops::HISTORY_LINK_RETRIES
                            .load(std::sync::atomic::Ordering::SeqCst)
                    );
                }
            }
        });
    }

    /// Design 2.8: the delete takes every link of the named holder group and
    /// nothing else; idempotent
    #[tokio::test]
    async fn history_links_are_deleted_per_group() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let a = link_group(&db, 0x51, true).await;
            let b = link_group(&db, 0x52, true).await;
            for group in [&a, &b] {
                for epoch in [1, 2] {
                    db.insert_mls_history_link(&link(group, epoch, &writer(ALICE), 1, 30, at(0)))
                        .await
                        .unwrap();
                }
            }

            db.delete_mls_history_links_for_group(&a).await.unwrap();
            assert!(stored(&db, &a).await.is_empty());
            assert_eq!(stored(&db, &b).await.len(), 2);
            db.delete_mls_history_links_for_group(&a).await.unwrap();
            db.delete_mls_history_links_for_group(&group_id(0x53))
                .await
                .unwrap();
            assert_eq!(stored(&db, &b).await.len(), 2);
        });
    }

    /// Design 2.5 "S4" / 2.8 "Retention" (B43): commit pruning removes the
    /// old Text commit and never touches the group's history links
    #[tokio::test]
    async fn commit_pruning_never_touches_history_links() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let alice = text_device(ALICE, 1);
            let text =
                seed_text_group(&db, &text_seed(0x54, &alice, &[alice.clone()], &[ALICE])).await;
            assert_won(
                db.insert_mls_text_commit(
                    &text_commit(
                        &text,
                        1,
                        &alice,
                        vec![],
                        vec![],
                        seconds_from_now(-40 * 86400),
                    ),
                    &text.hash,
                    0,
                )
                .await,
                "old text commit",
            );
            let held = link(
                &text.group.id,
                1,
                &alice,
                1,
                64,
                seconds_from_now(-40 * 86400),
            );
            db.insert_mls_history_link(&held).await.unwrap();

            let pruned = db
                .prune_mls_text_commits(seconds_from_now(-30 * 86400))
                .await
                .unwrap();
            assert_eq!(pruned, 1, "the old commit went");
            assert!(db
                .fetch_mls_commits_from(&text.group.id, 0, 10)
                .await
                .unwrap()
                .is_empty());

            let rows = stored(&db, &text.group.id).await;
            assert_eq!(rows.len(), 1, "the link stays");
            assert_eq!(rows[0].ciphertext, held.ciphertext);
        });
    }

    /// Design 2.8: the holder must be a Text group (closed ones included,
    /// design 3.14.4); the row's shape and `size` are checked by the driver
    /// too, and a refusal writes nothing
    #[tokio::test]
    async fn history_link_insert_needs_a_text_group_and_a_true_size() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let alice = writer(ALICE);

            let unknown = group_id(0x55);
            let refused = refusal(
                db.insert_mls_history_link(&link(&unknown, 1, &alice, 1, 30, at(0)))
                    .await,
                "unknown group",
            );
            assert!(matches!(refused, ErrorType::NotFound), "{refused:?}");

            let call = make_group(&group_id(0x56), &ulid(5056), &alice);
            db.create_mls_group(&call, None).await.unwrap();
            let refused = refusal(
                db.insert_mls_history_link(&link(&call.id, 1, &alice, 1, 30, at(0)))
                    .await,
                "call group",
            );
            assert!(matches!(refused, ErrorType::NotFound), "{refused:?}");
            assert!(stored(&db, &call.id).await.is_empty());

            let group = link_group(&db, 0x57, true).await;
            assert_failed(
                db.insert_mls_history_link(&MlsHistoryLink {
                    size: 29,
                    ..link(&group, 1, &alice, 1, 30, at(0))
                })
                .await,
                "history link size must be the decoded ciphertext length",
                "a size that is not the ciphertext's",
            );
            assert_failed(
                db.insert_mls_history_link(&MlsHistoryLink {
                    nonce: STANDARD_NO_PAD.encode([1u8; 23]),
                    ..link(&group, 1, &alice, 1, 30, at(0))
                })
                .await,
                "history_link.nonce must be b64 of 24 bytes",
                "a short nonce",
            );
            assert!(stored(&db, &group).await.is_empty());

            let closed = link_group(&db, 0x58, false).await;
            assert_eq!(
                db.insert_mls_history_link(&link(&closed, 1, &alice, 1, 30, at(0)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted,
                "a closed holder still takes late links"
            );
        });
    }

    /// A holder group document's `txn_serial` (Mongo; `None` on Reference)
    async fn group_serial(db: &Database, group: &str) -> Option<i64> {
        #[cfg(feature = "mongodb")]
        if let Some(stored) = super::raw_document(db, "mls_groups", group).await {
            return Some(stored.get_i64("txn_serial").unwrap_or(0));
        }
        let _ = (db, group);
        None
    }

    /// Each refusal case answers exactly as expected, within 3 s
    async fn assert_refusals(
        db: &Database,
        caps: HistoryLinkCaps,
        cases: &[(&MlsHistoryLink, &str)],
    ) {
        for (row, what) in cases {
            let answer = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                insert_capped(db.clone(), (*row).clone(), caps),
            )
            .await
            .unwrap_or_else(|_| panic!("{what}: no answer within 3 s"));
            match *what {
                "identical" => assert_eq!(answer.unwrap(), InsertOutcome::Identical, "{what}"),
                "exists" | "full" => assert_exists(answer, what),
                "user cap" => assert_failed(answer, "history link user byte cap reached", what),
                "group cap" => assert_failed(answer, "history link group byte cap reached", what),
                other => panic!("unknown case {other}"),
            }
        }
    }

    /// The answers that never change (`Identical`, a taken slot, a full
    /// epoch, a reached byte cap) come before any transaction and without
    /// claiming the holder group. Mongo: `txn_serial` does not move, and a
    /// refusal answers at once while another transaction holds the group
    /// (a Text commit or link insert in flight) instead of write-conflicting
    /// with it until the retry budget runs out. Every committed insert still
    /// claims its group exactly once
    ///
    /// Controls: drop the pre-check (the claim comes first again); claim
    /// outside the transaction before the pre-check; off-by-one on the
    /// pre-check's epoch count.
    #[tokio::test]
    async fn history_link_refusals_never_claim_the_holder_group() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            reference_note(&db, "history_link_precheck", "the claim");
            let caps = HistoryLinkCaps {
                group_bytes: 1000,
                user_bytes: 300,
            };
            let insert = |row: MlsHistoryLink| insert_capped(db.clone(), row, caps);

            // A: epoch 2 full (5 x 100), Alice at 300 of 300, A at 700
            let a = link_group(&db, 0x59, true).await;
            for user in 1..=5 {
                assert_eq!(
                    insert(link(&a, 2, &writer(user), 1, 100, at(0)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            for epoch in [3, 4] {
                assert_eq!(
                    insert(link(&a, epoch, &writer(ALICE), 1, 100, at(1)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            // B: at its 1000-byte group cap
            let b = link_group(&db, 0x5f, true).await;
            for (user, bytes) in [(BOB, 300), (CAROL, 300), (DAVE, 300), (EVE, 100)] {
                assert_eq!(
                    insert(link(&b, 1, &writer(user), 1, bytes, at(0)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }

            let identical = link(&a, 2, &writer(BOB), 1, 100, at(9));
            let exists = link(&a, 2, &writer(BOB), 2, 100, at(9));
            let full = link(&a, 2, &writer(6), 1, 17, at(9));
            let over_user = link(&a, 5, &writer(ALICE), 1, 17, at(9));
            let over_group = link(&b, 9, &writer(6), 1, 17, at(9));
            let cases = [
                (&identical, "identical"),
                (&exists, "exists"),
                (&full, "full"),
                (&over_user, "user cap"),
                (&over_group, "group cap"),
            ];

            let serials = (group_serial(&db, &a).await, group_serial(&db, &b).await);
            if is_mongo(&db) {
                assert_eq!(
                    serials,
                    (Some(7), Some(4)),
                    "one claim per committed insert"
                );
            }

            assert_refusals(&db, caps, &cases).await;
            assert_eq!(
                (group_serial(&db, &a).await, group_serial(&db, &b).await),
                serials,
                "no refusal claims its group"
            );

            // The same answers while another transaction holds both groups
            #[cfg(feature = "mongodb")]
            if let Database::MongoDb(mongo) = &db {
                let mut holder = mongo.start_session().await.expect("session");
                holder.start_transaction().await.expect("transaction");
                for group in [&a, &b] {
                    mongo
                        .col::<bson::Document>("mls_groups")
                        .update_one(
                            bson::doc! { "_id": group },
                            bson::doc! { "$inc": { "txn_serial": 1_i64 } },
                        )
                        .session(&mut holder)
                        .await
                        .expect("hold the group");
                }
                assert_refusals(&db, caps, &cases).await;
                holder.abort_transaction().await.expect("abort");
                assert_eq!(
                    (group_serial(&db, &a).await, group_serial(&db, &b).await),
                    serials
                );
            }

            assert_eq!(stored(&db, &a).await.len(), 7, "nothing was written");
            assert_eq!(stored(&db, &b).await.len(), 4, "nothing was written");
        });
    }

    /// A failed precheck read is no early answer: with each precheck read
    /// failing in turn (holder, epoch count, slot), the insert falls
    /// through to its transaction, which stores a row that fits and gives
    /// the answers the precheck would have (`Identical`, a taken slot, a
    /// full epoch). Mongo only: the Reference driver has no precheck
    ///
    /// Control: propagate the precheck read error again.
    #[tokio::test]
    async fn history_link_precheck_read_error_falls_through_to_the_transaction() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            reference_note(&db, "history_link_precheck", "a failed precheck read");
            #[cfg(feature = "mongodb")]
            if is_mongo(&db) {
                use super::super::ops::HISTORY_LINK_PRECHECK_FAULTS as FAULTS;
                let caps = HistoryLinkCaps {
                    group_bytes: 100_000,
                    user_bytes: 100_000,
                };
                let insert = |row: MlsHistoryLink| insert_capped(db.clone(), row, caps);

                for read in 0..3usize {
                    let group = link_group(&db, 0x70 + read as u8, true).await;
                    for user in [BOB, CAROL, DAVE, EVE] {
                        assert_eq!(
                            insert(link(&group, 2, &writer(user), 1, 100, at(0)))
                                .await
                                .unwrap(),
                            InsertOutcome::Inserted
                        );
                    }
                    FAULTS.lock().unwrap().push((group.clone(), read, 0));

                    let row = link(&group, 2, &writer(ALICE), 1, 100, at(1));
                    assert_eq!(
                        insert(row.clone()).await.unwrap(),
                        InsertOutcome::Inserted,
                        "read {read}: a row that fits"
                    );
                    let identical = MlsHistoryLink {
                        created_at: at(9),
                        ..row.clone()
                    };
                    assert_eq!(
                        insert(identical).await.unwrap(),
                        InsertOutcome::Identical,
                        "read {read}: identical"
                    );
                    assert_exists(
                        insert(link(&group, 2, &writer(ALICE), 2, 100, at(9))).await,
                        "a taken slot",
                    );
                    assert_exists(
                        insert(link(&group, 2, &writer(6), 1, 17, at(9))).await,
                        "a full epoch",
                    );

                    let fired = {
                        let mut faults = FAULTS.lock().unwrap();
                        let index = faults
                            .iter()
                            .position(|(armed, at_read, _)| armed == &group && *at_read == read)
                            .expect("the armed fault");
                        faults.remove(index).2
                    };
                    assert_eq!(fired, 4, "read {read}: every precheck hit the fault");
                    let rows = stored(&db, &group).await;
                    assert_eq!(rows.len(), 5, "read {read}");
                    assert!(rows.contains(&row), "read {read}: the row is stored");
                    assert_eq!(
                        group_serial(&db, &group).await,
                        Some(5),
                        "read {read}: one claim per committed insert"
                    );
                }
            }
        });
    }

    /// The running byte sums on a holder group document equal `want` (per
    /// user; the group sum is their total); an empty `want` is no sum
    /// fields at all (Mongo only; a no-op on Reference)
    async fn assert_group_sums(db: &Database, group: &str, want: &BTreeMap<String, i64>) {
        #[cfg(feature = "mongodb")]
        if let Some(stored) = super::raw_document(db, "mls_groups", group).await {
            if want.is_empty() {
                assert!(stored.get("history_link_bytes").is_none(), "{stored:?}");
                assert!(
                    stored.get("history_link_user_bytes").is_none(),
                    "{stored:?}"
                );
                return;
            }
            assert_eq!(
                stored.get_i64("history_link_bytes").ok(),
                Some(want.values().sum::<i64>()),
                "group sum of {group}"
            );
            let users: BTreeMap<String, i64> = stored
                .get_document("history_link_user_bytes")
                .expect("user sums")
                .iter()
                .map(|(user, bytes)| (user.clone(), bytes.as_i64().expect("Int64 sum")))
                .collect();
            assert_eq!(&users, want, "user sums of {group}");
        }
        let _ = (db, group, want);
    }

    fn user_sums(sums: &[(u32, i64)]) -> BTreeMap<String, i64> {
        sums.iter()
            .map(|(user, bytes)| (ulid(*user), *bytes))
            .collect()
    }

    /// The holder group document carries the running byte sums the caps
    /// read (`history_link_bytes`, `history_link_user_bytes.<user>`). After
    /// a mix of inserts, an identical re-insert and every refusal they equal
    /// the sums of the stored rows, and the delete takes them with the rows
    /// (Mongo; on Reference the caps sum the rows, and the stored rows are
    /// checked on both drivers)
    ///
    /// Control: drop the `$inc` of the sums.
    #[tokio::test]
    async fn history_link_group_sums_equal_the_stored_rows() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            reference_note(&db, "history_link_sums", "the sums document");
            let a = link_group(&db, 0x5a, true).await;
            let b = link_group(&db, 0x5b, true).await;
            let caps = HistoryLinkCaps {
                group_bytes: 2000,
                user_bytes: 700,
            };
            let insert = |row: MlsHistoryLink| insert_capped(db.clone(), row, caps);

            for (group, epoch, user, bytes) in [
                (&a, 1, ALICE, 300),
                (&a, 1, BOB, 41),
                (&a, 2, ALICE, 400),
                (&a, 1, CAROL, 17),
                (&a, 1, DAVE, 99),
                (&a, 1, EVE, 18),
                (&b, 1, ALICE, 650),
                (&b, 4, BOB, 33),
            ] {
                assert_eq!(
                    insert(link(group, epoch, &writer(user), 1, bytes, at(0)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            assert_eq!(
                insert(link(&a, 1, &writer(BOB), 1, 41, at(5)))
                    .await
                    .unwrap(),
                InsertOutcome::Identical
            );
            assert_exists(
                insert(link(&a, 1, &writer(BOB), 9, 41, at(5))).await,
                "exists",
            );
            assert_exists(insert(link(&a, 1, &writer(6), 1, 17, at(5))).await, "full");
            assert_failed(
                insert(link(&a, 3, &writer(ALICE), 1, 17, at(5))).await,
                "history link user byte cap reached",
                "user cap",
            );
            assert_failed(
                insert(MlsHistoryLink {
                    size: 50,
                    ..link(&a, 3, &writer(BOB), 1, 51, at(5))
                })
                .await,
                "history link size must be the decoded ciphertext length",
                "an untrue size",
            );
            let refused = refusal(
                insert(link(&group_id(0x5c), 1, &writer(BOB), 1, 17, at(5))).await,
                "unknown group",
            );
            assert!(matches!(refused, ErrorType::NotFound), "{refused:?}");
            // A stores 875 bytes: 1125 more reach the group cap exactly
            for (user, bytes) in [(BOB, 600), (CAROL, 525)] {
                assert_eq!(
                    insert(link(&a, 3, &writer(user), 4, bytes, at(6)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            assert_failed(
                insert(link(&a, 4, &writer(DAVE), 1, 17, at(7))).await,
                "history link group byte cap reached",
                "group cap",
            );

            let want_a = user_sums(&[
                (ALICE, 700),
                (BOB, 641),
                (CAROL, 542),
                (DAVE, 99),
                (EVE, 18),
            ]);
            let want_b = user_sums(&[(ALICE, 650), (BOB, 33)]);
            assert_eq!(want_a.values().sum::<i64>(), 2000);
            for (group, want) in [(&a, &want_a), (&b, &want_b)] {
                let mut rows = BTreeMap::<String, i64>::new();
                for row in stored(&db, group).await {
                    *rows.entry(row.writer_user_id).or_default() += row.size;
                }
                assert_eq!(&rows, want, "the stored rows of {group}");
                assert_group_sums(&db, group, want).await;
            }

            // The delete takes A's sums with its rows: A starts over (650
            // would pass neither cap on the old sums)
            db.delete_mls_history_links_for_group(&a).await.unwrap();
            assert_group_sums(&db, &a, &BTreeMap::new()).await;
            assert_eq!(
                insert(link(&a, 1, &writer(DAVE), 5, 650, at(8)))
                    .await
                    .unwrap(),
                InsertOutcome::Inserted
            );
            assert_group_sums(&db, &a, &user_sums(&[(DAVE, 650)])).await;
            assert_group_sums(&db, &b, &want_b).await;
        });
    }

    /// Mongo sorts the page on `epoch` only (index-backed) and orders each
    /// epoch's rows by `created_at`, then the writer user, in Rust. An epoch
    /// whose rows straddle the page limit is dropped whole, and rows stored
    /// in an order other than the page order come back in the page order,
    /// the same on both drivers
    ///
    /// Control: drop the in-Rust within-epoch sort.
    #[tokio::test]
    async fn history_link_fetch_trims_an_epoch_straddling_the_page_limit() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let group = link_group(&db, 0x5d, true).await;
            // Stored in an order other than the page order in each epoch
            for (epoch, user, ms) in [
                (6, ALICE, 5),
                (6, BOB, 3),
                (5, CAROL, 9),
                (5, ALICE, 7),
                (5, EVE, 7),
                (5, BOB, 1),
                (5, DAVE, 4),
                (4, ALICE, 0),
            ] {
                assert_eq!(
                    db.insert_mls_history_link(&link(&group, epoch, &writer(user), 1, 20, at(ms)))
                        .await
                        .unwrap(),
                    InsertOutcome::Inserted
                );
            }
            let six = vec![entry(6, BOB), entry(6, ALICE)];
            let five = vec![
                entry(5, BOB),
                entry(5, DAVE),
                entry(5, ALICE),
                entry(5, EVE),
                entry(5, CAROL),
            ];
            let four = vec![entry(4, ALICE)];

            // 5 and 6 rows: epoch 5 straddles the limit (the row past the
            // page is one of its own)
            assert_eq!(page(&db, &group, None, 5).await, six);
            assert_eq!(page(&db, &group, None, 6).await, six);
            // 7 rows: epoch 5 fits whole; the row past the page is epoch 4
            assert_eq!(
                page(&db, &group, None, 7).await,
                [six.clone(), five.clone()].concat()
            );
            assert_eq!(
                page(&db, &group, None, 8).await,
                [six.clone(), five.clone(), four.clone()].concat()
            );
            assert_eq!(page(&db, &group, Some(6), 5).await, five);
            assert_eq!(page(&db, &group, Some(5), 5).await, four);
            assert!(page(&db, &group, Some(4), 5).await.is_empty());
        });
    }

    /// Mongo explain: the epoch count and the page fetch (the filter and
    /// sort the driver sends) are served by `history_links_by_holder`, with
    /// no collection scan and no blocking sort
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn history_link_count_and_fetch_use_the_holder_index() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");
            let Database::MongoDb(mongo) = &db else {
                eprintln!("NOTE history_link_explain: Mongo only");
                return;
            };
            let group = link_group(&db, 0x5e, true).await;
            for epoch in 0..20 {
                for user in 1..=3 {
                    insert_raw_link(&db, &link(&group, epoch, &writer(user), 1, 20, at(0))).await;
                }
            }

            fn plan_names(value: &bson::Bson, out: &mut Vec<String>) {
                match value {
                    bson::Bson::Document(document) => {
                        for (key, value) in document {
                            if let (true, bson::Bson::String(name)) =
                                (key == "stage" || key == "indexName", value)
                            {
                                out.push(name.clone());
                            }
                            plan_names(value, out);
                        }
                    }
                    bson::Bson::Array(values) => {
                        for value in values {
                            plan_names(value, out);
                        }
                    }
                    _ => {}
                }
            }
            async fn winning_plan(mongo: &crate::MongoDb, command: bson::Document) -> Vec<String> {
                let explained = mongo
                    .db()
                    .run_command(bson::doc! { "explain": command, "verbosity": "queryPlanner" })
                    .await
                    .expect("explain");
                // A find, or an aggregate pushed down whole, answers with
                // `queryPlanner`; otherwise its first stage is the `$cursor`
                let planner = match explained.get_document("queryPlanner") {
                    Ok(planner) => planner.clone(),
                    Err(_) => explained
                        .get_array("stages")
                        .expect("stages")
                        .first()
                        .and_then(|stage| stage.as_document())
                        .and_then(|stage| stage.get_document("$cursor").ok())
                        .and_then(|cursor| cursor.get_document("queryPlanner").ok())
                        .expect("queryPlanner")
                        .clone(),
                };
                let mut out = Vec::new();
                plan_names(planner.get("winningPlan").expect("winningPlan"), &mut out);
                out
            }

            let fetch = winning_plan(
                mongo,
                bson::doc! {
                    "find": "mls_history_links",
                    "filter": { "group_id": &group, "epoch": { "$lt": 15_i64 } },
                    "sort": { "epoch": -1 },
                    "limit": 6_i64,
                },
            )
            .await;
            eprintln!("explain fetch: {fetch:?}");
            assert!(
                fetch.iter().any(|name| name == "history_links_by_holder"),
                "{fetch:?}"
            );
            assert!(
                !fetch
                    .iter()
                    .any(|name| name == "COLLSCAN" || name == "SORT"),
                "{fetch:?}"
            );

            let count = winning_plan(
                mongo,
                bson::doc! {
                    "aggregate": "mls_history_links",
                    "pipeline": [
                        { "$match": { "group_id": &group, "epoch": 7_i64 } },
                        { "$group": { "_id": 1_i32, "n": { "$sum": 1_i32 } } },
                    ],
                    "cursor": {},
                },
            )
            .await;
            eprintln!("explain count: {count:?}");
            assert!(
                count.iter().any(|name| name == "history_links_by_holder"),
                "{count:?}"
            );
            assert!(!count.iter().any(|name| name == "COLLSCAN"), "{count:?}");
        });
    }
}
