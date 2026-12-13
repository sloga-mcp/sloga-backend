use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{UploadPartRecord, UploadSession};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

#[async_trait]
pub trait AbstractUploadSessions: Sync + Send {
    /// Insert a freshly created session.
    ///
    /// The per-user open-session cap is enforced by the caller via
    /// [`Self::count_active_upload_sessions_for_user`] — a lost race there
    /// admits at most one extra session, which the cap tolerates (it is a
    /// resource guard, not an invariant).
    async fn insert_upload_session(&self, session: &UploadSession) -> Result<()>;

    /// Fetch a session by id, NotFound if it is gone.
    async fn fetch_upload_session(&self, id: &str) -> Result<UploadSession>;

    /// The session whose frozen `path` is exactly `path` (any kind, any
    /// state), `None` if there is none. For the orphan-multipart sweep,
    /// which owns an in-progress upload only through its session. Served
    /// on Mongo by `upload_sessions_path` (the `<= 87` migration block).
    async fn fetch_upload_session_by_path(&self, path: &str) -> Result<Option<UploadSession>>;

    /// How many non-terminal (`Pending`/`Completing`) sessions a user holds,
    /// of every kind: the per-user cap is one budget for the plaintext and
    /// both E2EE kinds.
    async fn count_active_upload_sessions_for_user(&self, uploader_id: &str) -> Result<u64>;

    /// ATOMICALLY claim a part index for one in-flight PUT.
    ///
    /// Succeeds only while the session is `Pending` AND the index has no
    /// claim fresher than `stale_cutoff` (a crashed PUT's claim ages out and
    /// becomes stealable). Returns the post-claim session, or `None` when
    /// the claim was refused — the caller re-fetches to distinguish "another
    /// PUT is in flight" from "state changed" for its error message.
    async fn try_claim_upload_part(
        &self,
        id: &str,
        part_key: &str,
        claimed_at: Timestamp,
        stale_cutoff: Timestamp,
    ) -> Result<Option<UploadSession>>;

    /// Record a part (etag + plaintext sha256 + size) and release its claim
    /// in one write. For part 1, `head_b64` carries the sniff bytes.
    ///
    /// Filtered on `state == Pending`, so a PUT that raced past a
    /// `complete`/abort cannot record anything afterwards — returns whether
    /// the write happened.
    async fn record_upload_part(
        &self,
        id: &str,
        part_key: &str,
        record: &UploadPartRecord,
        head_b64: Option<&str>,
    ) -> Result<bool>;

    /// Release a claim without recording (the PUT failed).
    async fn release_upload_part_claim(&self, id: &str, part_key: &str) -> Result<()>;

    /// The `Pending -> Completing` compare-and-set. Requires `in_flight`
    /// empty (no PUT may straddle completion) and persists the composite
    /// hash so a crashed `complete` can be resolved from the row alone.
    /// Returns the post-CAS session, or `None` if the CAS did not apply.
    async fn begin_upload_session_complete(
        &self,
        id: &str,
        composite_hash: &str,
    ) -> Result<Option<UploadSession>>;

    /// The `Completing -> Pending` rollback, clearing the composite hash.
    ///
    /// ONLY sound while `complete_multipart_upload` has provably not
    /// succeeded (the multipart upload still exists and no object is at the
    /// path) — after S3-complete, rolling back would strand an assembled
    /// object no pruner can see. Returns whether the row was still
    /// `Completing`.
    async fn revert_upload_session_to_pending(&self, id: &str) -> Result<bool>;

    /// Stamp terminal success and the minted file id. A retried `complete`
    /// returns this id instead of failing.
    async fn set_upload_session_completed(&self, id: &str, file_id: &str) -> Result<()>;

    /// Flip a `Pending` session to `Aborted` (user cancel). The DELETE
    /// handler does ONLY this state flip — the sweep performs the S3 abort
    /// with its retry semantics. Returns whether the row was `Pending`
    /// (a `Completing` session cannot be user-aborted; let `complete`
    /// resolve).
    async fn set_upload_session_aborted(&self, id: &str) -> Result<bool>;

    /// Sessions whose `expires_at` has passed, any state — the sweep
    /// branches on state to resolve each.
    async fn fetch_expired_upload_sessions(&self, before: Timestamp) -> Result<Vec<UploadSession>>;

    /// `(id, total_size)` of every open (`Pending`/`Completing`) session of
    /// kind `E2ee` a user holds, ascending by id — the open-session half of
    /// the DM storage budget. Expiry is not a condition: a session holds
    /// its bytes until it is reaped. A row that does not decode is an
    /// error, never a smaller list.
    async fn fetch_open_e2ee_session_sizes_for_user(
        &self,
        uploader_id: &str,
    ) -> Result<Vec<(String, i64)>>;

    /// What the reaper visits: every session whose `expires_at` is before
    /// `now` (any kind, any state), plus every live `ProtectedChannel`
    /// session that is `Pending` or `Completing` (its reserved row can be
    /// released before the session expires). A live session of another
    /// kind, or a live terminal one, is not listed.
    async fn fetch_reapable_upload_sessions(&self, now: Timestamp) -> Result<Vec<UploadSession>>;

    /// Remove a session row.
    async fn delete_upload_session(&self, id: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::AbstractUploadSessions;
    use crate::{
        Database, E2EEBlobRecipient, UploadPartRecord, UploadSession, UploadSessionKind,
        UploadSessionState,
    };
    use iso8601_timestamp::{Duration, Timestamp};

    fn session(uploader_id: &str) -> UploadSession {
        UploadSession::new(
            uploader_id.to_string(),
            "attachments".to_string(),
            "big.bin".to_string(),
            "application/octet-stream".to_string(),
            100,
            40,
            "revolt-uploads".to_string(),
            "s3-upload-id".to_string(),
            "bm9uY2U3Nzc=".to_string(),
        )
    }

    fn record(size: i64, marker: &str) -> UploadPartRecord {
        UploadPartRecord {
            size,
            etag: format!("etag-{marker}"),
            sha256: format!("sha-{marker}"),
        }
    }

    #[tokio::test]
    async fn round_trip_with_string_keyed_maps() {
        database_test!(|db| async move {
            let mut row = session("01USER000000000000000000000");
            row.parts
                .insert(UploadSession::part_key(1), record(40, "one"));
            row.in_flight
                .insert(UploadSession::part_key(2), Timestamp::now_utc());
            row.head_b64 = "aGVhZA==".to_string();
            db.insert_upload_session(&row).await.unwrap();

            let fetched = db.fetch_upload_session(&row.id).await.unwrap();
            assert_eq!(fetched.id, row.id);
            assert_eq!(fetched.state, UploadSessionState::Pending);
            assert_eq!(fetched.total_size, 100);
            assert_eq!(fetched.chunk_size, 40);
            assert_eq!(fetched.total_parts(), 3);
            assert_eq!(fetched.expected_part_size(3), Some(20));
            assert_eq!(fetched.expected_part_size(4), None);
            assert_eq!(fetched.parts.len(), 1);
            assert_eq!(fetched.parts["1"].etag, "etag-one");
            assert!(fetched.in_flight.contains_key("2"));
            assert_eq!(fetched.head_b64, "aGVhZA==");
            assert_eq!(fetched.composite_hash, None);
            assert_eq!(fetched.file_id, None);
        });
    }

    #[tokio::test]
    async fn claim_is_exclusive_until_stale() {
        database_test!(|db| async move {
            let row = session("01USER000000000000000000000");
            db.insert_upload_session(&row).await.unwrap();

            let now = Timestamp::now_utc();
            let stale_cutoff = now - Duration::minutes(10);

            // First claim wins, second is refused while fresh
            assert!(db
                .try_claim_upload_part(&row.id, "1", now, stale_cutoff)
                .await
                .unwrap()
                .is_some());
            assert!(db
                .try_claim_upload_part(&row.id, "1", now, stale_cutoff)
                .await
                .unwrap()
                .is_none());

            // A different index is unaffected
            assert!(db
                .try_claim_upload_part(&row.id, "2", now, stale_cutoff)
                .await
                .unwrap()
                .is_some());

            // Release makes it claimable again
            db.release_upload_part_claim(&row.id, "1").await.unwrap();
            assert!(db
                .try_claim_upload_part(&row.id, "1", now, stale_cutoff)
                .await
                .unwrap()
                .is_some());

            // A claim older than the cutoff is stealable
            let future_cutoff = now + Duration::minutes(1);
            assert!(db
                .try_claim_upload_part(&row.id, "1", now, future_cutoff)
                .await
                .unwrap()
                .is_some());
        });
    }

    #[tokio::test]
    async fn record_only_while_pending() {
        database_test!(|db| async move {
            let row = session("01USER000000000000000000000");
            db.insert_upload_session(&row).await.unwrap();

            let now = Timestamp::now_utc();
            let cutoff = now - Duration::minutes(10);
            db.try_claim_upload_part(&row.id, "1", now, cutoff)
                .await
                .unwrap()
                .unwrap();
            assert!(db
                .record_upload_part(&row.id, "1", &record(40, "one"), Some("aGVhZA=="))
                .await
                .unwrap());

            let fetched = db.fetch_upload_session(&row.id).await.unwrap();
            assert_eq!(fetched.parts["1"].sha256, "sha-one");
            assert!(fetched.in_flight.is_empty(), "record must release the claim");
            assert_eq!(fetched.head_b64, "aGVhZA==");

            // Aborted sessions accept nothing
            assert!(db.set_upload_session_aborted(&row.id).await.unwrap());
            assert!(!db
                .record_upload_part(&row.id, "2", &record(40, "two"), None)
                .await
                .unwrap());
            assert!(db
                .try_claim_upload_part(&row.id, "2", now, cutoff)
                .await
                .unwrap()
                .is_none());
        });
    }

    #[tokio::test]
    async fn complete_cas_requires_quiesced_session() {
        database_test!(|db| async move {
            let row = session("01USER000000000000000000000");
            db.insert_upload_session(&row).await.unwrap();

            let now = Timestamp::now_utc();
            let cutoff = now - Duration::minutes(10);

            // In-flight claim blocks the CAS
            db.try_claim_upload_part(&row.id, "1", now, cutoff)
                .await
                .unwrap()
                .unwrap();
            assert!(db
                .begin_upload_session_complete(&row.id, "composite")
                .await
                .unwrap()
                .is_none());

            db.release_upload_part_claim(&row.id, "1").await.unwrap();
            let completing = db
                .begin_upload_session_complete(&row.id, "composite")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(completing.state, UploadSessionState::Completing);
            assert_eq!(completing.composite_hash.as_deref(), Some("composite"));

            // Second CAS is refused (already Completing) — the owner's retry
            // path goes through the re-entrancy protocol instead
            assert!(db
                .begin_upload_session_complete(&row.id, "composite")
                .await
                .unwrap()
                .is_none());

            // A Completing session cannot be user-aborted
            assert!(!db.set_upload_session_aborted(&row.id).await.unwrap());

            // Rollback (pre-S3-complete only) clears the hash and re-arms
            assert!(db.revert_upload_session_to_pending(&row.id).await.unwrap());
            let reverted = db.fetch_upload_session(&row.id).await.unwrap();
            assert_eq!(reverted.state, UploadSessionState::Pending);
            assert_eq!(reverted.composite_hash, None);
            assert!(!db.revert_upload_session_to_pending(&row.id).await.unwrap());

            // Complete for real
            db.begin_upload_session_complete(&row.id, "composite")
                .await
                .unwrap()
                .unwrap();
            db.set_upload_session_completed(&row.id, "FILE0001")
                .await
                .unwrap();
            let done = db.fetch_upload_session(&row.id).await.unwrap();
            assert_eq!(done.state, UploadSessionState::Completed);
            assert_eq!(done.file_id.as_deref(), Some("FILE0001"));
        });
    }

    #[tokio::test]
    async fn active_count_and_expiry_sweep() {
        database_test!(|db| async move {
            let user = "01USER000000000000000000000";
            let other = "01OTHER00000000000000000000";

            let one = session(user);
            let two = session(user);
            let theirs = session(other);
            db.insert_upload_session(&one).await.unwrap();
            db.insert_upload_session(&two).await.unwrap();
            db.insert_upload_session(&theirs).await.unwrap();

            assert_eq!(
                db.count_active_upload_sessions_for_user(user).await.unwrap(),
                2
            );

            // Terminal states stop counting
            assert!(db.set_upload_session_aborted(&two.id).await.unwrap());
            assert_eq!(
                db.count_active_upload_sessions_for_user(user).await.unwrap(),
                1
            );

            // Nothing expired yet
            assert!(db
                .fetch_expired_upload_sessions(Timestamp::now_utc())
                .await
                .unwrap()
                .is_empty());

            // Far-future cutoff sees everything, any state
            let expired = db
                .fetch_expired_upload_sessions(Timestamp::now_utc() + Duration::hours(72))
                .await
                .unwrap();
            assert_eq!(expired.len(), 3);

            db.delete_upload_session(&one.id).await.unwrap();
            assert!(matches!(
                db.fetch_upload_session(&one.id).await,
                Err(err) if matches!(err.error_type, revolt_result::ErrorType::NotFound)
            ));
        });
    }

    // -----------------------------------------------------------------------
    // Phase 4 slice 2: session kinds
    // -----------------------------------------------------------------------

    const CHANNEL: &str = "01PROTCHANNEL000000000000A";
    const BLOB: &str = "01PROTBLOB0000000000000000";
    const DEVICE: &str = "00000000000000000000000000000001";

    fn e2ee_kind() -> UploadSessionKind {
        UploadSessionKind::E2ee {
            sender_device_id: DEVICE.to_string(),
            recipients: vec![E2EEBlobRecipient {
                user_id: "01BOB0000000000000000000000".to_string(),
                device_id: "00000000000000000000000000000002".to_string(),
                fetched: false,
                served: 0,
            }],
        }
    }

    fn protected_kind() -> UploadSessionKind {
        UploadSessionKind::ProtectedChannel {
            channel_id: CHANNEL.to_string(),
            server_id: "01PROTSERVER0000000000000A".to_string(),
            blob_id: BLOB.to_string(),
            sender_device_id: DEVICE.to_string(),
        }
    }

    fn e2ee_session(uploader_id: &str, kind: UploadSessionKind) -> UploadSession {
        let mut row = UploadSession::new_e2ee(
            uploader_id.to_string(),
            kind,
            100,
            40,
            "revolt-uploads".to_string(),
            Duration::hours(48),
        );
        row.s3_upload_id = format!("mpu-{}", row.id);
        row
    }

    /// Store `row` as a build from before `kind` existed wrote it
    async fn put_without_kind(db: &Database, row: &UploadSession) {
        let mut value = serde_json::to_value(row).unwrap();
        value.as_object_mut().unwrap().remove("kind");
        match db {
            Database::Reference(reference) => {
                let old: UploadSession = serde_json::from_value(value).unwrap();
                reference
                    .upload_sessions
                    .lock()
                    .await
                    .insert(old.id.clone(), old);
            }
            // The typed insert (Int64 timestamps, as every write stores
            // them), then the field taken off the stored document
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                mongo
                    .col::<UploadSession>("upload_sessions")
                    .insert_one(row)
                    .await
                    .unwrap();
                let result = mongo
                    .col::<bson::Document>("upload_sessions")
                    .update_one(
                        bson::doc! { "_id": &row.id },
                        bson::doc! { "$unset": { "kind": "" } },
                    )
                    .await
                    .unwrap();
                assert_eq!(result.modified_count, 1);
            }
        }
    }

    /// A row written before `kind` existed reads as `Attachment` through
    /// every read, and the sweep still sees it
    #[tokio::test]
    async fn kind_defaults_to_attachment_on_old_rows() {
        database_test!(|db| async move {
            let mut old = session("01USER000000000000000000000");
            old.expires_at = Timestamp::UNIX_EPOCH;
            put_without_kind(&db, &old).await;

            let fetched = db.fetch_upload_session(&old.id).await.unwrap();
            assert_eq!(fetched.kind, UploadSessionKind::Attachment);
            assert_eq!(fetched.path, format!("chunked/{}", old.id));
            assert!(!fetched.is_owned_by_device("01USER000000000000000000000", DEVICE));

            let by_path = db
                .fetch_upload_session_by_path(&old.path)
                .await
                .unwrap()
                .expect("the old row by its path");
            assert_eq!(by_path.kind, UploadSessionKind::Attachment);

            let expired = db
                .fetch_expired_upload_sessions(Timestamp::now_utc())
                .await
                .unwrap();
            assert_eq!(expired.len(), 1);
            assert_eq!(expired[0].kind, UploadSessionKind::Attachment);

            // Serde names are the bare variant names
            assert_eq!(UploadSessionKind::default(), UploadSessionKind::Attachment);
            assert_eq!(
                serde_json::to_value(UploadSessionKind::Attachment).unwrap(),
                "Attachment"
            );
        });
    }

    /// All three kinds round-trip, in the stored shape the Mongo filters
    /// assume: `Attachment` a string, the others a one-key document named
    /// `as_variant_str()`
    #[tokio::test]
    async fn kind_round_trips_all_three() {
        database_test!(|db| async move {
            let user = "01USER000000000000000000000";
            let rows = [
                session(user),
                e2ee_session(user, e2ee_kind()),
                e2ee_session(user, protected_kind()),
            ];
            for row in &rows {
                db.insert_upload_session(row).await.unwrap();
            }
            for row in &rows {
                // Timestamps come back at stored precision; the rest exactly
                let fetched = db.fetch_upload_session(&row.id).await.unwrap();
                assert_eq!(fetched.kind, row.kind);
                assert_eq!(fetched.path, row.path);
                assert_eq!(fetched.tag, row.tag);
                assert_eq!(fetched.s3_upload_id, row.s3_upload_id);
                assert_eq!(fetched.uploader_id, row.uploader_id);

                let value = serde_json::to_value(&row.kind).unwrap();
                match &row.kind {
                    UploadSessionKind::Attachment => {
                        assert_eq!(value, row.kind.as_variant_str())
                    }
                    _ => {
                        let object = value.as_object().unwrap();
                        assert_eq!(object.len(), 1);
                        assert!(object.contains_key(row.kind.as_variant_str()));
                    }
                }

                #[cfg(feature = "mongodb")]
                if let Database::MongoDb(mongo) = &db {
                    let stored = mongo
                        .col::<bson::Document>("upload_sessions")
                        .find_one(bson::doc! { "_id": &row.id })
                        .await
                        .unwrap()
                        .unwrap();
                    match &row.kind {
                        UploadSessionKind::Attachment => {
                            assert_eq!(stored.get_str("kind").unwrap(), "Attachment")
                        }
                        kind => assert!(stored
                            .get_document("kind")
                            .unwrap()
                            .contains_key(kind.as_variant_str())),
                    }
                    // The documented plaintext filter selects exactly the
                    // Attachment row
                    let plaintext = mongo
                        .col::<bson::Document>("upload_sessions")
                        .count_documents(bson::doc! {
                            "_id": &row.id,
                            "$or": [
                                { "kind": { "$exists": false } },
                                { "kind": "Attachment" }
                            ]
                        })
                        .await
                        .unwrap();
                    assert_eq!(
                        plaintext == 1,
                        row.kind == UploadSessionKind::Attachment,
                        "{:?}",
                        row.kind
                    );
                }
            }
        });
    }

    /// `new_e2ee` freezes the path its kind names, takes the tier TTL and
    /// carries none of the plaintext pipeline's fields; ownership needs the
    /// uploader AND the kind's device
    #[tokio::test]
    async fn new_e2ee_freezes_path_per_kind() {
        database_test!(|db| async move {
            let user = "01USER000000000000000000000";
            let dm = UploadSession::new_e2ee(
                user.to_string(),
                e2ee_kind(),
                5_000_076_316,
                33_554_432,
                "revolt-uploads".to_string(),
                Duration::hours(144),
            );
            assert_eq!(dm.path, format!("e2ee_chunked/{}", dm.id));
            assert!(dm.path.starts_with(crate::E2EE_CHUNKED_PREFIX));
            assert_eq!(dm.path, UploadSession::path_for(&dm.kind, &dm.id));
            assert_eq!(dm.tag, "e2ee");
            assert_eq!(
                dm.expires_at.duration_since(dm.created_at),
                Duration::hours(144)
            );

            let pc = UploadSession::new_e2ee(
                user.to_string(),
                protected_kind(),
                5_000_076_316,
                33_554_432,
                "revolt-uploads".to_string(),
                Duration::hours(48),
            );
            assert_eq!(pc.path, format!("e2ee_pc/{CHANNEL}/{BLOB}"));
            assert_eq!(
                pc.path,
                crate::ProtectedChannelBlob::object_path(CHANNEL, BLOB)
            );
            assert_eq!(pc.tag, "protected");
            assert_eq!(
                pc.expires_at.duration_since(pc.created_at),
                Duration::hours(48)
            );

            assert_eq!(
                UploadSession::path_for(&UploadSessionKind::Attachment, "X"),
                "chunked/X"
            );

            for row in [&dm, &pc] {
                assert_eq!(row.state, UploadSessionState::Pending);
                assert_eq!(row.filename, "");
                assert_eq!(row.declared_content_type, "");
                assert_eq!(row.nonce_prefix, "");
                assert_eq!(row.head_b64, "");
                assert_eq!(row.key_id, None);
                assert_eq!(row.s3_upload_id, "");
                assert_eq!(row.total_parts(), 150);

                assert!(row.is_owned_by_device(user, DEVICE));
                assert!(!row.is_owned_by_device(user, "00000000000000000000000000000002"));
                assert!(!row.is_owned_by_device("01OTHER00000000000000000000", DEVICE));
            }

            // The path is stored as frozen and never re-derived on read
            let mut stored = pc.clone();
            stored.s3_upload_id = "mpu".to_string();
            db.insert_upload_session(&stored).await.unwrap();
            let fetched = db.fetch_upload_session(&stored.id).await.unwrap();
            assert_eq!(fetched.path, pc.path);
            assert_eq!(fetched.kind, pc.kind);

            // The plaintext constructor is unchanged
            let plain = session(user);
            assert_eq!(plain.kind, UploadSessionKind::Attachment);
            assert_eq!(plain.path, format!("chunked/{}", plain.id));
            assert_eq!(plain.tag, "attachments");
            assert!(!plain.is_owned_by_device(user, DEVICE));
        });
    }

    /// The open-session cap counts every kind together
    #[tokio::test]
    async fn active_count_shared_across_kinds() {
        database_test!(|db| async move {
            let user = "01USER000000000000000000000";
            let plain = session(user);
            let dm = e2ee_session(user, e2ee_kind());
            let pc = e2ee_session(user, protected_kind());
            for row in [&plain, &dm, &pc] {
                db.insert_upload_session(row).await.unwrap();
            }
            db.insert_upload_session(&e2ee_session("01OTHER00000000000000000000", e2ee_kind()))
                .await
                .unwrap();
            assert_eq!(
                db.count_active_upload_sessions_for_user(user)
                    .await
                    .unwrap(),
                3
            );

            // Completing still counts; terminal states of any kind do not
            db.begin_upload_session_complete(&dm.id, &dm.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                db.count_active_upload_sessions_for_user(user)
                    .await
                    .unwrap(),
                3
            );
            assert!(db.set_upload_session_aborted(&pc.id).await.unwrap());
            db.set_upload_session_completed(&dm.id, &dm.id)
                .await
                .unwrap();
            assert_eq!(
                db.count_active_upload_sessions_for_user(user)
                    .await
                    .unwrap(),
                1
            );
        });
    }

    /// The lookup by path is an exact match: no prefix, no extension, no
    /// other kind's path for the same id
    #[tokio::test]
    async fn fetch_by_path_exact_only() {
        database_test!(|db| async move {
            let user = "01USER000000000000000000000";
            let plain = session(user);
            let dm = e2ee_session(user, e2ee_kind());
            let pc = e2ee_session(user, protected_kind());
            for row in [&plain, &dm, &pc] {
                db.insert_upload_session(row).await.unwrap();
            }

            for row in [&plain, &dm, &pc] {
                let found = db
                    .fetch_upload_session_by_path(&row.path)
                    .await
                    .unwrap()
                    .expect("the session at its path");
                assert_eq!(found.id, row.id);
                assert_eq!(found.s3_upload_id, row.s3_upload_id);
            }

            for miss in [
                String::new(),
                "e2ee_chunked/".to_string(),
                "e2ee_pc/".to_string(),
                "chunked/".to_string(),
                dm.path[..dm.path.len() - 1].to_string(),
                format!("{}X", dm.path),
                format!("{}/", pc.path),
                format!("chunked/{}", dm.id),
                format!("e2ee_chunked/{}", plain.id),
                dm.path.to_lowercase(),
                dm.id.clone(),
                ".*".to_string(),
            ] {
                assert!(
                    db.fetch_upload_session_by_path(&miss)
                        .await
                        .unwrap()
                        .is_none(),
                    "{miss:?}"
                );
            }

            // Any state: an aborted session still owns its path
            assert!(db.set_upload_session_aborted(&dm.id).await.unwrap());
            assert_eq!(
                db.fetch_upload_session_by_path(&dm.path)
                    .await
                    .unwrap()
                    .map(|row| row.state),
                Some(UploadSessionState::Aborted)
            );
        });
    }

    // -----------------------------------------------------------------------
    // Phase 4 slice 3: budget and reaper listings
    // -----------------------------------------------------------------------

    /// A protected kind with its own blob, so every session has its own path
    fn protected_kind_for(blob: u32) -> UploadSessionKind {
        UploadSessionKind::ProtectedChannel {
            channel_id: CHANNEL.to_string(),
            server_id: "01PROTSERVER0000000000000A".to_string(),
            blob_id: format!("01PROTBLOB{blob:016}"),
            sender_device_id: DEVICE.to_string(),
        }
    }

    /// A session of `kind` (`None` is the plaintext kind) stored in `state`
    /// with the given size and expiry
    fn staged(
        uploader_id: &str,
        kind: Option<UploadSessionKind>,
        state: UploadSessionState,
        total_size: i64,
        expires_at: Timestamp,
    ) -> UploadSession {
        let mut row = match kind {
            Some(kind) => e2ee_session(uploader_id, kind),
            None => session(uploader_id),
        };
        row.state = state;
        row.total_size = total_size;
        row.expires_at = expires_at;
        row
    }

    /// Only the caller's `E2ee` sessions that are `Pending` or `Completing`
    /// are listed, each with its own size; expiry does not take one off
    #[tokio::test]
    async fn open_e2ee_sizes_list_pending_and_completing_only() {
        database_test!(|db| async move {
            use UploadSessionState::{Aborted, Completed, Completing, Pending};

            let user = "01USER000000000000000000000";
            let other = "01OTHER00000000000000000000";
            let now = Timestamp::UNIX_EPOCH + Duration::days(20_000);
            let past = now - Duration::hours(1);
            let future = now + Duration::hours(1);

            let pending = staged(user, Some(e2ee_kind()), Pending, 100, future);
            let completing = staged(user, Some(e2ee_kind()), Completing, 250, future);
            let overdue = staged(user, Some(e2ee_kind()), Pending, 7, past);
            let theirs = staged(other, Some(e2ee_kind()), Pending, 64_000, future);
            let unlisted = [
                staged(user, Some(e2ee_kind()), Aborted, 1_000, future),
                staged(user, Some(e2ee_kind()), Completed, 2_000, future),
                staged(user, None, Pending, 4_000, future),
                staged(user, None, Completing, 8_000, future),
                staged(user, Some(protected_kind_for(1)), Pending, 16_000, future),
                staged(user, Some(protected_kind_for(2)), Completing, 32_000, future),
            ];
            for row in [&pending, &completing, &overdue, &theirs] {
                db.insert_upload_session(row).await.unwrap();
            }
            for row in &unlisted {
                db.insert_upload_session(row).await.unwrap();
            }
            // A row from before `kind` existed is a plaintext session
            put_without_kind(&db, &staged(user, None, Pending, 128_000, future)).await;

            let mut expected: Vec<(String, i64)> = vec![
                (pending.id.clone(), 100),
                (completing.id.clone(), 250),
                (overdue.id.clone(), 7),
            ];
            expected.sort();
            assert_eq!(
                db.fetch_open_e2ee_session_sizes_for_user(user)
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                db.fetch_open_e2ee_session_sizes_for_user(other)
                    .await
                    .unwrap(),
                vec![(theirs.id.clone(), 64_000_i64)]
            );
            assert!(db
                .fetch_open_e2ee_session_sizes_for_user("01NOBODY0000000000000000000")
                .await
                .unwrap()
                .is_empty());

            // A session leaves the list when the real writes make it terminal
            assert!(db.set_upload_session_aborted(&overdue.id).await.unwrap());
            db.set_upload_session_completed(&completing.id, &completing.id)
                .await
                .unwrap();
            assert_eq!(
                db.fetch_open_e2ee_session_sizes_for_user(user)
                    .await
                    .unwrap(),
                vec![(pending.id.clone(), 100_i64)]
            );

            // And joins it at the Pending -> Completing flip, still once
            db.begin_upload_session_complete(&pending.id, "composite")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                db.fetch_open_e2ee_session_sizes_for_user(user)
                    .await
                    .unwrap(),
                vec![(pending.id.clone(), 100_i64)]
            );
        });
    }

    /// The reaper's listing: everything expired, plus a live protected
    /// session that is still open. Nothing else that is live.
    #[tokio::test]
    async fn reapable_listing_is_expired_or_live_protected() {
        database_test!(|db| async move {
            use UploadSessionState::{Aborted, Completed, Completing, Pending};

            let user = "01USER000000000000000000000";
            let now = Timestamp::UNIX_EPOCH + Duration::days(20_000);
            let past = now - Duration::hours(1);
            let future = now + Duration::hours(1);

            let dm = || Some(e2ee_kind());
            let pc = |blob: u32| Some(protected_kind_for(blob));

            // (label, row, listed at `now`)
            let cases = vec![
                ("expired plaintext pending", staged(user, None, Pending, 100, past), true),
                ("expired plaintext completed", staged(user, None, Completed, 100, past), true),
                ("expired dm pending", staged(user, dm(), Pending, 100, past), true),
                ("expired dm completing", staged(user, dm(), Completing, 100, past), true),
                ("expired dm aborted", staged(user, dm(), Aborted, 100, past), true),
                ("expired protected pending", staged(user, pc(1), Pending, 100, past), true),
                ("expired protected completed", staged(user, pc(2), Completed, 100, past), true),
                ("expired protected aborted", staged(user, pc(3), Aborted, 100, past), true),
                ("live protected pending", staged(user, pc(4), Pending, 100, future), true),
                ("live protected completing", staged(user, pc(5), Completing, 100, future), true),
                ("live protected aborted", staged(user, pc(6), Aborted, 100, future), false),
                ("live protected completed", staged(user, pc(7), Completed, 100, future), false),
                ("live plaintext pending", staged(user, None, Pending, 100, future), false),
                ("live plaintext completing", staged(user, None, Completing, 100, future), false),
                ("live dm pending", staged(user, dm(), Pending, 100, future), false),
                ("live dm completing", staged(user, dm(), Completing, 100, future), false),
                // The cutoff is strict
                ("plaintext expiring at now", staged(user, None, Pending, 100, now), false),
                ("dm expiring at now", staged(user, dm(), Pending, 100, now), false),
            ];
            for (_, row, _) in &cases {
                db.insert_upload_session(row).await.unwrap();
            }
            // Rows from before `kind` existed are plaintext sessions
            let old_live = staged(user, None, Pending, 100, future);
            let old_expired = staged(user, None, Pending, 100, past);
            put_without_kind(&db, &old_live).await;
            put_without_kind(&db, &old_expired).await;

            let listed = db.fetch_reapable_upload_sessions(now).await.unwrap();
            for (label, row, expected) in &cases {
                assert_eq!(
                    listed.iter().filter(|found| found.id == row.id).count(),
                    usize::from(*expected),
                    "{label}"
                );
            }
            assert!(listed.iter().any(|found| found.id == old_expired.id));
            assert!(!listed.iter().any(|found| found.id == old_live.id));
            assert_eq!(
                listed.len(),
                cases.iter().filter(|(_, _, expected)| *expected).count() + 1
            );
            // Rows come back whole
            for (_, row, expected) in &cases {
                if *expected {
                    let found = listed.iter().find(|found| found.id == row.id).unwrap();
                    assert_eq!(found.kind, row.kind);
                    assert_eq!(found.state, row.state);
                    assert_eq!(found.path, row.path);
                }
            }

            // The clock is the argument: an hour earlier nothing has expired
            // and only the open protected sessions are listed (expired or
            // not); two hours later everything is
            let earlier = db.fetch_reapable_upload_sessions(past).await.unwrap();
            let mut earlier_ids: Vec<&str> = earlier.iter().map(|row| row.id.as_str()).collect();
            earlier_ids.sort();
            let mut open_protected: Vec<&str> = cases
                .iter()
                .filter(|(_, row, _)| {
                    matches!(row.kind, UploadSessionKind::ProtectedChannel { .. })
                        && row.is_active()
                })
                .map(|(_, row, _)| row.id.as_str())
                .collect();
            open_protected.sort();
            assert_eq!(open_protected.len(), 3);
            assert_eq!(earlier_ids, open_protected);

            let later = db
                .fetch_reapable_upload_sessions(now + Duration::hours(2))
                .await
                .unwrap();
            assert_eq!(later.len(), cases.len() + 2);

            // The expiry-only listing is unchanged: no live session
            let expired = db.fetch_expired_upload_sessions(now).await.unwrap();
            assert_eq!(expired.len(), 9);
            assert!(expired.iter().all(|row| row.expires_at < now));
        });
    }
}
