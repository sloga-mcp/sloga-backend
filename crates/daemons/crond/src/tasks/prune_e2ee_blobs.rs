use std::time::{Duration, SystemTime};

use iso8601_timestamp::Timestamp;
use revolt_database::{Database, E2EEBlob, E2EE_LARGE_BLOB_SIZE};
use revolt_files::delete_from_s3;
use revolt_result::Result;
use tokio::time::sleep;
use ulid::Ulid;

/// E2EE attachment blobs are transit storage, not history (slice 3.5 blob
/// lifecycle). The primary deletion happens on the last recipient fetch;
/// these TTLs are the absolute backstop, enforced even under partial
/// delivery — a device that missed the window sees "attachment expired
/// before delivery" (honesty about loss), devices that fetched keep their
/// local copy.
///
/// Large blobs (> 10 MiB) expire 24 hours after upload; everything else
/// follows the 30-day envelope TTL.
///
/// A chunked blob (Phase 4 slice 2) carries its own retention, `expires_at`
/// (the sender's tier: 48 hours or 6 days), which slice 3 sweeps by. Every
/// chunked blob is over 10 MiB, so the 24-hour tier would cut its delivery
/// window short: that tier takes a chunked blob only once its `expires_at`
/// has passed, never one without it. The 30-day tier stays the backstop for
/// every blob, chunked ones included. A chunked blob's object is at its
/// stored path, so every delete goes through `object_path()`.
const LARGE_BLOB_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const BLOB_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Which blobs a sweep takes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    /// Over 10 MiB, 24 hours old; a chunked blob only past its `expires_at`
    Large,
    /// 30 days old, every blob
    Backstop,
}

/// Whether `tier` takes `blob` (already old and large enough) at `now`
fn takes(tier: Tier, blob: &E2EEBlob, now: Timestamp) -> bool {
    match tier {
        Tier::Backstop => true,
        Tier::Large => !blob.chunked || blob.expires_at.is_some_and(|at| at < now),
    }
}

/// Delete every blob older than `ttl` with size > `min_size` that `tier`
/// takes — the S3 object first, then the record (so a failed S3 delete
/// keeps the record around for the next sweep instead of orphaning the
/// object).
async fn sweep(
    db: &Database,
    ttl: Duration,
    min_size: isize,
    tier: Tier,
    now: Timestamp,
) -> Result<usize> {
    let threshold = Ulid::from_datetime(SystemTime::now() - ttl).to_string();

    let mut swept = 0;
    for blob in db.fetch_expired_e2ee_blobs(&threshold, min_size as i64, None, true).await? {
        if !takes(tier, &blob, now) {
            if blob.chunked && blob.expires_at.is_none() {
                log::debug!(
                    "chunked E2EE blob {} has no expires_at; the 30-day backstop takes it",
                    blob.id
                );
            }
            continue;
        }
        match delete_from_s3(&blob.bucket_id, &blob.object_path()).await {
            Ok(()) => {
                db.delete_e2ee_blob(&blob.id).await?;
                swept += 1;
            }
            Err(error) => {
                log::error!(
                    "failed to delete expired E2EE blob {} from S3 (will retry next sweep): {error:?}",
                    blob.id
                );
            }
        }
    }

    Ok(swept)
}

pub async fn task(db: Database, _: revolt_database::AMQP) -> Result<()> {
    loop {
        let now = Timestamp::now_utc();
        let large = sweep(&db, LARGE_BLOB_TTL, E2EE_LARGE_BLOB_SIZE, Tier::Large, now).await?;
        let expired = sweep(&db, BLOB_TTL, 0, Tier::Backstop, now).await?;
        log::info!("Swept {} expired E2EE blobs", large + expired);

        sleep(Duration::from_secs(60 * 60)).await
    }
}

#[cfg(test)]
mod tests {
    //! On the driver `TEST_DB` names, in a throwaway database, and the dev
    //! MinIO's scratch bucket behind `check_store`

    use std::cell::RefCell;

    use iso8601_timestamp::Duration as Span;
    use revolt_database::{test_teardown::TestDatabaseGuard, DatabaseInfo};
    use revolt_files::{
        object_exists_in_s3, upload_raw_stream_to_s3, EncryptionKey, FileStorageRepository,
        S3Storage,
    };

    use super::*;
    use crate::tasks::prune_protected_blobs_e2e::check_store;

    const BUCKET: &str = "autumn-upload-tests";

    /// The objects a test stored; deleted when it ends, panics included
    #[derive(Default)]
    struct Objects(RefCell<Vec<String>>);

    impl Objects {
        async fn put(&self, key: &str) {
            self.0.borrow_mut().push(key.to_string());
            upload_raw_stream_to_s3(
                BUCKET,
                key,
                futures::stream::iter([Ok::<_, revolt_result::Error>(vec![9u8; 512])]),
                512,
                512,
            )
            .await
            .expect("store the object");
        }
    }

    impl Drop for Objects {
        fn drop(&mut self) {
            let keys = std::mem::take(self.0.get_mut());
            // A runtime of its own: this may run while the test's unwinds
            let _ = std::thread::spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(20), async move {
                        for key in keys {
                            let _ = delete_from_s3(BUCKET, &key).await;
                        }
                    })
                    .await;
                });
            })
            .join();
        }
    }

    /// A blob uploaded `age` ago
    fn blob(age: Duration, chunked: bool, expires_in: Option<Span>) -> E2EEBlob {
        let id = Ulid::from_datetime(SystemTime::now() - age).to_string();
        E2EEBlob {
            path: chunked.then(|| format!("e2ee_chunked/{id}")),
            id,
            uploader_user_id: "01PEBUSER00000000000000000".to_string(),
            uploader_device_id: "00000000000000000000000000000001".to_string(),
            size: 200_000_000,
            bucket_id: BUCKET.to_string(),
            iv: String::new(),
            key_id: None,
            chunked,
            expires_at: expires_in
                .map(|span| Timestamp::now_utc().checked_add(span).expect("timestamp")),
            recipients: Vec::new(),
        }
    }

    async fn stored(db: &Database, blob: &E2EEBlob) -> (bool, bool) {
        let row = db.fetch_e2ee_blob(&blob.id).await.is_ok();
        let object = object_exists_in_s3(BUCKET, &blob.object_path())
            .await
            .expect("exists");
        (row, object)
    }

    /// MinIO. The sweep deletes a chunked blob's object at its stored path
    /// (never at the legacy `e2ee_{id}`), once its `expires_at` has passed;
    /// one still inside its retention stays, unless the 30-day backstop has
    /// it. A one-shot blob still goes at `e2ee_{id}`.
    #[tokio::test]
    async fn ttl_sweep_deletes_chunked_object_at_stored_path() {
        if let Err(refusal) = check_store(&revolt_config::config().await.files.s3) {
            panic!("not the dev object store, nothing was written: {refusal}");
        }
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        let _ = storage.create_bucket(BUCKET).await;
        let suffix = 1_000_000 + (Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let _guard = TestDatabaseGuard::arm(&db).await;
        let objects = Objects::default();

        let day = Duration::from_secs(25 * 60 * 60);
        let expired = blob(day, true, Some(Span::hours(-1)));
        let retained = blob(day, true, Some(Span::hours(20)));
        let unstamped = blob(day, true, None);
        let one_shot = blob(day, false, None);
        let month = Duration::from_secs(31 * 24 * 60 * 60);
        let backstop = blob(month, true, Some(Span::hours(20)));
        for blob in [&expired, &retained, &unstamped, &one_shot, &backstop] {
            db.insert_e2ee_blob(blob).await.unwrap();
            objects.put(&blob.object_path()).await;
        }
        // An object at the legacy key of the expired chunked blob: not its
        let decoy = E2EEBlob::s3_path(&expired.id);
        assert_ne!(decoy, expired.object_path());
        objects.put(&decoy).await;

        let now = Timestamp::now_utc();
        let large = sweep(&db, LARGE_BLOB_TTL, E2EE_LARGE_BLOB_SIZE, Tier::Large, now)
            .await
            .unwrap();
        assert_eq!(large, 2);
        assert_eq!(stored(&db, &expired).await, (false, false));
        assert_eq!(stored(&db, &one_shot).await, (false, false));
        assert!(object_exists_in_s3(BUCKET, &decoy).await.unwrap());
        for kept in [&retained, &unstamped, &backstop] {
            assert_eq!(stored(&db, kept).await, (true, true), "{}", kept.id);
        }

        let backstopped = sweep(&db, BLOB_TTL, 0, Tier::Backstop, now).await.unwrap();
        assert_eq!(backstopped, 1);
        assert_eq!(stored(&db, &backstop).await, (false, false));
        for kept in [&retained, &unstamped] {
            assert_eq!(stored(&db, kept).await, (true, true), "{}", kept.id);
        }
    }
}
