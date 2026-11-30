use std::time::{SystemTime, UNIX_EPOCH};

use revolt_files::{EncryptionKey, FileStorageRepository, S3ObjectInfo, S3Storage};

#[tokio::test]
async fn test_upload_and_download() {
    let encryption = EncryptionKey::from_config().await;
    let s3 = S3Storage::from_config(encryption).await;

    let buf = [67];
    let bucket_id = uuid::Uuid::new_v4().to_string();

    s3.create_bucket(&bucket_id).await.unwrap();

    let (iv, key_id) = s3
        .encrypt_and_upload_file(&bucket_id, "/my-file", &buf)
        .await
        .unwrap();

    let buf = s3
        .fetch_and_decrypt_file(&bucket_id, "/my-file", &iv, key_id.as_deref())
        .await
        .unwrap();

    assert_eq!(buf.len(), 1);
    assert_eq!(buf[0], 67);
}

#[tokio::test]
async fn test_upload_and_delete() {
    let encryption = EncryptionKey::from_config().await;
    let s3 = S3Storage::from_config(encryption).await;

    let buf = [67];
    let bucket_id = uuid::Uuid::new_v4().to_string();

    s3.create_bucket(&bucket_id).await.unwrap();

    let (_iv, _key_id) = s3
        .encrypt_and_upload_file(&bucket_id, "/my-file", &buf)
        .await
        .unwrap();

    s3.delete_file(&bucket_id, "/my-file").await.unwrap();
}

fn sorted_keys(objects: &[S3ObjectInfo]) -> Vec<String> {
    let mut keys: Vec<String> = objects.iter().map(|object| object.key.clone()).collect();
    keys.sort();
    keys
}

#[tokio::test]
async fn test_list_objects_with_and_without_prefix() {
    let encryption = EncryptionKey::from_config().await;
    let s3 = S3Storage::from_config(encryption).await;

    let paths = ["a/one", "a/two", "b/three"];
    let bucket_id = uuid::Uuid::new_v4().to_string();

    s3.create_bucket(&bucket_id).await.unwrap();

    for path in paths {
        let (_iv, _key_id) = s3
            .encrypt_and_upload_file(&bucket_id, path, path.as_bytes())
            .await
            .unwrap();
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let day = 24 * 60 * 60;

    // No prefix: every object, each with a size and a timestamp in whole
    // seconds (a milliseconds value would fall far outside the window)
    let all = s3.list_objects(&bucket_id, None).await.unwrap();
    assert_eq!(sorted_keys(&all), vec!["a/one", "a/two", "b/three"]);
    for object in &all {
        assert!(object.size > 0, "{object:?} has no size");
        let modified = object
            .last_modified_unix
            .unwrap_or_else(|| panic!("{object:?} has no last_modified_unix"));
        assert!(
            (now - day..=now + day).contains(&modified),
            "{object:?} is not within a day of {now}"
        );
    }

    // A prefix narrows the listing to the keys under it
    let under_a = s3.list_objects(&bucket_id, Some("a/")).await.unwrap();
    assert_eq!(sorted_keys(&under_a), vec!["a/one", "a/two"]);

    // Known-bad control: a prefix with nothing under it lists nothing, rather
    // than erroring or falling back to the whole bucket
    let under_zzz = s3.list_objects(&bucket_id, Some("zzz/")).await.unwrap();
    assert!(under_zzz.is_empty(), "{under_zzz:?}");

    for path in paths {
        s3.delete_file(&bucket_id, path).await.unwrap();
    }

    assert!(s3.list_objects(&bucket_id, None).await.unwrap().is_empty());
}

fn raw_chunks(
    data: &[u8],
    chunk_size: usize,
) -> impl futures::Stream<Item = revolt_result::Result<Vec<u8>>> {
    let chunks: Vec<revolt_result::Result<Vec<u8>>> = data
        .chunks(chunk_size)
        .map(|chunk| Ok(chunk.to_vec()))
        .collect();
    futures::stream::iter(chunks)
}

/// A raw streamed upload is stored byte for byte and reads back through the
/// raw stream and range helpers. The payload is one byte over a part, so it
/// takes the two-part path.
#[tokio::test]
async fn test_raw_stream_round_trip() {
    use revolt_files::{
        delete_from_s3, fetch_range_from_s3, fetch_stream_from_s3, object_exists_in_s3,
        upload_raw_stream_to_s3, RAW_STREAM_PART_SIZE,
    };

    let s3 = S3Storage::from_config(EncryptionKey::from_config().await).await;
    let bucket_id = uuid::Uuid::new_v4().to_string();
    let path = "e2ee_pc/channel/blob";
    s3.create_bucket(&bucket_id).await.unwrap();

    let data: Vec<u8> = (0..RAW_STREAM_PART_SIZE + 1)
        .map(|index| (index % 251) as u8)
        .collect();
    let len = data.len() as u64;

    upload_raw_stream_to_s3(&bucket_id, path, raw_chunks(&data, 1_000_003), len, len)
        .await
        .unwrap();

    let stored = fetch_stream_from_s3(&bucket_id, path)
        .await
        .unwrap()
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(stored.len(), data.len());
    assert!(
        stored[..] == data[..],
        "stored bytes differ from the upload"
    );

    // A range across the part boundary
    let start = RAW_STREAM_PART_SIZE - 10;
    let range = fetch_range_from_s3(&bucket_id, path, start as u64, len - 1)
        .await
        .unwrap()
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert!(range[..] == data[start..], "range differs from the upload");

    delete_from_s3(&bucket_id, path).await.unwrap();
    assert!(!object_exists_in_s3(&bucket_id, path).await.unwrap());
}

/// A refused raw upload leaves no object: overrun, short stream, over the cap
#[tokio::test]
async fn test_raw_stream_refusals_leave_nothing() {
    use revolt_files::{object_exists_in_s3, upload_raw_stream_to_s3};
    use revolt_result::ErrorType;

    let s3 = S3Storage::from_config(EncryptionKey::from_config().await).await;
    let bucket_id = uuid::Uuid::new_v4().to_string();
    s3.create_bucket(&bucket_id).await.unwrap();

    let data = vec![7u8; 1200];

    // 1200 bytes against a declared 1000
    let error = upload_raw_stream_to_s3(&bucket_id, "overrun", raw_chunks(&data, 600), 1000, 5000)
        .await
        .unwrap_err();
    assert!(matches!(
        error.error_type,
        ErrorType::FileTooLarge { max: 1000 }
    ));
    assert!(!object_exists_in_s3(&bucket_id, "overrun").await.unwrap());

    // 1200 bytes against a declared 2000
    let error = upload_raw_stream_to_s3(&bucket_id, "short", raw_chunks(&data, 600), 2000, 5000)
        .await
        .unwrap_err();
    assert!(matches!(error.error_type, ErrorType::FileTooSmall));
    assert!(!object_exists_in_s3(&bucket_id, "short").await.unwrap());

    // Declared length over the cap
    let error = upload_raw_stream_to_s3(&bucket_id, "capped", raw_chunks(&data, 600), 1200, 1000)
        .await
        .unwrap_err();
    assert!(matches!(
        error.error_type,
        ErrorType::FileTooLarge { max: 1000 }
    ));
    assert!(!object_exists_in_s3(&bucket_id, "capped").await.unwrap());

    // Control: the same bucket does take an exact upload
    upload_raw_stream_to_s3(&bucket_id, "exact", raw_chunks(&data, 600), 1200, 5000)
        .await
        .unwrap();
    assert!(object_exists_in_s3(&bucket_id, "exact").await.unwrap());
}
