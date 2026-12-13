use axum::http::{request::Parts, Method};
use revolt_ratelimits::ratelimiter::RatelimitResolver;

pub struct AutumnRatelimits;

impl RatelimitResolver<Parts> for AutumnRatelimits {
    fn resolve_bucket<'a>(&self, parts: &'a Parts) -> (&'a str, Option<&'a str>) {
        let path = parts
            .uri
            .path()
            .trim_matches('/')
            .split_terminator("/")
            .collect::<Vec<&str>>();

        match (&parts.method, path.as_slice()) {
            // Dedicated buckets for E2EE blob transit storage: ciphertext
            // uploads must not share accounting with (or exhaust) the
            // ordinary upload bucket, and fetches are authenticated
            // per-recipient downloads rather than public CDN traffic
            (&Method::POST, &["e2ee"]) => ("e2ee_upload", None),
            // axum's `get` answers HEAD too, with the whole GET handler, so
            // every GET arm here meters HEAD with it
            (&Method::GET | &Method::HEAD, &["e2ee", _]) => ("e2ee_fetch", None),
            // Releases arrive in the same bursts as fetches (a device that
            // fetched a backlog releases it); the bucket is separate so that
            // neither can starve the other
            (&Method::DELETE, &["e2ee", _]) => ("e2ee_delete", None),
            // Chunked blob ack: one per delivered blob, so it shares the
            // modest chunked session bucket. The arm pins the literals, the
            // method and the segment count, and sits above the generic
            // chunked arms
            (&Method::POST, &["e2ee", _, "ack"]) => ("upload_session", None),
            // Protected channel blobs (ciphertext only). Own buckets, so they
            // never share accounting with the E2EE blob routes above. Both
            // arms pin the literal `protected` and `blobs` segments and the
            // exact segment count, so no other route can land in them. HEAD
            // is served by the GET route, so it is metered with it
            (&Method::POST, &["protected", _, "blobs"]) => ("protected_upload", None),
            (&Method::GET | &Method::HEAD, &["protected", _, "blobs", _]) => {
                ("protected_fetch", None)
            }
            // Chunked protected channel uploads share the chunked buckets
            // below (one 5-session cap across every kind). Each arm pins the
            // literals, the method and the segment count. The chunked DM
            // routes (`/e2ee/upload/...`) already match the generic arms.
            (&Method::POST, &["protected", _, "uploads"]) => ("upload_create", None),
            (&Method::GET | &Method::HEAD | &Method::DELETE, &["protected", _, "uploads", _]) => {
                ("upload_session", None)
            }
            (&Method::PUT, &["protected", _, "uploads", _, "part", _]) => ("upload_part", None),
            (&Method::POST, &["protected", _, "uploads", _, "complete"]) => {
                ("upload_session", None)
            }
            // Chunked uploads: session creation is scarce (each open session
            // can park gigabytes of parts); part PUTs must flow fast enough
            // for 150 parts at 3-way client concurrency plus retries;
            // status/complete/abort share a modest bucket
            (&Method::POST, &[_, "upload", "create"]) => ("upload_create", None),
            (&Method::PUT, &[_, "upload", _, "part", _]) => ("upload_part", None),
            (&Method::GET | &Method::HEAD, &[_, "upload", _])
            | (&Method::POST, &[_, "upload", _, "complete"])
            | (&Method::DELETE, &[_, "upload", _]) => ("upload_session", None),
            (&Method::POST, &[tag]) => ("upload", Some(tag)),
            _ => ("any", None),
        }
    }

    fn resolve_bucket_limit(&self, bucket: &str) -> u32 {
        match bucket {
            "upload" => 10,
            "upload_create" => 5,
            "upload_part" => 30,
            "upload_session" => 20,
            "e2ee_upload" => 10,
            "e2ee_fetch" => 100,
            "e2ee_delete" => 100,
            "protected_upload" => 10,
            "protected_fetch" => 100,
            "any" => u32::MAX,
            _ => unreachable!("Bucket defined but no limit set"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    fn parts(method: Method, uri: &str) -> Parts {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    #[track_caller]
    fn assert_bucket(method: Method, uri: &str, expected: (&str, Option<&str>)) {
        let parts = parts(method.clone(), uri);
        assert_eq!(
            AutumnRatelimits.resolve_bucket(&parts),
            expected,
            "{method} {uri}"
        );
    }

    /// Protected S3: the channel blob upload has its own bucket, as tight
    /// as the E2EE blob upload it is modelled on.
    #[test]
    fn protected_upload_has_its_own_bucket() {
        for uri in [
            "/protected/01CHN/blobs",
            "/protected/01CHN/blobs/",
            "/protected/01CHN/blobs?x=1",
        ] {
            assert_bucket(Method::POST, uri, ("protected_upload", None));
        }

        assert_eq!(
            AutumnRatelimits.resolve_bucket_limit("protected_upload"),
            10
        );
        assert_eq!(
            AutumnRatelimits.resolve_bucket_limit("protected_upload"),
            AutumnRatelimits.resolve_bucket_limit("e2ee_upload"),
            "the upload bucket must stay as tight as the E2EE blob upload"
        );
    }

    /// Protected S3: the channel blob fetch has its own bucket. HEAD is
    /// served by the GET route, so it must be metered with it.
    #[test]
    fn protected_fetch_has_its_own_bucket() {
        for method in [Method::GET, Method::HEAD] {
            for uri in [
                "/protected/01CHN/blobs/01BLOB",
                "/protected/01CHN/blobs/01BLOB/",
            ] {
                assert_bucket(method.clone(), uri, ("protected_fetch", None));
            }
        }

        assert_eq!(
            AutumnRatelimits.resolve_bucket_limit("protected_fetch"),
            100
        );
        assert_eq!(
            AutumnRatelimits.resolve_bucket_limit("protected_fetch"),
            AutumnRatelimits.resolve_bucket_limit("e2ee_fetch"),
        );
    }

    /// The two arms match one method and one exact path shape each. Anything
    /// near them resolves to the bucket it had before the arms existed.
    #[test]
    fn protected_arms_match_the_exact_shape_only() {
        // Right path, wrong method
        assert_bucket(Method::GET, "/protected/01CHN/blobs", ("any", None));
        assert_bucket(Method::PUT, "/protected/01CHN/blobs", ("any", None));
        assert_bucket(Method::DELETE, "/protected/01CHN/blobs", ("any", None));
        assert_bucket(Method::OPTIONS, "/protected/01CHN/blobs", ("any", None));
        assert_bucket(Method::POST, "/protected/01CHN/blobs/01BLOB", ("any", None));
        assert_bucket(Method::PUT, "/protected/01CHN/blobs/01BLOB", ("any", None));
        assert_bucket(
            Method::DELETE,
            "/protected/01CHN/blobs/01BLOB",
            ("any", None),
        );

        // Wrong literal segment
        assert_bucket(Method::POST, "/other/01CHN/blobs", ("any", None));
        assert_bucket(Method::POST, "/protected/01CHN/other", ("any", None));
        assert_bucket(Method::POST, "/Protected/01CHN/blobs", ("any", None));
        assert_bucket(Method::GET, "/other/01CHN/blobs/01BLOB", ("any", None));
        assert_bucket(Method::GET, "/protected/01CHN/other/01BLOB", ("any", None));
        assert_bucket(Method::GET, "/e2ee/01CHN/blobs/01BLOB", ("any", None));

        // Wrong segment count
        assert_bucket(Method::POST, "/protected/blobs", ("any", None));
        assert_bucket(Method::GET, "/protected/01CHN", ("any", None));
        assert_bucket(
            Method::GET,
            "/protected/01CHN/blobs/01BLOB/extra",
            ("any", None),
        );
        assert_bucket(Method::POST, "/prefix/protected/01CHN/blobs", ("any", None));

        // A single segment is still an upload to that tag
        assert_bucket(Method::POST, "/protected", ("upload", Some("protected")));

        // The chunked upload arms match any first segment, `protected` too
        assert_bucket(
            Method::POST,
            "/protected/upload/create",
            ("upload_create", None),
        );
        assert_bucket(
            Method::GET,
            "/protected/upload/01SESSION",
            ("upload_session", None),
        );
    }

    /// Every route that existed before the protected arms keeps its bucket
    /// and its limit.
    #[test]
    fn existing_routes_keep_their_buckets() {
        // E2EE blob transit storage
        assert_bucket(Method::POST, "/e2ee", ("e2ee_upload", None));
        assert_bucket(Method::GET, "/e2ee/01BLOB", ("e2ee_fetch", None));
        assert_bucket(Method::HEAD, "/e2ee/01BLOB", ("e2ee_fetch", None));

        // Plain upload and download
        assert_bucket(
            Method::POST,
            "/attachments",
            ("upload", Some("attachments")),
        );
        assert_bucket(Method::GET, "/attachments/01FILE", ("any", None));
        assert_bucket(Method::GET, "/attachments/01FILE/name.png", ("any", None));

        // Take It Down evidence
        assert_bucket(Method::GET, "/takedown/evidence/01FILE", ("any", None));

        // Chunked uploads
        assert_bucket(
            Method::POST,
            "/attachments/upload/create",
            ("upload_create", None),
        );
        assert_bucket(
            Method::PUT,
            "/attachments/upload/01SESSION/part/3",
            ("upload_part", None),
        );
        assert_bucket(
            Method::GET,
            "/attachments/upload/01SESSION",
            ("upload_session", None),
        );
        assert_bucket(
            Method::HEAD,
            "/attachments/upload/01SESSION",
            ("upload_session", None),
        );
        assert_bucket(
            Method::POST,
            "/attachments/upload/01SESSION/complete",
            ("upload_session", None),
        );
        assert_bucket(
            Method::DELETE,
            "/attachments/upload/01SESSION",
            ("upload_session", None),
        );

        assert_bucket(Method::GET, "/", ("any", None));
        assert_bucket(Method::GET, "/ratelimit", ("any", None));

        for (bucket, limit) in [
            ("upload", 10),
            ("upload_create", 5),
            ("upload_part", 30),
            ("upload_session", 20),
            ("e2ee_upload", 10),
            ("e2ee_fetch", 100),
            ("any", u32::MAX),
        ] {
            assert_eq!(
                AutumnRatelimits.resolve_bucket_limit(bucket),
                limit,
                "{bucket}"
            );
        }
    }

    fn bucket(method: Method, path: &str) -> (String, u32) {
        let (parts, ()) = Request::builder()
            .method(method)
            .uri(path)
            .body(())
            .unwrap()
            .into_parts();
        let (bucket, resource) = AutumnRatelimits.resolve_bucket(&parts);
        assert!(resource.is_none(), "one bucket per caller, not per blob");
        let limit = AutumnRatelimits.resolve_bucket_limit(bucket);
        (bucket.to_string(), limit)
    }

    #[test]
    fn e2ee_blob_delete_has_its_own_bucket() {
        assert_eq!(
            bucket(Method::DELETE, "/e2ee/01BLOB"),
            ("e2ee_delete".to_string(), 100)
        );

        // The siblings keep theirs
        assert_eq!(
            bucket(Method::GET, "/e2ee/01BLOB"),
            ("e2ee_fetch".to_string(), 100)
        );
        assert_eq!(
            bucket(Method::POST, "/e2ee"),
            ("e2ee_upload".to_string(), 10)
        );
        assert_eq!(
            bucket(Method::DELETE, "/attachments/upload/01SESSION"),
            ("upload_session".to_string(), 20)
        );
    }

    /// The chunked DM routes land in the chunked upload buckets through the
    /// generic arms, `limits` included (m3); the one-shot blob routes keep
    /// theirs
    #[test]
    fn chunked_e2ee_routes_reuse_upload_buckets() {
        let session = ("upload_session".to_string(), 20);
        assert_eq!(
            bucket(Method::POST, "/e2ee/upload/create"),
            ("upload_create".to_string(), 5)
        );
        assert_eq!(bucket(Method::GET, "/e2ee/upload/limits"), session);
        assert_eq!(bucket(Method::GET, "/e2ee/upload/01SESSION"), session);
        // HEAD runs the GET handler, so it spends the same bucket
        assert_eq!(bucket(Method::HEAD, "/e2ee/upload/limits"), session);
        assert_eq!(bucket(Method::HEAD, "/e2ee/upload/01SESSION"), session);
        assert_eq!(bucket(Method::DELETE, "/e2ee/upload/01SESSION"), session);
        assert_eq!(
            bucket(Method::POST, "/e2ee/upload/01SESSION/complete"),
            session
        );
        assert_eq!(
            bucket(Method::PUT, "/e2ee/upload/01SESSION/part/3"),
            ("upload_part".to_string(), 30)
        );

        assert_eq!(
            bucket(Method::GET, "/e2ee/01BLOB"),
            ("e2ee_fetch".to_string(), 100)
        );
        assert_eq!(
            bucket(Method::HEAD, "/e2ee/01BLOB"),
            ("e2ee_fetch".to_string(), 100)
        );
        assert_eq!(
            bucket(Method::DELETE, "/e2ee/01BLOB"),
            ("e2ee_delete".to_string(), 100)
        );
        assert_eq!(
            bucket(Method::POST, "/e2ee"),
            ("e2ee_upload".to_string(), 10)
        );
    }

    /// The chunked blob ack spends the chunked session bucket instead of
    /// falling through to `any`
    #[test]
    fn ack_has_the_upload_session_bucket() {
        let session = ("upload_session".to_string(), 20);
        for uri in [
            "/e2ee/01BLOB/ack",
            "/e2ee/01BLOB/ack/",
            "/e2ee/01BLOB/ack?x=1",
        ] {
            assert_eq!(bucket(Method::POST, uri), session, "POST {uri}");
        }

        // The same bucket as the session routes of a chunked upload
        assert_eq!(
            bucket(Method::POST, "/e2ee/01BLOB/ack"),
            bucket(Method::POST, "/e2ee/upload/01SESSION/complete"),
        );
    }

    /// The ack arm: right method and shape only; anything near it resolves
    /// as it did before the arm existed
    #[test]
    fn ack_arm_pins_shape() {
        // Right path, wrong method
        for method in [
            Method::GET,
            Method::HEAD,
            Method::DELETE,
            Method::PUT,
            Method::PATCH,
            Method::OPTIONS,
        ] {
            assert_bucket(method, "/e2ee/01BLOB/ack", ("any", None));
        }

        // Wrong literal segment
        for uri in [
            "/other/01BLOB/ack",
            "/E2ee/01BLOB/ack",
            "/e2ee/01BLOB/acks",
            "/e2ee/01BLOB/Ack",
            "/attachments/01FILE/ack",
            "/protected/01CHN/ack",
        ] {
            assert_bucket(Method::POST, uri, ("any", None));
        }

        // Wrong segment count
        for uri in [
            "/e2ee/ack",
            "/e2ee/01BLOB/ack/extra",
            "/e2ee/01CHN/01BLOB/ack",
            "/prefix/e2ee/01BLOB/ack",
        ] {
            assert_bucket(Method::POST, uri, ("any", None));
        }

        // The routes beside it are unchanged
        assert_bucket(Method::POST, "/e2ee", ("e2ee_upload", None));
        assert_bucket(Method::GET, "/e2ee/01BLOB", ("e2ee_fetch", None));
        assert_bucket(Method::HEAD, "/e2ee/01BLOB", ("e2ee_fetch", None));
        assert_bucket(Method::DELETE, "/e2ee/01BLOB", ("e2ee_delete", None));
        assert_bucket(Method::POST, "/e2ee/upload/create", ("upload_create", None));
        assert_bucket(
            Method::POST,
            "/e2ee/upload/01SESSION/complete",
            ("upload_session", None),
        );
        assert_bucket(
            Method::DELETE,
            "/e2ee/upload/01SESSION",
            ("upload_session", None),
        );
    }

    /// The four protected upload arms: right method and shape only; anything
    /// near them resolves as it did before the arms existed
    #[test]
    fn protected_upload_arms_pin_shape() {
        let session = ("upload_session".to_string(), 20);
        assert_eq!(
            bucket(Method::POST, "/protected/01CHN/uploads"),
            ("upload_create".to_string(), 5)
        );
        assert_eq!(
            bucket(Method::GET, "/protected/01CHN/uploads/01SES"),
            session
        );
        // HEAD runs the GET handler, so it spends the GET bucket
        assert_eq!(
            bucket(Method::HEAD, "/protected/01CHN/uploads/01SES"),
            bucket(Method::GET, "/protected/01CHN/uploads/01SES"),
        );
        assert_eq!(
            bucket(Method::HEAD, "/protected/01CHN/uploads/01SES"),
            session
        );
        assert_eq!(
            bucket(Method::DELETE, "/protected/01CHN/uploads/01SES"),
            session
        );
        assert_eq!(
            bucket(Method::PUT, "/protected/01CHN/uploads/01SES/part/7"),
            ("upload_part".to_string(), 30)
        );
        assert_eq!(
            bucket(Method::POST, "/protected/01CHN/uploads/01SES/complete"),
            session
        );

        // Right path, wrong method
        for (method, uri) in [
            (Method::GET, "/protected/01CHN/uploads"),
            (Method::PUT, "/protected/01CHN/uploads"),
            (Method::DELETE, "/protected/01CHN/uploads"),
            (Method::POST, "/protected/01CHN/uploads/01SES"),
            (Method::PUT, "/protected/01CHN/uploads/01SES"),
            (Method::POST, "/protected/01CHN/uploads/01SES/part/7"),
            (Method::GET, "/protected/01CHN/uploads/01SES/part/7"),
            (Method::GET, "/protected/01CHN/uploads/01SES/complete"),
            (Method::OPTIONS, "/protected/01CHN/uploads/01SES/complete"),
        ] {
            assert_bucket(method, uri, ("any", None));
        }

        // Wrong literal segment
        for (method, uri) in [
            (Method::POST, "/other/01CHN/uploads"),
            (Method::POST, "/protected/01CHN/upload"),
            (Method::POST, "/Protected/01CHN/uploads"),
            (Method::GET, "/protected/01CHN/Uploads/01SES"),
            (Method::PUT, "/protected/01CHN/uploads/01SES/parts/7"),
            (Method::POST, "/protected/01CHN/uploads/01SES/finish"),
        ] {
            assert_bucket(method, uri, ("any", None));
        }

        // Wrong segment count
        for (method, uri) in [
            (Method::POST, "/protected/uploads"),
            (Method::POST, "/prefix/protected/01CHN/uploads"),
            (Method::GET, "/protected/01CHN/uploads/01SES/extra"),
            (Method::PUT, "/protected/01CHN/uploads/01SES/part"),
            (Method::PUT, "/protected/01CHN/uploads/01SES/part/7/8"),
            (Method::POST, "/protected/01CHN/uploads/01SES/complete/x"),
        ] {
            assert_bucket(method, uri, ("any", None));
        }

        // The blob arms beside them are unchanged
        assert_bucket(
            Method::POST,
            "/protected/01CHN/blobs",
            ("protected_upload", None),
        );
        assert_bucket(
            Method::GET,
            "/protected/01CHN/blobs/01BLOB",
            ("protected_fetch", None),
        );
        assert_bucket(
            Method::POST,
            "/protected/upload/create",
            ("upload_create", None),
        );
    }

    /// axum's `get` answers HEAD with the whole GET handler (a blob read
    /// from the store included), so HEAD on every GET route lands in that
    /// route's bucket. A GET-only arm would let HEAD through unmetered.
    #[test]
    fn head_is_metered_with_get_on_every_get_route() {
        for (uri, expected) in [
            ("/e2ee/01BLOB", "e2ee_fetch"),
            ("/e2ee/upload/limits", "upload_session"),
            ("/e2ee/upload/01SESSION", "upload_session"),
            ("/attachments/upload/01SESSION", "upload_session"),
            ("/protected/01CHN/uploads/01SES", "upload_session"),
            ("/protected/01CHN/blobs/01BLOB", "protected_fetch"),
            ("/attachments/01FILE", "any"),
            ("/attachments/01FILE/name.png", "any"),
            ("/takedown/evidence/01FILE", "any"),
            ("/", "any"),
        ] {
            assert_eq!(bucket(Method::GET, uri).0, expected, "GET {uri}");
            assert_eq!(
                bucket(Method::HEAD, uri),
                bucket(Method::GET, uri),
                "HEAD {uri}"
            );
        }
    }
}
