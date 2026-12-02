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
            (&Method::GET, &["e2ee", _]) => ("e2ee_fetch", None),
            // Releases arrive in the same bursts as fetches (a device that
            // fetched a backlog releases it); the bucket is separate so that
            // neither can starve the other
            (&Method::DELETE, &["e2ee", _]) => ("e2ee_delete", None),
            // Chunked uploads: session creation is scarce (each open session
            // can park gigabytes of parts); part PUTs must flow fast enough
            // for 150 parts at 3-way client concurrency plus retries;
            // status/complete/abort share a modest bucket
            (&Method::POST, &[_, "upload", "create"]) => ("upload_create", None),
            (&Method::PUT, &[_, "upload", _, "part", _]) => ("upload_part", None),
            (&Method::GET, &[_, "upload", _])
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
            "any" => u32::MAX,
            _ => unreachable!("Bucket defined but no limit set"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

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
}
