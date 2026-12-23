//! Signed links to chunked E2EE objects: one ranged GET, or one part PUT.
//!
//! Nothing here reads the global config or talks to the store. No error
//! built here carries the link, the signature or the secret.

use std::fmt;
use std::time::{Duration, SystemTime};

use aws_sdk_s3::config::Credentials;
use aws_sigv4::http_request::{
    sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest,
    SignatureLocation, SigningParams, SigningSettings, UriPathNormalizationMode,
};
use aws_sigv4::sign::v4;
use base64::{prelude::BASE64_STANDARD, Engine};
use revolt_result::{create_error, Error, Result};

/// Longest lifetime a link may be signed for, in seconds
pub const MAX_LINK_TTL_SECS: u32 = 300;

/// Most bytes one link serves or accepts: a full part (32 MiB)
pub const MAX_LINK_BYTES: u64 = 33_554_432;

/// S3 part numbers run from 1 to this
const MAX_PART_NUMBER: i32 = 10_000;

/// Longest upload id a part link is signed for
const MAX_UPLOAD_ID_LEN: usize = 1024;

/// Which kind of chunked E2EE object a link is for
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkRoute<'a> {
    /// A DM blob
    Dm,
    /// A protected channel blob, with its channel id
    Channel(&'a str),
}

/// The one request a link allows
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkOp<'a> {
    /// GET of exactly this inclusive byte range
    Get { start: u64, end_inclusive: u64 },
    /// UploadPart of exactly this part: its length, its MD5 (standard
    /// base64) and its SHA-256 (lowercase hex)
    Part {
        upload_id: &'a str,
        part_number: i32,
        size: u64,
        md5_b64: &'a str,
        sha256_hex: &'a str,
    },
}

/// The store endpoint and the credential links are signed with
#[derive(Clone)]
pub struct LinkSigner {
    endpoint: String,
    region: String,
    access_key_id: String,
    secret_access_key: String,
}

impl LinkSigner {
    /// `endpoint` is the store origin (`https://host`), as in `files.s3.endpoint`
    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> LinkSigner {
        LinkSigner {
            endpoint: endpoint.into(),
            region: region.into(),
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
        }
    }
}

impl fmt::Debug for LinkSigner {
    /// Neither half of the credential is printed
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkSigner")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

/// A signed link. It is a bearer credential until it expires: it has no
/// `Display` and no `Serialize`, and its `Debug` prints no part of it
pub struct SignedLink(String);

impl SignedLink {
    /// The link itself. Only for the answer body; never log it
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SignedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedLink(<redacted>)")
    }
}

/// Whether `id` is a 26-character ULID (Crockford base32, upper case)
fn is_ulid(id: &str) -> bool {
    id.len() == 26
        && matches!(id.as_bytes()[0], b'0'..=b'7')
        && id.bytes().all(|byte| {
            matches!(
                byte,
                b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'
            )
        })
}

/// The object key of a chunked E2EE object: `e2ee_chunked/{id}` for a DM blob,
/// `e2ee_pc/{channel_id}/{id}` for a channel blob. `None` unless every id is a
/// 26-character ULID
pub fn canonical_e2ee_path(route: &LinkRoute<'_>, id: &str) -> Option<String> {
    if !is_ulid(id) {
        return None;
    }

    match route {
        LinkRoute::Dm => Some(format!("e2ee_chunked/{id}")),
        LinkRoute::Channel(channel_id) => {
            is_ulid(channel_id).then(|| format!("e2ee_pc/{channel_id}/{id}"))
        }
    }
}

/// Sign one link to the chunked E2EE object `id` of `route`.
///
/// Refuses unless `stored_path` is exactly [`canonical_e2ee_path`] for
/// `route` and `id`, so a one-shot object (`e2ee_{id}`), a plaintext object or
/// another channel's object is never signed. The link is always path-style
/// (`{endpoint}/{bucket}/{key}`) and allows one request:
///
/// - `Get`: signed headers `host;range`, with `range: bytes={start}-{end}`.
///   The answer is `no-store`, `application/octet-stream`, `attachment`.
/// - `Part`: signed headers `content-length;content-md5;host;x-amz-content-sha256`
///   with exactly the given values, payload line `UNSIGNED-PAYLOAD`.
///
/// A range or a part is 1 to [`MAX_LINK_BYTES`] bytes.
/// `ttl_secs` is 1 to [`MAX_LINK_TTL_SECS`]; the lifetime starts at `now`.
/// Every refusal and every signing failure is `InternalError`.
#[allow(clippy::too_many_arguments)]
pub fn sign_e2ee_link(
    creds: &LinkSigner,
    bucket: &str,
    route: LinkRoute<'_>,
    id: &str,
    stored_path: &str,
    op: LinkOp<'_>,
    ttl_secs: u32,
    now: SystemTime,
) -> Result<SignedLink> {
    let Some(canonical) = canonical_e2ee_path(&route, id) else {
        return Err(refused("an id is not a ULID"));
    };
    // Equality, never a prefix test
    if stored_path != canonical {
        return Err(refused("the stored path is not the canonical key"));
    }

    if !(1..=MAX_LINK_TTL_SECS).contains(&ttl_secs) {
        return Err(refused("the lifetime is out of range"));
    }
    if !bucket_name_ok(bucket) {
        return Err(refused("the bucket name is not valid"));
    }
    let Some((origin, host)) = endpoint_origin(&creds.endpoint) else {
        return Err(refused("the endpoint is not an http(s) origin"));
    };

    let object_url = format!("{origin}/{bucket}/{canonical}");

    let signed = match op {
        LinkOp::Get {
            start,
            end_inclusive,
        } => {
            if start > end_inclusive {
                return Err(refused("the range is reversed"));
            }
            // The length is one more than this; `end - start + 1` could overflow
            if end_inclusive - start >= MAX_LINK_BYTES {
                return Err(refused("the range is too long"));
            }

            let range = format!("bytes={start}-{end_inclusive}");
            let url = format!(
                "{object_url}?response-cache-control=no-store\
                 &response-content-disposition=attachment\
                 &response-content-type=application%2Foctet-stream"
            );
            let headers = [
                ("host", host.as_str()),
                // The one range the link serves
                ("range", range.as_str()),
            ];

            presign(creds, "GET", &url, &headers, ttl_secs, now)
        }
        LinkOp::Part {
            upload_id,
            part_number,
            size,
            md5_b64,
            sha256_hex,
        } => {
            if !(1..=MAX_PART_NUMBER).contains(&part_number) {
                return Err(refused("the part number is out of range"));
            }
            if size == 0 {
                return Err(refused("the part is empty"));
            }
            if size > MAX_LINK_BYTES {
                return Err(refused("the part is too large"));
            }
            if !upload_id_ok(upload_id) {
                return Err(refused("the upload id is not valid"));
            }
            if !md5_b64_ok(md5_b64) {
                return Err(refused("the MD5 is not base64 of 16 bytes"));
            }
            if !sha256_hex_ok(sha256_hex) {
                return Err(refused("the SHA-256 is not 64 lowercase hex digits"));
            }

            let length = size.to_string();
            let url = format!(
                "{object_url}?partNumber={part_number}&uploadId={}",
                encode_query(upload_id)
            );
            // Never an `x-amz-checksum-*` header: R2 answers 501
            let headers = [
                ("host", host.as_str()),
                ("content-length", length.as_str()),
                ("content-md5", md5_b64),
                ("x-amz-content-sha256", sha256_hex),
            ];

            presign(creds, "PUT", &url, &headers, ttl_secs, now)
        }
    };

    match signed {
        Some(link) => Ok(SignedLink(link)),
        None => {
            tracing::error!("E2EE_LINK_SIGN_FAILED");
            Err(create_error!(InternalError))
        }
    }
}

/// A refusal. `reason` is a fixed text: it never quotes an argument
fn refused(reason: &'static str) -> Error {
    tracing::error!("E2EE_LINK_SIGN_REFUSED: {reason}");
    create_error!(InternalError)
}

/// Query-string SigV4 over `url`, signing exactly `headers`. `None` on any
/// failure: the signer's own error is dropped, so nothing of the request can
/// leave through it
fn presign(
    creds: &LinkSigner,
    method: &'static str,
    url: &str,
    headers: &[(&str, &str)],
    ttl_secs: u32,
    now: SystemTime,
) -> Option<String> {
    let identity = Credentials::new(
        creds.access_key_id.as_str(),
        creds.secret_access_key.as_str(),
        None,
        None,
        "e2ee-link",
    )
    .into();

    let mut settings = SigningSettings::default();
    settings.signature_location = SignatureLocation::QueryParams;
    settings.expires_in = Some(Duration::from_secs(u64::from(ttl_secs)));
    settings.percent_encoding_mode = PercentEncodingMode::Single;
    settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    settings.payload_checksum_kind = PayloadChecksumKind::NoHeader;

    let params: SigningParams<'_> = v4::SigningParams::builder()
        .identity(&identity)
        .region(creds.region.as_str())
        .name("s3")
        .time(now)
        .settings(settings)
        .build()
        .ok()?
        .into();

    let request = SignableRequest::new(
        method,
        url,
        headers.iter().copied(),
        SignableBody::UnsignedPayload,
    )
    .ok()?;

    let (instructions, _signature) = sign(request, &params).ok()?.into_parts();

    let mut link = url.to_owned();
    for (name, value) in instructions.params() {
        link.push(if link.contains('?') { '&' } else { '?' });
        link.push_str(name);
        link.push('=');
        link.push_str(&encode_query(value));
    }

    Some(link)
}

/// `scheme://authority` and the `host` header value for an endpoint, with a
/// default port dropped (a client drops it from `Host` too). `None` unless
/// the endpoint is a bare http(s) origin
fn endpoint_origin(endpoint: &str) -> Option<(String, String)> {
    let endpoint = endpoint.strip_suffix('/').unwrap_or(endpoint);
    let (scheme, authority) = endpoint.split_once("://")?;
    let default_port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };

    let authority = authority
        .strip_suffix(default_port)
        .unwrap_or(authority)
        .to_ascii_lowercase();
    let valid = !authority.is_empty()
        && authority.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        });

    valid.then(|| (format!("{scheme}://{authority}"), authority))
}

/// Bucket names need no escaping in a path-style URL
fn bucket_name_ok(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && bucket.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
}

fn upload_id_ok(upload_id: &str) -> bool {
    !upload_id.is_empty()
        && upload_id.len() <= MAX_UPLOAD_ID_LEN
        && !upload_id.bytes().any(|byte| byte.is_ascii_control())
}

fn md5_b64_ok(md5_b64: &str) -> bool {
    BASE64_STANDARD
        .decode(md5_b64)
        .is_ok_and(|bytes| bytes.len() == 16)
}

fn sha256_hex_ok(sha256_hex: &str) -> bool {
    sha256_hex.len() == 64
        && sha256_hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Percent-encode a query value: everything but the unreserved characters
fn encode_query(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Debug` names the store a signer is for and neither half of its
    /// credential
    #[test]
    fn signer_debug_prints_no_credential() {
        let signer = LinkSigner::new(
            "https://store.example",
            "auto",
            "debug-test-key-id",
            "debug-test-secret",
        );
        for printed in [format!("{signer:?}"), format!("{signer:#?}")] {
            assert!(printed.contains("https://store.example"), "{printed}");
            assert_eq!(printed.matches("<redacted>").count(), 2, "{printed}");
            assert!(!printed.contains("debug-test-key-id"), "{printed}");
            assert!(!printed.contains("debug-test-secret"), "{printed}");
        }
    }

    #[test]
    fn ulid_shape() {
        assert!(is_ulid("01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert!(is_ulid("7ZZZZZZZZZZZZZZZZZZZZZZZZZ"));

        for refused in [
            "",
            "01ARZ3NDEKTSV4RRFFQ69G5FA",
            "01ARZ3NDEKTSV4RRFFQ69G5FAVV",
            // Over 128 bits
            "81ARZ3NDEKTSV4RRFFQ69G5FAV",
            // Lower case, and the four letters Crockford leaves out
            "01arz3ndektsv4rrffq69g5fav",
            "01ARZ3NDEKTSV4RRFFQ69G5FAI",
            "01ARZ3NDEKTSV4RRFFQ69G5FAL",
            "01ARZ3NDEKTSV4RRFFQ69G5FAO",
            "01ARZ3NDEKTSV4RRFFQ69G5FAU",
            "01ARZ3NDEKTSV4RRFFQ69G5F/V",
            "01ARZ3NDEKTSV4RRFFQ69G5F.V",
            "01ARZ3NDEKTSV4RRFFQ69G5F%V",
        ] {
            assert!(!is_ulid(refused), "{refused:?}");
        }
    }

    #[test]
    fn endpoint_origins() {
        let pair = |origin: &str, host: &str| Some((origin.to_owned(), host.to_owned()));

        assert_eq!(
            endpoint_origin("https://account.r2.cloudflarestorage.com"),
            pair(
                "https://account.r2.cloudflarestorage.com",
                "account.r2.cloudflarestorage.com"
            )
        );
        assert_eq!(
            endpoint_origin("https://Account.R2.cloudflarestorage.com:443/"),
            pair(
                "https://account.r2.cloudflarestorage.com",
                "account.r2.cloudflarestorage.com"
            )
        );
        assert_eq!(
            endpoint_origin("http://127.0.0.1:14009"),
            pair("http://127.0.0.1:14009", "127.0.0.1:14009")
        );
        assert_eq!(
            endpoint_origin("http://minio:80"),
            pair("http://minio", "minio")
        );

        for refused in [
            "",
            "account.r2.cloudflarestorage.com",
            "ftp://host",
            "https://",
            "https://host/path",
            "https://host?query",
            "https://user@host",
            "https://host name",
        ] {
            assert_eq!(endpoint_origin(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn query_values_keep_only_unreserved() {
        assert_eq!(encode_query("Az09-._~"), "Az09-._~");
        assert_eq!(encode_query("a/b+c=d e;f"), "a%2Fb%2Bc%3Dd%20e%3Bf");
    }

    #[test]
    fn hash_forms() {
        assert!(md5_b64_ok("1B2M2Y8AsgTpgAmY7PhCfg=="));
        for refused in [
            "",
            "1B2M2Y8AsgTpgAmY7PhCfg",
            "d41d8cd98f00b204e9800998ecf8427e",
            "AAAA",
        ] {
            assert!(!md5_b64_ok(refused), "{refused:?}");
        }

        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(sha256_hex_ok(sha256));
        assert!(!sha256_hex_ok(&sha256.to_uppercase()));
        assert!(!sha256_hex_ok(&sha256[1..]));
        assert!(!sha256_hex_ok("UNSIGNED-PAYLOAD"));
    }
}
