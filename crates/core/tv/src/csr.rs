//! Certificate requests of home servers
//!
//! A request may ask for exactly one thing: a certificate for the server's own
//! name, for a P-256 key the sender holds. Instead of looking for what must
//! not be there, [`check_csr`] rebuilds the few requests that are allowed and
//! compares bytes, so anything else is refused whatever it is.

use base64::{engine::general_purpose::STANDARD, Engine};
use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};

use crate::keys;

/// Largest request read, in DER bytes
const MAX_CSR_LENGTH: usize = 4096;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
/// `[0]`: the attributes of a request
const ATTRIBUTES: u8 = 0xa0;
/// `[2]`: a DNS name
const DNS_NAME: u8 = 0x82;

/// INTEGER 0: version 1 of a request
const VERSION: &[u8] = &[0x02, 0x01, 0x00];
/// BOOLEAN TRUE
const TRUE: &[u8] = &[0x01, 0x01, 0xff];
/// OID 2.5.4.3 (common name)
const COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
/// OID 2.5.29.17 (subject alternative name)
const SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
/// OID 1.2.840.113549.1.9.14 (extension request)
const EXTENSION_REQUEST: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
];
/// AlgorithmIdentifier of ECDSA with SHA-256
const ECDSA_SHA256: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// A request that passed [`check_csr`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrInfo {
    /// Public key, base64 of its DER form (as `TvServer::public_key`)
    pub spki: String,
    /// Fingerprint of that key (as `TvServer::key_fingerprint`)
    pub fingerprint: String,
}

/// Why a request was refused
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrError {
    /// Larger than any request that is allowed
    TooLarge,
    /// Not base64 of one request with nothing after it
    Malformed,
    /// Not a P-256 key
    Key,
    /// Not signed by its own key with ECDSA and SHA-256
    Signature,
    /// Asks for something other than exactly the one name
    Contents,
}

/// Check a certificate request (base64 of its DER form) for the name `host`
///
/// Accepted: a P-256 key, a valid signature by that key, `host` as the only
/// name in the only extension, and a subject that is empty or only `host`.
pub fn check_csr(csr: &str, host: &str) -> Result<CsrInfo, CsrError> {
    if csr.len() > MAX_CSR_LENGTH.div_ceil(3) * 4 {
        return Err(CsrError::TooLarge);
    }

    let der = STANDARD.decode(csr).map_err(|_| CsrError::Malformed)?;
    if der.len() > MAX_CSR_LENGTH {
        return Err(CsrError::TooLarge);
    }

    let Ok((&[], request)) = X509CertificationRequest::from_der(&der) else {
        return Err(CsrError::Malformed);
    };
    let info = &request.certification_request_info;

    let spki = info.subject_pki.raw;
    let key = keys::public_key_from_der(spki).ok_or(CsrError::Key)?;

    let signature: &[u8] = &request.signature_value.data;
    if !keys::verify_der(&key, info.raw, signature) {
        return Err(CsrError::Signature);
    }

    // Rebuilt from its three parts, so nothing hides beside them and the
    // algorithm is the one that was just checked
    let whole = tlv(
        SEQUENCE,
        &[info.raw, ECDSA_SHA256, &tlv(BIT_STRING, &[&[0], signature])],
    );
    if whole != der {
        return Err(CsrError::Signature);
    }

    if !allowed_contents(host, spki).any(|allowed| allowed == info.raw) {
        return Err(CsrError::Contents);
    }

    Ok(CsrInfo {
        spki: STANDARD.encode(spki),
        fingerprint: keys::fingerprint_der(spki),
    })
}

/// Every signed part a request for `host` with this key may have: three forms
/// of the subject, and the name marked critical or not
fn allowed_contents<'a>(host: &'a str, spki: &'a [u8]) -> impl Iterator<Item = Vec<u8>> + 'a {
    let name = |string| {
        let attribute = tlv(SEQUENCE, &[COMMON_NAME, &tlv(string, &[host.as_bytes()])]);
        tlv(SEQUENCE, &[&tlv(SET, &[&attribute])])
    };
    let subjects = [
        tlv(SEQUENCE, &[]),
        name(UTF8_STRING),
        name(PRINTABLE_STRING),
    ];

    let names = tlv(SEQUENCE, &[&tlv(DNS_NAME, &[host.as_bytes()])]);
    let names = tlv(OCTET_STRING, &[&names]);
    let attributes = [&[][..], TRUE].map(|critical| {
        let extension = tlv(SEQUENCE, &[SUBJECT_ALT_NAME, critical, &names]);
        let extensions = tlv(SET, &[&tlv(SEQUENCE, &[&extension])]);
        tlv(
            ATTRIBUTES,
            &[&tlv(SEQUENCE, &[EXTENSION_REQUEST, &extensions])],
        )
    });

    subjects.into_iter().flat_map(move |subject| {
        attributes
            .clone()
            .map(|attributes| tlv(SEQUENCE, &[VERSION, &subject, spki, &attributes]))
    })
}

/// One DER element: tag, length, and the parts one after the other
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];

    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let bytes = &bytes[length.leading_zeros() as usize / 8..];
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(bytes);
    }

    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use p256::{
        ecdsa::{signature::Signer, Signature, SigningKey},
        elliptic_curve::sec1::ToEncodedPoint,
        pkcs8::EncodePublicKey,
    };
    use rand::rngs::OsRng;

    use super::*;

    const HOST: &str = "abcdefgh.sloga.tv";

    /// Made with `openssl req -new -sha256`, one P-256 key: an empty subject,
    /// the name marked critical, and the name as the subject too
    const OPENSSL: [&str; 3] = [
        "MIHrMIGRAgEAMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR+jDnsqkuIsLhaWP+OzRVbLeNuBn/hnIXzDApL7C3CHjhuraqFQYaooPo/7ze0jQ6vYs6Dnbevocs66RWABbgQoC8wLQYJKoZIhvcNAQkOMSAwHjAcBgNVHREEFTATghFhYmNkZWZnaC5zbG9nYS50djAKBggqhkjOPQQDAgNJADBGAiEAv009vuDs8eLa0D2cSty11K5YGouMa3kQzeWpyGyz8oICIQDt9qm2ic9b6A9c7wpmxQ1xOI90kxL8dxQeeYuhL/Kf+g==",
        "MIHsMIGUAgEAMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR+jDnsqkuIsLhaWP+OzRVbLeNuBn/hnIXzDApL7C3CHjhuraqFQYaooPo/7ze0jQ6vYs6Dnbevocs66RWABbgQoDIwMAYJKoZIhvcNAQkOMSMwITAfBgNVHREBAf8EFTATghFhYmNkZWZnaC5zbG9nYS50djAKBggqhkjOPQQDAgNHADBEAiBSG0uqogVrD8FYj2KBwPHOZF1N7TvzMnqdiqaOrOaE1AIgYtZ86ykHlfY+9o9WpNzMS1Yw7euQlfXYRWCGuhKRtzY=",
        "MIIBBjCBrQIBADAcMRowGAYDVQQDDBFhYmNkZWZnaC5zbG9nYS50djBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABH6MOeyqS4iwuFpY/47NFVst424Gf+GchfMMCkvsLcIeOG6tqoVBhqig+j/vN7SNDq9izoOdt6+hyzrpFYAFuBCgLzAtBgkqhkiG9w0BCQ4xIDAeMBwGA1UdEQQVMBOCEWFiY2RlZmdoLnNsb2dhLnR2MAoGCCqGSM49BAMCA0gAMEUCIGkQos+mM6FuRbbXBghneH0VY26QdEqzpb+7jHgAvtbMAiEA2rysUQJeMEO1+aYNFd714h2v41KUlloRyMx3mm4GbKU=",
    ];
    /// The same request for a P-384 and an RSA key, and signed with SHA-384
    const OPENSSL_P384: &str = "MIIBJjCBrgIBADAAMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE9MefxcL4gGdeIMewQmgR8GaQuoBF4YPSh2ZticDFRD6ow/fsUm1DjC1KsvxVtg1dmnJNXYlm1z5EDzUqMurQpBx0iUSFIIcZIwV3AXKT+vjwzfKxVTK7wG7KFKCC07jWoC8wLQYJKoZIhvcNAQkOMSAwHjAcBgNVHREEFTATghFhYmNkZWZnaC5zbG9nYS50djAKBggqhkjOPQQDAgNnADBkAjACJ0U+yXoLGmGkW6fjCTEBaRxdbfHAibFJeZWCBF7Jl0UHRUuIXVTfaTSOWfxsIHACMDZaoJHdLivcQG3FsMuMHzKjYzOufRzPB8bSD2CbpSpYP9BdzzllmT9SMldkD0gNLg==";
    const OPENSSL_RSA: &str = "MIICdDCCAVwCAQAwADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIRqwXBY4lIZeZg7AxwV85b+iaDJGzgR3dKEEGseYGGD0mCVznPHkoOhkiThZHW6OC555y7UITAB113OCoyfiwVgbo6ELttBKByHP7xmatjNTOVO8x2lr2CTDKf64Kd9Kace0arl5W+zGNowbUKVHDxiz9KOXuaqeMojFpAd+jebkLyiCCnlONKyNIDJvryF0uAMsIFu555yh3yTp2x0zwK0Svt67lvTnyoCOwxjhiGPKsZuNAj9evcsTYIo+Us+uZ0GNiMFR6xRmEEUG/PqYXndUCZym5S4hSAN3C5Udb2zEP8VnxVixgsuBOIdSG5tzX5YtLwjz4SHSHkN+r8jBzsCAwEAAaAvMC0GCSqGSIb3DQEJDjEgMB4wHAYDVR0RBBUwE4IRYWJjZGVmZ2guc2xvZ2EudHYwDQYJKoZIhvcNAQELBQADggEBABKGvLstuHuUEeRkzuWvhw1b0MUOGHw8qavwPij02zSgLsDir9iJEy8idwXcVzvdxVZ7D9sy/T2ZR3e6cDHi5kdbcsBHZPZbt14VuOIdXC+UB0BaBXSIIxb7LN4clFJdJ/gauaCisIqUqPldShaoJ0BLNTa9aDAphHoIy5mjgPH+Bnj97hu+dP7sv2ib+iMedyou6+D5eFRA8N14hbbA0HgPRdseiDS9av5n3LCr2aGlLR0D2xnnaG73NZvZHAQqc/2vWPls2Q0d2dFEahS1D3zOMc1liKjkqVthARXk8mXFeax1T2YxPfaVlhVbd5od8z5b/kc8HjX2fnNVGKWPYn4=";
    const OPENSSL_SHA384: &str = "MIHqMIGRAgEAMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR+jDnsqkuIsLhaWP+OzRVbLeNuBn/hnIXzDApL7C3CHjhuraqFQYaooPo/7ze0jQ6vYs6Dnbevocs66RWABbgQoC8wLQYJKoZIhvcNAQkOMSAwHjAcBgNVHREEFTATghFhYmNkZWZnaC5zbG9nYS50djAKBggqhkjOPQQDAwNIADBFAiEA9R/D6sEIB9gyw4dy/XOUiEskrpY2xZs9LDKe6sui/tMCIE1yzFQVs1xayTtyOq8kaCxYBEH4EhaNN8J18xmp4Vaa";

    /// The parts of a request, all of them right until a test changes one
    struct Parts {
        key: SigningKey,
        version: Vec<u8>,
        subject: Vec<u8>,
        spki: Vec<u8>,
        extensions: Vec<Vec<u8>>,
        /// Attributes besides the extension request
        extra: Vec<Vec<u8>>,
        algorithm: Vec<u8>,
        /// Goes after the signature, inside the outer sequence
        inside: Vec<u8>,
        /// Goes after the whole request
        after: Vec<u8>,
    }

    impl Parts {
        fn new() -> Self {
            let key = SigningKey::random(&mut OsRng);
            let spki = key.verifying_key().to_public_key_der().unwrap();
            Self {
                version: VERSION.to_vec(),
                subject: tlv(SEQUENCE, &[]),
                spki: spki.as_bytes().to_vec(),
                extensions: vec![names(&[dns(HOST)])],
                extra: vec![],
                algorithm: ECDSA_SHA256.to_vec(),
                inside: vec![],
                after: vec![],
                key,
            }
        }

        fn info(&self) -> Vec<u8> {
            let extensions = tlv(SEQUENCE, &refs(&self.extensions));
            let mut attributes = vec![tlv(
                SEQUENCE,
                &[EXTENSION_REQUEST, &tlv(SET, &[&extensions])],
            )];
            attributes.extend(self.extra.iter().cloned());

            tlv(
                SEQUENCE,
                &[
                    &self.version,
                    &self.subject,
                    &self.spki,
                    &tlv(ATTRIBUTES, &refs(&attributes)),
                ],
            )
        }

        fn sealed(&self, info: &[u8], signature: &[u8]) -> String {
            let mut der = tlv(
                SEQUENCE,
                &[
                    info,
                    &self.algorithm,
                    &tlv(BIT_STRING, &[&[0], signature]),
                    &self.inside,
                ],
            );
            der.extend_from_slice(&self.after);
            STANDARD.encode(der)
        }

        fn build(&self) -> String {
            let info = self.info();
            self.sealed(&info, &self.sign(&info))
        }

        fn sign(&self, message: &[u8]) -> Vec<u8> {
            let signature: Signature = self.key.sign(message);
            signature.to_der().as_bytes().to_vec()
        }
    }

    fn refs(parts: &[Vec<u8>]) -> Vec<&[u8]> {
        parts.iter().map(Vec::as_slice).collect()
    }

    fn dns(name: &str) -> Vec<u8> {
        tlv(DNS_NAME, &[name.as_bytes()])
    }

    /// A subject alternative name extension holding these names
    fn names(names: &[Vec<u8>]) -> Vec<u8> {
        let value = tlv(OCTET_STRING, &[&tlv(SEQUENCE, &refs(names))]);
        tlv(SEQUENCE, &[SUBJECT_ALT_NAME, &value])
    }

    fn subject(entries: &[(&[u8], &str)]) -> Vec<u8> {
        let entries: Vec<Vec<u8>> = entries
            .iter()
            .map(|(oid, value)| {
                let entry = tlv(SEQUENCE, &[oid, &tlv(UTF8_STRING, &[value.as_bytes()])]);
                tlv(SET, &[&entry])
            })
            .collect();
        tlv(SEQUENCE, &refs(&entries))
    }

    /// The answer for a request changed by `change`
    fn check(change: impl FnOnce(&mut Parts)) -> Result<CsrInfo, CsrError> {
        let mut parts = Parts::new();
        change(&mut parts);
        check_csr(&parts.build(), HOST)
    }

    /// Fails if: a well-formed request made by OpenSSL is refused, or the
    /// answer is not the request's own key.
    #[test]
    fn requests_from_openssl_are_accepted() {
        for csr in OPENSSL {
            let info = check_csr(csr, HOST).unwrap();
            assert_eq!(
                info.fingerprint,
                "ebb2faf1d0ed37b188bb3ae37f57f6ecf0c8ffdbcbe03a99e0256427918f4e1b"
            );
            assert_eq!(keys::fingerprint(&info.spki), Some(info.fingerprint));
        }
    }

    /// Fails if: a request built from the parts below is refused as it is. It
    /// is the control of every test that changes one part.
    #[test]
    fn the_unchanged_request_is_accepted() {
        let parts = Parts::new();
        let info = check_csr(&parts.build(), HOST).unwrap();
        assert_eq!(info.spki, STANDARD.encode(&parts.spki));

        assert!(check(|p| p.subject = subject(&[(COMMON_NAME, HOST)])).is_ok());
        assert!(check(|p| {
            let entry = tlv(
                SEQUENCE,
                &[COMMON_NAME, &tlv(PRINTABLE_STRING, &[HOST.as_bytes()])],
            );
            p.subject = tlv(SEQUENCE, &[&tlv(SET, &[&entry])]);
        })
        .is_ok());
    }

    /// Fails if: a request naming anything besides the one host is accepted.
    /// Each has a valid key and signature, so only its contents refuse it.
    #[test]
    fn any_other_name_is_refused() {
        let host = || dns(HOST);
        let ip = tlv(0x87, &[&[9, 8, 7, 6]]);
        let email = tlv(0x81, &[b"a@sloga.tv"]);
        let uri = tlv(0x86, &[b"https://abcdefgh.sloga.tv"]);

        for (what, value) in [
            ("no name", vec![]),
            ("second name", vec![host(), dns("other.sloga.tv")]),
            ("second name first", vec![dns("other.sloga.tv"), host()]),
            ("the name twice", vec![host(), host()]),
            ("another name", vec![dns("other.sloga.tv")]),
            ("wildcard", vec![dns("*.sloga.tv")]),
            ("wildcard beside it", vec![host(), dns("*.sloga.tv")]),
            ("the domain", vec![dns("sloga.tv")]),
            ("a name under it", vec![dns("a.abcdefgh.sloga.tv")]),
            ("upper case", vec![dns("Abcdefgh.sloga.tv")]),
            ("trailing dot", vec![dns("abcdefgh.sloga.tv.")]),
            ("leading space", vec![dns(" abcdefgh.sloga.tv")]),
            ("zero byte", vec![dns("abcdefgh.sloga.tv\0.example.com")]),
            ("empty name", vec![dns("")]),
            ("ip only", vec![ip.clone()]),
            ("ip beside it", vec![host(), ip]),
            ("email only", vec![email.clone()]),
            ("email beside it", vec![host(), email]),
            ("uri beside it", vec![host(), uri]),
        ] {
            assert_eq!(
                check(|p| p.extensions = vec![names(&value)]),
                Err(CsrError::Contents),
                "{what}"
            );
        }
    }

    /// Fails if: the subject may hold anything but the host.
    #[test]
    fn any_other_subject_is_refused() {
        const ORGANIZATION: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0a];

        for entries in [
            vec![(COMMON_NAME, "other.sloga.tv")],
            vec![(COMMON_NAME, "ABCDEFGH.sloga.tv")],
            vec![(COMMON_NAME, "")],
            vec![(COMMON_NAME, HOST), (COMMON_NAME, "other.sloga.tv")],
            vec![(COMMON_NAME, HOST), (COMMON_NAME, HOST)],
            vec![(ORGANIZATION, "Sloga")],
            vec![(COMMON_NAME, HOST), (ORGANIZATION, "Sloga")],
        ] {
            assert_eq!(
                check(|p| p.subject = subject(&entries)),
                Err(CsrError::Contents),
                "{entries:?}"
            );
        }
    }

    /// Fails if: a request may ask for an extension besides the name, repeat
    /// it, or carry another attribute.
    #[test]
    fn extra_extensions_and_attributes_are_refused() {
        // 2.5.29.19 (basic constraints): a certificate authority
        let authority = tlv(
            SEQUENCE,
            &[
                &[0x06, 0x03, 0x55, 0x1d, 0x13],
                &tlv(OCTET_STRING, &[&tlv(SEQUENCE, &[TRUE])]),
            ],
        );
        // 1.3.6.1.4.1.99999.1, which no parser knows
        let unknown = tlv(
            SEQUENCE,
            &[
                &[
                    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01, 0x01,
                ],
                &tlv(OCTET_STRING, &[&[0x05, 0x00]]),
            ],
        );
        let name = || names(&[dns(HOST)]);

        for (what, extensions) in [
            ("none", vec![]),
            ("authority", vec![name(), authority.clone()]),
            ("authority first", vec![authority, name()]),
            ("unknown", vec![name(), unknown]),
            ("the name extension twice", vec![name(), name()]),
            (
                "a second name extension",
                vec![name(), names(&[dns("other.sloga.tv")])],
            ),
        ] {
            assert_eq!(
                check(|p| p.extensions = extensions),
                Err(CsrError::Contents),
                "{what}"
            );
        }

        // 1.2.840.113549.1.9.7 (challenge password), and a second extension
        // request with another name
        let password = tlv(
            SEQUENCE,
            &[
                &[
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x07,
                ],
                &tlv(SET, &[&tlv(UTF8_STRING, &[b"password"])]),
            ],
        );
        let other = names(&[dns("other.sloga.tv")]);
        let request = tlv(
            SEQUENCE,
            &[EXTENSION_REQUEST, &tlv(SET, &[&tlv(SEQUENCE, &[&other])])],
        );
        for extra in [password, request] {
            assert_eq!(check(|p| p.extra = vec![extra]), Err(CsrError::Contents));
        }
    }

    /// Fails if: a key other than P-256 is accepted, or the same key in a
    /// second form.
    #[test]
    fn other_keys_are_refused() {
        assert_eq!(check_csr(OPENSSL_P384, HOST), Err(CsrError::Key));
        assert_eq!(check_csr(OPENSSL_RSA, HOST), Err(CsrError::Key));

        assert_eq!(
            check(|p| {
                let point = p.key.verifying_key().as_affine().to_encoded_point(true);
                p.spki = tlv(
                    SEQUENCE,
                    &[&p.spki[2..23], &tlv(BIT_STRING, &[&[0], point.as_bytes()])],
                );
            }),
            Err(CsrError::Key)
        );
    }

    /// Fails if: a request is accepted without a valid signature by its own
    /// key, or with another algorithm.
    #[test]
    fn bad_signatures_are_refused() {
        // By another key
        assert_eq!(
            check(|p| p.key = SigningKey::random(&mut OsRng)),
            Err(CsrError::Signature)
        );

        // Over other contents
        let parts = Parts::new();
        let info = parts.info();
        let mut other = Parts::new();
        other.extensions = vec![names(&[dns("other.sloga.tv")])];
        let over_other = parts.sign(&other.info());
        assert_eq!(
            check_csr(&parts.sealed(&info, &over_other), HOST),
            Err(CsrError::Signature)
        );

        // Changed, empty and not a signature at all
        let mut changed = parts.sign(&info);
        *changed.last_mut().unwrap() ^= 1;
        for signature in [changed, vec![], vec![0; 64]] {
            assert_eq!(
                check_csr(&parts.sealed(&info, &signature), HOST),
                Err(CsrError::Signature)
            );
        }

        // Another algorithm, used and only claimed
        assert_eq!(check_csr(OPENSSL_SHA384, HOST), Err(CsrError::Signature));
        assert_eq!(
            check(|p| *p.algorithm.last_mut().unwrap() = 0x03),
            Err(CsrError::Signature)
        );
        assert_eq!(
            check(|p| p.algorithm = tlv(SEQUENCE, &[&ECDSA_SHA256[2..], &[0x05, 0x00]])),
            Err(CsrError::Signature)
        );
    }

    /// Fails if: bytes may follow the request or hide inside it.
    #[test]
    fn trailing_bytes_are_refused() {
        assert_eq!(check(|p| p.after = vec![0]), Err(CsrError::Malformed));
        let second = STANDARD.decode(Parts::new().build()).unwrap();
        assert_eq!(check(|p| p.after = second), Err(CsrError::Malformed));

        // Inside the outer sequence, after the signature
        assert!(check(|p| p.inside = vec![0x05, 0x00]).is_err());

        // Inside the value of the name extension, after the names
        assert_eq!(
            check(|p| {
                let list = tlv(SEQUENCE, &[&dns(HOST)]);
                let value = tlv(OCTET_STRING, &[&list, &[0x05, 0x00]]);
                p.extensions = vec![tlv(SEQUENCE, &[SUBJECT_ALT_NAME, &value])];
            }),
            Err(CsrError::Contents)
        );

        // After the attributes, signed
        let parts = Parts::new();
        let info = parts.info();
        let longer = tlv(SEQUENCE, &[&info[3..], &[0x05, 0x00]]);
        assert!(check_csr(&parts.sealed(&longer, &parts.sign(&longer)), HOST).is_err());
    }

    /// Fails if: another version, or text that is not one base64 request, is
    /// accepted.
    #[test]
    fn malformed_requests_are_refused() {
        assert!(check(|p| p.version = vec![0x02, 0x01, 0x01]).is_err());

        let good = Parts::new().build();
        assert!(check_csr(&good, HOST).is_ok(), "the control");
        for bad in [
            String::new(),
            "AAAA".to_string(),
            format!("{good}\n"),
            format!(" {good}"),
            format!("-----BEGIN CERTIFICATE REQUEST-----\n{good}"),
            good[..good.len() - 8].to_string(),
        ] {
            assert_eq!(check_csr(&bad, HOST), Err(CsrError::Malformed));
        }

        let padded = STANDARD.encode(vec![0u8; MAX_CSR_LENGTH]);
        assert_eq!(check_csr(&padded, HOST), Err(CsrError::Malformed));
        for length in [MAX_CSR_LENGTH + 1, MAX_CSR_LENGTH + 100, 1 << 20] {
            assert_eq!(
                check_csr(&STANDARD.encode(vec![0u8; length]), HOST),
                Err(CsrError::TooLarge)
            );
        }
    }

    /// Fails if: a good request passes for a server with another name.
    #[test]
    fn a_request_is_only_good_for_its_own_host() {
        let good = Parts::new().build();
        assert!(check_csr(&good, HOST).is_ok(), "the control");
        for host in ["other.sloga.tv", "ABCDEFGH.SLOGA.TV", "sloga.tv", ""] {
            assert_eq!(check_csr(&good, host), Err(CsrError::Contents), "{host}");
        }
    }

    /// Fails if: a length of 128 bytes or more is written wrongly.
    #[test]
    fn long_elements_get_long_lengths() {
        assert_eq!(tlv(4, &[&[7; 127]])[..2], [4, 127]);
        assert_eq!(tlv(4, &[&[7; 128]])[..3], [4, 0x81, 128]);
        assert_eq!(tlv(4, &[&[7; 255]])[..3], [4, 0x81, 255]);
        assert_eq!(tlv(4, &[&[7; 256]])[..4], [4, 0x82, 1, 0]);
    }
}
