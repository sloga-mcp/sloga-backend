//! The key of a home server: parsing, fingerprints and signed messages
//!
//! Every server has one ECDSA P-256 key. It signs the outside check and the
//! linking step, and it is the key of the server's certificate.

use std::net::SocketAddrV4;

use base64::{engine::general_purpose::STANDARD, Engine};
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use sha2::{Digest, Sha256};

/// Longest accepted base64 public key (a P-256 key is 124 characters)
const MAX_KEY_LENGTH: usize = 256;
/// Longest accepted base64 signature (a P-256 one is at most 96 characters)
const MAX_SIGNATURE_LENGTH: usize = 128;

/// Read a public key: base64 of the DER `SubjectPublicKeyInfo`
///
/// P-256 only, and only in its one canonical form (uncompressed point, padded
/// base64, nothing after it), so a key has exactly one stored text and one
/// fingerprint.
pub fn parse_public_key(spki: &str) -> Option<VerifyingKey> {
    if spki.len() > MAX_KEY_LENGTH {
        return None;
    }

    public_key_from_der(&STANDARD.decode(spki).ok()?)
}

/// As [`parse_public_key`], from the DER bytes
pub(crate) fn public_key_from_der(der: &[u8]) -> Option<VerifyingKey> {
    let key = VerifyingKey::from_public_key_der(der).ok()?;
    let canonical = key.to_public_key_der().ok()?;

    (canonical.as_bytes() == der).then_some(key)
}

/// SHA-256 of the DER public key as lowercase hex, `None` for a key
/// [`parse_public_key`] refuses
pub fn fingerprint(spki: &str) -> Option<String> {
    parse_public_key(spki)?;
    Some(fingerprint_der(&STANDARD.decode(spki).ok()?))
}

/// SHA-256 of DER bytes as lowercase hex
pub(crate) fn fingerprint_der(der: &[u8]) -> String {
    format!("{:x}", Sha256::digest(der))
}

/// What a home server signs to answer the outside check
pub fn check_message(server_id: &str, host: &str, address: SocketAddrV4, nonce: &str) -> String {
    format!("sloga-tv-check-v1\n{server_id}\n{host}\n{address}\n{nonce}")
}

/// What a home server signs to finish linking
///
/// `credential_hash` is the hash of the credential the server made for
/// itself, so nobody else can link the server with a credential of their own.
pub fn link_message(pairing_id: &str, fingerprint: &str, credential_hash: &str) -> String {
    format!("sloga-tv-link-v1\n{pairing_id}\n{fingerprint}\n{credential_hash}")
}

/// Whether `signature` (base64 of the DER form) is this key's signature over
/// `message`, ECDSA with SHA-256
pub fn verify(spki: &str, message: &str, signature: &str) -> bool {
    if signature.len() > MAX_SIGNATURE_LENGTH {
        return false;
    }

    let Some(key) = parse_public_key(spki) else {
        return false;
    };
    let Ok(der) = STANDARD.decode(signature) else {
        return false;
    };

    verify_der(&key, message.as_bytes(), &der)
}

/// As [`verify`], on bytes
pub(crate) fn verify_der(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    Signature::from_der(signature).is_ok_and(|signature| key.verify(message, &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use p256::{
        ecdsa::{signature::Signer, SigningKey},
        elliptic_curve::sec1::ToEncodedPoint,
    };
    use rand::rngs::OsRng;

    use super::*;

    fn spki(key: &SigningKey) -> String {
        let der = key.verifying_key().to_public_key_der().unwrap();
        STANDARD.encode(der.as_bytes())
    }

    fn sign(key: &SigningKey, message: &str) -> String {
        let signature: Signature = key.sign(message.as_bytes());
        STANDARD.encode(signature.to_der().as_bytes())
    }

    /// `openssl ecparam -genkey -name prime256v1`, then `openssl pkey -pubout`
    const OPENSSL_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5YOZj431YBZYCcPjGXt894+exBK2P6nYTO796bL0sLCEL5Go5xZ9pdP3GrIMEsFlx18A7ZtiCoxgb3gmne2IeQ==";
    /// SHA-256 of that DER, from `sha256sum`
    const OPENSSL_FINGERPRINT: &str =
        "eaccee1386714177880f3f2f6a77501a4dcbdbcbf4c0cfccf37daf1aa3b06794";
    /// `openssl dgst -sha256 -sign` over
    /// `sloga-tv-link-v1\npairing\nprint\nhash`
    const OPENSSL_SIGNATURE: &str = "MEUCIBiA3iAIPkIaxHjSsKXOfSIJnVXy/u47JfSEyNiqpwUeAiEA7kRqZViH0pXuaqfC+8oa/KiMFJHhsn5nNDAbREZ4AiU=";

    /// Fails if: a key, fingerprint or signature made by OpenSSL is not
    /// understood, or the hash is not over the DER bytes.
    #[test]
    fn openssl_material_is_accepted() {
        assert!(parse_public_key(OPENSSL_KEY).is_some());
        assert_eq!(
            fingerprint(OPENSSL_KEY).as_deref(),
            Some(OPENSSL_FINGERPRINT)
        );
        assert!(verify(
            OPENSSL_KEY,
            &link_message("pairing", "print", "hash"),
            OPENSSL_SIGNATURE
        ));
        assert!(!verify(
            OPENSSL_KEY,
            &link_message("pairing", "print", "other"),
            OPENSSL_SIGNATURE
        ));
    }

    /// Fails if: anything but the one canonical text of a P-256 key parses.
    #[test]
    fn only_canonical_p256_keys_parse() {
        let key = SigningKey::random(&mut OsRng);
        let good = spki(&key);
        assert!(parse_public_key(&good).is_some(), "the control");

        let der = STANDARD.decode(&good).unwrap();

        let mut trailing = der.clone();
        trailing.push(0);

        // Same key, compressed point: a second text for one key
        let point = key.verifying_key().as_affine().to_encoded_point(true);
        let mut compressed = vec![0x30, 0x39];
        compressed.extend_from_slice(&der[2..23]);
        compressed.extend_from_slice(&[0x03, 0x22, 0x00]);
        compressed.extend_from_slice(point.as_bytes());
        assert!(
            VerifyingKey::from_public_key_der(&compressed).is_ok(),
            "the control: it is a valid key"
        );

        // A valid key of another type
        let ed25519 = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

        for bad in [
            STANDARD.encode(&trailing),
            STANDARD.encode(&compressed),
            ed25519.to_string(),
            good.trim_end_matches('=').to_string(),
            format!("{good}\n"),
            format!(" {good}"),
            String::new(),
            "A".repeat(MAX_KEY_LENGTH + 4),
        ] {
            assert!(parse_public_key(&bad).is_none(), "{bad}");
            assert!(fingerprint(&bad).is_none(), "{bad}");
        }
    }

    /// Fails if: the text of a signed message changes. Released helpers sign
    /// exactly these bytes.
    #[test]
    fn signed_messages_have_a_fixed_text() {
        assert_eq!(
            check_message(
                "01SERVER",
                "abc.sloga.tv",
                SocketAddrV4::new(Ipv4Addr::new(9, 8, 7, 6), 8443),
                "nonce"
            ),
            "sloga-tv-check-v1\n01SERVER\nabc.sloga.tv\n9.8.7.6:8443\nnonce"
        );
        assert_eq!(
            link_message("01PAIRING", "aabb", "ccdd"),
            "sloga-tv-link-v1\n01PAIRING\naabb\nccdd"
        );
    }

    /// Fails if: a signature by another key, over another message, or in
    /// another encoding verifies.
    #[test]
    fn only_the_right_signature_verifies() {
        let key = SigningKey::random(&mut OsRng);
        let other = SigningKey::random(&mut OsRng);
        let message = "sloga-tv-test";
        let signature = sign(&key, message);

        assert!(verify(&spki(&key), message, &signature), "the control");
        assert!(!verify(&spki(&other), message, &signature));
        assert!(!verify(&spki(&key), "sloga-tv-tesT", &signature));
        assert!(!verify(&spki(&key), message, &sign(&other, message)));
        assert!(!verify(&spki(&key), message, ""));
        assert!(!verify("", message, &signature));

        // The fixed-size form is not the DER form
        let raw: Signature = key.sign(message.as_bytes());
        assert!(!verify(
            &spki(&key),
            message,
            &STANDARD.encode(raw.to_bytes())
        ));

        let mut long = STANDARD.decode(&signature).unwrap();
        long.push(0);
        assert!(!verify(&spki(&key), message, &STANDARD.encode(long)));
    }
}
