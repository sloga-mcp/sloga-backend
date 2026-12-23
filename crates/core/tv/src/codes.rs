//! Pairing codes, secrets and the hashes stored in their place
//!
//! A code is short because someone types it, so it is stored only as a keyed
//! hash: without `features.tv.code_key` a stored hash cannot be tried against
//! every possible code. A secret has 256 random bits, so a plain SHA-256 is
//! enough for it.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, Rng, RngCore};
use revolt_database::TvPairingKind;
use sha2::{Digest, Sha256};

/// Starts the credential of a home server
pub const HOME_SECRET_PREFIX: &str = "slgtvh_";
/// Starts the credential of a TV
pub const DEVICE_SECRET_PREFIX: &str = "slgtvd_";
/// Starts the secret a pairing is polled with
pub const POLL_SECRET_PREFIX: &str = "slgtvp_";

/// Length of the random part of a secret: 32 bytes as base64url
const SECRET_LENGTH: usize = 43;

/// Letters and digits of a server code: no vowels, and nothing that is easily
/// read as something else
const SERVER_CODE_ALPHABET: &[u8; 28] = b"BCDFGHJKLMNPQRSTVWXZ23456789";
/// Characters of a host name label: lower case, and none that is easily read
/// as something else. The letters come first.
const LABEL_ALPHABET: &[u8; 27] = b"bcdfghjkmnpqrstvwxz23456789";
/// How many of them are letters
const LABEL_LETTERS: usize = 19;
/// Length of a label
const LABEL_LENGTH: usize = 10;
/// Length of a server code without its dash
const SERVER_CODE_LENGTH: usize = 10;
/// Length of a TV code
const TV_CODE_LENGTH: usize = 6;
/// Longest text read as a code, separators included
const MAX_CODE_INPUT: usize = 32;

/// A new TV code: six digits
pub fn new_tv_code() -> String {
    format!("{:06}", OsRng.gen_range(0..1_000_000u32))
}

/// A new server code, without the dash it is shown with
pub fn new_server_code() -> String {
    (0..SERVER_CODE_LENGTH)
        .map(|_| SERVER_CODE_ALPHABET[OsRng.gen_range(0..SERVER_CODE_ALPHABET.len())] as char)
        .collect()
}

/// A new host name label for a server; it starts with a letter
pub fn new_label() -> String {
    (0..LABEL_LENGTH)
        .map(|n| match n {
            0 => LABEL_LETTERS,
            _ => LABEL_ALPHABET.len(),
        })
        .map(|choices| LABEL_ALPHABET[OsRng.gen_range(0..choices)] as char)
        .collect()
}

/// A code as people see it: a server code reads `XXXXX-XXXXX`, a TV code is
/// shown as it is
pub fn display_code(code: &str) -> String {
    match (code.len(), code.get(..5), code.get(5..)) {
        (SERVER_CODE_LENGTH, Some(first), Some(last)) => format!("{first}-{last}"),
        _ => code.to_string(),
    }
}

/// Read a typed code: letter case, spaces and dashes do not matter
///
/// `None` for anything that cannot be a code. The two kinds differ in length,
/// so a typed code has exactly one meaning.
pub fn normalise_code(input: &str) -> Option<(TvPairingKind, String)> {
    if input.len() > MAX_CODE_INPUT {
        return None;
    }

    let code: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if code.len() == TV_CODE_LENGTH && code.bytes().all(|b| b.is_ascii_digit()) {
        Some((TvPairingKind::Tv, code))
    } else if code.len() == SERVER_CODE_LENGTH
        && code.bytes().all(|b| SERVER_CODE_ALPHABET.contains(&b))
    {
        Some((TvPairingKind::Server, code))
    } else {
        None
    }
}

/// The hash a pairing code is stored and looked up by
///
/// `key` is `features.tv.code_key`, `code` the text [`normalise_code`] gave.
pub fn code_hash(key: &str, kind: &TvPairingKind, code: &str) -> String {
    let kind = match kind {
        TvPairingKind::Server => "server",
        TvPairingKind::Tv => "tv",
    };

    keyed_hash(key, &format!("sloga-tv-code-v1\n{kind}\n{code}"))
}

/// The hash a network address is compared and counted by
pub fn ip_hash(key: &str, ip: &str) -> String {
    keyed_hash(key, &format!("sloga-tv-ip-v1\n{ip}"))
}

/// HMAC-SHA256 as lowercase hex
fn keyed_hash(key: &str, message: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC takes a key of any length");
    mac.update(message.as_bytes());
    format!("{:x}", mac.finalize().into_bytes())
}

/// A new secret: `prefix`, then 32 random bytes as base64url
pub fn new_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Whether this text has the form of a home server's credential
///
/// The server makes it itself, so the form is all there is to check.
pub fn is_home_credential(credential: &str) -> bool {
    credential
        .strip_prefix(HOME_SECRET_PREFIX)
        .is_some_and(|random| {
            random.len() == SECRET_LENGTH
                && random
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// The hash a secret is stored and compared by: SHA-256 of its whole text as
/// lowercase hex
pub fn secret_hash(secret: &str) -> String {
    format!("{:x}", Sha256::digest(secret.as_bytes()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// Fails if: a generated code has the wrong shape, does not read back as
    /// its own kind, or never starts with a zero.
    #[test]
    fn generated_codes_read_back_as_their_kind() {
        let mut leading_zero = false;
        for _ in 0..2000 {
            let code = new_tv_code();
            assert_eq!(code.len(), 6);
            leading_zero |= code.starts_with('0');
            assert_eq!(
                normalise_code(&display_code(&code)),
                Some((TvPairingKind::Tv, code))
            );
        }
        assert!(leading_zero);

        let mut seen = HashSet::new();
        for _ in 0..2000 {
            let code = new_server_code();
            seen.extend(code.bytes());
            let shown = display_code(&code);
            assert_eq!(shown.len(), 11);
            assert_eq!(shown.as_bytes()[5], b'-');
            assert_eq!(normalise_code(&shown), Some((TvPairingKind::Server, code)));
        }
        assert_eq!(
            seen,
            SERVER_CODE_ALPHABET.iter().copied().collect::<HashSet<_>>(),
            "every character of the alphabet is used, and no other"
        );
    }

    /// Fails if: a label is not ten characters of its alphabet, starts with a
    /// digit, or some character never comes up.
    #[test]
    fn labels_start_with_a_letter() {
        let alphabet = "bcdfghjkmnpqrstvwxz23456789";
        let mut first = HashSet::new();
        let mut rest = HashSet::new();
        for _ in 0..2000 {
            let label = new_label();
            assert_eq!(label.len(), 10, "{label}");
            first.extend(label.chars().take(1));
            rest.extend(label.chars().skip(1));
        }
        let letters = alphabet.chars().filter(char::is_ascii_alphabetic);
        assert_eq!(first, letters.collect());
        assert_eq!(rest, alphabet.chars().collect());
    }

    /// Fails if: a code is only understood exactly as shown, or text that is
    /// not a code is taken for one.
    #[test]
    fn typed_codes_are_normalised() {
        let tv = Some((TvPairingKind::Tv, "012345".to_string()));
        for input in ["012345", "012 345", "012-345", " 0 1 2 3 4 5 "] {
            assert_eq!(normalise_code(input), tv, "{input}");
        }

        let server = Some((TvPairingKind::Server, "BCDFG23456".to_string()));
        for input in [
            "BCDFG-23456",
            "bcdfg23456",
            "bcdfg 23456",
            " BCDFG - 23456 ",
        ] {
            assert_eq!(normalise_code(input), server, "{input}");
        }
        // Ten digits of the alphabet are a server code, not a long TV code
        assert_eq!(
            normalise_code("23456-78923"),
            Some((TvPairingKind::Server, "2345678923".to_string()))
        );

        for input in [
            "",
            "12345",
            "1234567",
            "12345a",
            "BCDFG2345",
            "BCDFG234567",
            "ACDFG23456",
            "BCDFG23450",
            "BCDFG_23456",
            "\u{0661}\u{0662}\u{0663}",
            "\u{ff11}\u{ff12}",
            "012345\n",
            "0 1 2 3 4 5                      ",
        ] {
            assert_eq!(normalise_code(input), None, "{input:?}");
        }
    }

    /// Fails if: a hash ignores the key, the kind or the code, a code and an
    /// address share a hash, or a stored hash stops matching after an update.
    #[test]
    fn keyed_hashes_depend_on_every_part() {
        let base = code_hash(KEY, &TvPairingKind::Tv, "012345");
        // From `openssl dgst -sha256 -hmac`
        assert_eq!(
            base,
            "65f37a226914e5648453ab5d904535d9d4fc5f14c4bc57dcff3aeb4bc9285c22"
        );
        assert_eq!(
            ip_hash(KEY, "9.8.7.6"),
            "46587e43f27e568118bc5c228bfb2d44969364ae986e2f70364ab250fc61058d"
        );

        for other in [
            code_hash(&KEY.replace("00", "01"), &TvPairingKind::Tv, "012345"),
            code_hash(KEY, &TvPairingKind::Server, "012345"),
            code_hash(KEY, &TvPairingKind::Tv, "012346"),
            ip_hash(KEY, "012345"),
        ] {
            assert_ne!(base, other);
        }
    }

    /// Fails if: a secret lacks its prefix or its 32 random bytes, two are
    /// equal, or the stored hash is not SHA-256 of the whole text.
    #[test]
    fn secrets_are_random_and_hash_as_a_whole() {
        for prefix in [HOME_SECRET_PREFIX, DEVICE_SECRET_PREFIX, POLL_SECRET_PREFIX] {
            let secret = new_secret(prefix);
            let random = secret.strip_prefix(prefix).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(random).unwrap().len(), 32);
            assert_ne!(secret, new_secret(prefix));
            assert_ne!(secret_hash(&secret), secret_hash(random));
        }

        assert_eq!(
            secret_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Fails if: the secret of a sign-in code is hashed as anything but its
    /// text. Released helpers and apps hash it the same way.
    #[test]
    fn a_sign_in_secret_is_hashed_as_text() {
        assert_eq!(
            secret_hash(&"0123456789ABCDEF".repeat(4)),
            "0ea37c243f60974b0d54c6b2d76cece3f4c742492cce48eaf81f357931d6d69e"
        );
    }

    /// Fails if: a credential in the right form is refused, or one in any
    /// other form is not.
    #[test]
    fn only_a_home_credential_has_its_form() {
        assert!(is_home_credential(&new_secret(HOME_SECRET_PREFIX)));
        let random = format!("{}-_09", "aZ".repeat(19) + "b");
        assert_eq!(random.len(), 43);
        assert!(is_home_credential(&format!("slgtvh_{random}")));

        for bad in [
            String::new(),
            "slgtvh_".to_string(),
            random.clone(),
            new_secret(DEVICE_SECRET_PREFIX),
            format!("SLGTVH_{random}"),
            format!(" slgtvh_{random}"),
            format!("slgtvh_{random}\n"),
            format!("slgtvh_{random}a"),
            format!("slgtvh_{}", &random[1..]),
            format!("slgtvh_{}=", &random[1..]),
            format!("slgtvh_{}+", &random[1..]),
            format!("slgtvh_{}\u{e9}", &random[2..]),
        ] {
            assert!(!is_home_credential(&bad), "{bad:?}");
        }
    }
}
