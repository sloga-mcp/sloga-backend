//! Checks of the device ledger statement format and chain rules against the
//! shared test data in `vectors.rs`. Nothing here touches a database.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use super::model::*;
use super::vectors::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn signing_key(seed_hex: &str) -> SigningKey {
    let seed: [u8; 32] = unhex(seed_hex).try_into().expect("a seed is 32 bytes");
    SigningKey::from_bytes(&seed)
}

/// The limits are the numbers the public API description states and apps are
/// written against, so each one is compared with its literal value here.
/// `MAX_LEDGER_RANGE` is the size of one read and is not part of that text.
#[test]
fn the_limits_are_the_published_numbers() {
    assert_eq!(MAX_LEDGER_BODY_LEN, 16_384);
    assert_eq!(LEDGER_SIGNATURE_LEN, 86);
    assert_eq!(MAX_LEDGER_GET_BYTES, 262_144, "256 KiB");
    assert_eq!(MAX_LEDGER_ANSWER_BYTES, 2_097_152, "2 MiB");
    assert_eq!(MAX_LEDGER_RANGE, 32);
    assert_eq!(MAX_LEDGER_TARGETS, 100);
    assert_eq!(MAX_LEDGER_TARGETS_PAIR, 20);
}

/// Strict Ed25519 verification of an unpadded base64 signature.
fn verifies_strictly(key: &[u8; 32], message: &str, signature_b64: &str) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    let Ok(raw) = STANDARD_NO_PAD.decode(signature_b64) else {
        return false;
    };
    let Ok(raw) = <[u8; 64]>::try_from(raw) else {
        return false;
    };
    key.verify_strict(message.as_bytes(), &Signature::from_bytes(&raw))
        .is_ok()
}

/// The class a result ended in: `"ok"`, or the name of the refusal.
fn outcome<T>(result: Result<T, Reject>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(reject) => reject.class(),
    }
}

/// Records `name` unless `holds`.
fn note(failed: &mut Vec<String>, holds: bool, name: String) {
    if !holds {
        failed.push(name);
    }
}

/// Records `name` with both classes unless `result` ended in `expected`.
fn note_outcome<T>(
    failed: &mut Vec<String>,
    name: &str,
    result: Result<T, Reject>,
    expected: &str,
) {
    let got = outcome(result);
    if got != expected {
        failed.push(format!("{name}: expected {expected}, got {got}"));
    }
}

fn assert_no_mismatch(failed: &[String]) {
    assert!(failed.is_empty(), "{} mismatch(es):\n{}", failed.len(), failed.join("\n"));
}

fn pairs(chain: &'static [Step]) -> impl Iterator<Item = (&'static str, &'static str)> {
    chain.iter().map(|step| (step.body, step.sig))
}

/// The ed25519 key a statement lists for a device id.
fn listed_key(statement: &Statement, device_id: &str) -> Option<[u8; 32]> {
    statement
        .entries
        .iter()
        .find(|entry| entry.device_id == device_id)
        .map(|entry| entry.ed25519)
}

#[test]
fn test_data_matches_its_digest() {
    let mut hasher = Sha256::new();
    for text in all_strings() {
        let length = u32::try_from(text.len()).expect("a test string fits in 32 bits");
        hasher.update(length.to_be_bytes());
        hasher.update(text.as_bytes());
    }
    assert_eq!(hex(hasher.finalize().as_slice()), DIGEST);
}

/// Every step of an accepted chain, taken on its own: text round trip, hash,
/// and the signature rebuilt from the signer's seed.
fn accepted_step_mismatches(label: &str, chain: &[Step]) -> Vec<String> {
    let mut failed = Vec::new();
    for (index, step) in chain.iter().enumerate() {
        let name = format!("{label}[{index}]");
        let statement = match Statement::parse(step.body) {
            Ok(statement) => statement,
            Err(reject) => {
                failed.push(format!("{name}: parse refused with {}", reject.class()));
                continue;
            }
        };
        note(
            &mut failed,
            statement.render() == step.body,
            format!("{name}: render differs from the body"),
        );
        note(
            &mut failed,
            statement.clone().build() == Ok(step.body.to_string()),
            format!("{name}: build differs from the body"),
        );
        note(
            &mut failed,
            hex(&statement_hash(step.body)) == step.hash,
            format!("{name}: hash"),
        );

        // The signer's key is the one the step before lists for it; the
        // first step lists its own.
        let listing = if index == 0 {
            Ok(statement.clone())
        } else {
            Statement::parse(chain[index - 1].body)
        };
        let listed = listing
            .ok()
            .and_then(|listing| listed_key(&listing, &statement.signer));
        let key = signing_key(step.seed);
        note(
            &mut failed,
            listed == Some(key.verifying_key().to_bytes()),
            format!("{name}: seed does not give the listed signer key"),
        );
        let signature = STANDARD_NO_PAD.encode(key.sign(step.body.as_bytes()).to_bytes());
        note(
            &mut failed,
            signature == step.sig,
            format!("{name}: signature differs when rebuilt from the seed"),
        );
    }
    failed
}

#[test]
fn accepted_steps_round_trip_and_rebuild_their_signatures() {
    let mut failed = accepted_step_mismatches("V1", V1);
    failed.extend(accepted_step_mismatches("V1B", V1B));
    assert_no_mismatch(&failed);
}

/// A whole chain through `check_chain`, with and without an expected root,
/// plus the chains that must not be accepted.
fn whole_chain_mismatches(label: &str, chain: &'static [Step]) -> Vec<String> {
    let mut failed = Vec::new();

    match check_chain(USER, None, pairs(chain)) {
        Err(reject) => failed.push(format!("{label}: expected ok, got {}", reject.class())),
        Ok(steps) => {
            note(
                &mut failed,
                steps.len() == chain.len(),
                format!("{label}: {} results for {} steps", steps.len(), chain.len()),
            );
            for (index, (checked, step)) in steps.iter().zip(chain).enumerate() {
                let kind = checked.kind().name();
                note(
                    &mut failed,
                    kind == step.kind,
                    format!("{label}[{index}]: expected {}, got {kind}", step.kind),
                );
                note(
                    &mut failed,
                    hex(checked.held().hash()) == step.hash,
                    format!("{label}[{index}]: result holds another statement"),
                );
            }
        }
    }

    let root = statement_hash(chain[0].body);
    let second = statement_hash(chain[1].body);
    let mut flipped = root;
    flipped[0] ^= 1;

    note_outcome(
        &mut failed,
        &format!("{label}: expected root is the first hash"),
        check_chain(USER, Some(&root), pairs(chain)),
        "ok",
    );
    note_outcome(
        &mut failed,
        &format!("{label}: expected root differs by one bit"),
        check_chain(USER, Some(&flipped), pairs(chain)),
        "link",
    );
    note_outcome(
        &mut failed,
        &format!("{label}: expected root is the second hash"),
        check_chain(USER, Some(&second), pairs(chain)),
        "link",
    );
    note_outcome(
        &mut failed,
        &format!("{label}: empty chain"),
        check_chain(USER, None, Vec::<(&str, &str)>::new()),
        "link",
    );
    note_outcome(
        &mut failed,
        &format!("{label}: empty chain with an expected root"),
        check_chain(USER, Some(&root), Vec::<(&str, &str)>::new()),
        "link",
    );
    note_outcome(
        &mut failed,
        &format!("{label}: chain from the second step"),
        check_chain(USER, None, pairs(&chain[1..])),
        "link",
    );
    note_outcome(
        &mut failed,
        &format!("{label}: chain from the second step, its hash expected"),
        check_chain(USER, Some(&second), pairs(&chain[1..])),
        "link",
    );

    // The same refusals, compared as values and not by class name.
    note(
        &mut failed,
        check_chain(USER, Some(&flipped), pairs(chain)).err() == Some(Reject::Link),
        format!("{label}: another root is not Reject::Link"),
    );
    note(
        &mut failed,
        check_chain(USER, None, Vec::<(&str, &str)>::new()).err() == Some(Reject::Link),
        format!("{label}: empty chain is not Reject::Link"),
    );
    note(
        &mut failed,
        check_chain(USER, None, pairs(&chain[1..])).err() == Some(Reject::Link),
        format!("{label}: chain from the second step is not Reject::Link"),
    );

    failed
}

#[test]
fn whole_chains_are_accepted_with_their_kinds_and_root_is_enforced() {
    let mut failed = whole_chain_mismatches("V1", V1);
    failed.extend(whole_chain_mismatches("V1B", V1B));
    assert_no_mismatch(&failed);
}

#[test]
fn long_chain_reaches_the_active_limits_and_the_largest_time() {
    let tenth = Statement::parse(V1B[9].body).expect("the tenth step parses");
    let active = tenth.entries.iter().filter(|entry| entry.active).count();
    let active_signers = tenth
        .entries
        .iter()
        .filter(|entry| entry.active && entry.is_signer)
        .count();
    assert_eq!(active, 10);
    assert_eq!(active_signers, 3);

    let last = Statement::parse(V1B[V1B.len() - 1].body).expect("the last step parses");
    assert_eq!(last.at, 9_007_199_254_740_991);
}

#[test]
fn join_proofs_match_the_listed_bytes_and_verify_only_as_made() {
    let root = statement_hash(V1[0].body);
    let mut other_root = root;
    other_root[31] ^= 0x80;
    let other_user = "01HZXV6D3M8Q4T7W9Y2B5C0FGM";
    assert_ne!(other_user, USER);

    let mut failed = Vec::new();
    for (index, step) in [1usize, 4].into_iter().enumerate() {
        let name = format!("V2[{index}]");
        let join = &V2[index];
        let statement = Statement::parse(V1[step].body).expect("an accepted step parses");
        let entry = statement.entries.last().expect("a statement has entries");

        note(
            &mut failed,
            join_proof_bytes(
                USER,
                &root,
                &entry.device_id,
                &entry.ed25519,
                &entry.curve25519,
            ) == Ok(join.bytes.to_string()),
            format!("{name}: proof bytes"),
        );
        match &entry.proof {
            Proof::Join(raw) => note(
                &mut failed,
                STANDARD_NO_PAD.encode(raw) == join.sig,
                format!("{name}: proof text"),
            ),
            Proof::Genesis => failed.push(format!("{name}: the added entry has no proof")),
        }
        note(
            &mut failed,
            STANDARD_NO_PAD.encode(entry.ed25519) == join.ed25519,
            format!("{name}: ed25519 key"),
        );
        note(
            &mut failed,
            verifies_strictly(&entry.ed25519, join.bytes, join.sig),
            format!("{name}: listed proof is not a signature over the listed bytes"),
        );

        note_outcome(
            &mut failed,
            &format!("{name}: own user and root"),
            verify_join_proof(USER, &root, entry),
            "ok",
        );
        note(
            &mut failed,
            verify_join_proof(USER, &other_root, entry) == Err(Reject::JoinProof),
            format!("{name}: another root is not Reject::JoinProof"),
        );
        note(
            &mut failed,
            verify_join_proof(other_user, &root, entry) == Err(Reject::JoinProof),
            format!("{name}: another user is not Reject::JoinProof"),
        );

        let mut unproven = entry.clone();
        unproven.proof = Proof::Genesis;
        note(
            &mut failed,
            verify_join_proof(USER, &root, &unproven) == Err(Reject::JoinProof),
            format!("{name}: same entry without its proof is not Reject::JoinProof"),
        );
        let first = &statement.entries[0];
        note(
            &mut failed,
            first.proof == Proof::Genesis
                && verify_join_proof(USER, &root, first) == Err(Reject::JoinProof),
            format!("{name}: first entry is not Reject::JoinProof"),
        );
    }
    assert_no_mismatch(&failed);
}

#[test]
fn largest_statement_round_trips_and_verifies() {
    assert_eq!(V3_LEN, 15_996);
    assert_eq!(V3_BODY.len(), V3_LEN);

    let statement = Statement::parse(V3_BODY).expect("the largest statement parses");
    assert!(statement.render() == V3_BODY, "render differs from the body");
    assert_eq!(statement.entries.len(), 64);
    assert_eq!(hex(&statement_hash(V3_BODY)), V3_HASH);

    let signer = statement
        .entries
        .iter()
        .find(|entry| entry.device_id == statement.signer)
        .expect("the signer is listed");
    assert!(
        verifies_strictly(&signer.ed25519, V3_BODY, V3_SIG),
        "the signature does not verify under the signer's listed key"
    );
    assert!(
        !verifies_strictly(&signer.ed25519, V1[0].body, V3_SIG),
        "the signature verifies over another body"
    );

    let held = Held::from_stored(V3_BODY).expect("the largest statement can be held");
    assert_eq!(hex(held.hash()), V3_HASH);
    assert!(held.statement() == &statement, "the held statement differs");
}

#[test]
fn parse_table_rows_end_in_their_listed_class() {
    let mut failed = Vec::new();
    let mut accepted = 0usize;
    let mut refused = 0usize;
    for row in PARSE_ROWS {
        let body = apply(BASES[row.base], row.edits);
        let got = match Statement::parse(&body) {
            Ok(statement) if statement.render() == body => "ok",
            Ok(_) => "ok with a different rendering",
            Err(reject) => reject.class(),
        };
        if row.class == "ok" {
            accepted += 1;
        } else {
            refused += 1;
        }
        if got != row.class {
            failed.push(format!("{}: expected {}, got {got}", row.name, row.class));
        }
    }
    assert!(accepted > 0 && refused > 0, "the table has rows of both sorts");
    assert_no_mismatch(&failed);
}

#[test]
fn chain_table_rows_end_in_their_listed_class() {
    let mut failed = Vec::new();
    let mut accepted = 0usize;
    let mut refused = 0usize;
    for row in CHAIN_ROWS {
        let body = apply(BASES[row.base], row.edits);
        if row.class == "ok" {
            accepted += 1;
        } else {
            refused += 1;
        }
        let result = if row.prev == NO_PREV {
            check_genesis(USER, &body, row.sig)
        } else {
            match Held::from_stored(BASES[row.prev]) {
                Ok(previous) => check_next(&previous, &body, row.sig),
                Err(reject) => {
                    failed.push(format!(
                        "{}: the statement before it cannot be held, got {}",
                        row.name,
                        reject.class()
                    ));
                    continue;
                }
            }
        };
        note_outcome(&mut failed, row.name, result, row.class);
    }
    assert!(accepted > 0 && refused > 0, "the table has rows of both sorts");
    assert_no_mismatch(&failed);
}

#[test]
fn held_statement_reports_its_chain_root() {
    let first_hash = statement_hash(V1[0].body);

    let first = Held::from_stored(V1[0].body).expect("the first step can be held");
    assert_eq!(first.hash(), &first_hash);
    assert_eq!(first.chain_root(), first_hash);

    let third = Held::from_stored(V1[2].body).expect("the third step can be held");
    assert_eq!(third.chain_root(), first_hash);
    assert_ne!(third.chain_root(), *third.hash());
}

#[test]
fn join_proof_bytes_refuses_a_malformed_user_or_device_id() {
    let statement = Statement::parse(V1[1].body).expect("an accepted step parses");
    let entry = statement.entries.last().expect("a statement has entries");
    let root = statement_hash(V1[0].body);
    let device = entry.device_id.as_str();

    let bad_users = [
        String::new(),
        USER[..25].to_string(),
        format!("{USER}0"),
        USER.to_lowercase(),
        format!("{}I", &USER[..25]),
        format!("{}L", &USER[..25]),
        format!("{}O", &USER[..25]),
        format!("{}U", &USER[..25]),
        format!("{}:", &USER[..25]),
        format!("{}\n{}", &USER[..12], &USER[13..]),
        format!("{USER}\n"),
    ];
    let bad_devices = [
        String::new(),
        device[..31].to_string(),
        format!("{device}0"),
        device.to_uppercase(),
        format!("{}g", &device[..31]),
        format!("{}:", &device[..31]),
        format!("{}\n{}", &device[..16], &device[17..]),
        format!("{device}\n"),
    ];

    let mut failed = Vec::new();
    note_outcome(
        &mut failed,
        "well formed user and device id",
        join_proof_bytes(USER, &root, device, &entry.ed25519, &entry.curve25519),
        "ok",
    );
    for user in &bad_users {
        note(
            &mut failed,
            user != USER
                && join_proof_bytes(user, &root, device, &entry.ed25519, &entry.curve25519)
                    == Err(Reject::Header),
            format!("user {user:?} is not Reject::Header"),
        );
    }
    for bad_device in &bad_devices {
        note(
            &mut failed,
            bad_device != device
                && join_proof_bytes(USER, &root, bad_device, &entry.ed25519, &entry.curve25519)
                    == Err(Reject::Entry),
            format!("device id {bad_device:?} is not Reject::Entry"),
        );
    }
    assert_no_mismatch(&failed);
}

#[test]
fn kind_names_and_reject_classes_are_the_listed_strings() {
    let kinds: [(Kind, &str); 5] = [
        (Kind::Genesis, "Genesis"),
        (Kind::Add, "Add"),
        (Kind::Remove, "Remove"),
        (Kind::Promote, "Promote"),
        (Kind::Replace, "Replace"),
    ];
    let rejects: [(Reject, &str); 14] = [
        (Reject::TooLong, "too_long"),
        (Reject::BadChar, "bad_char"),
        (Reject::Header, "header"),
        (Reject::LineCount, "line_count"),
        (Reject::Entry, "entry"),
        (Reject::Key, "key"),
        (Reject::Duplicate, "duplicate"),
        (Reject::Counts, "counts"),
        (Reject::SignerEntry, "signer_entry"),
        (Reject::Link, "link"),
        (Reject::SignerStanding, "signer_standing"),
        (Reject::Signature, "signature"),
        (Reject::Kind, "kind"),
        (Reject::JoinProof, "join_proof"),
    ];

    let mut failed = Vec::new();
    for (kind, name) in kinds {
        note(
            &mut failed,
            kind.name() == name,
            format!("{kind:?}: expected {name}, got {}", kind.name()),
        );
    }
    for (reject, class) in rejects {
        note(
            &mut failed,
            reject.class() == class,
            format!("{reject:?}: expected {class}, got {}", reject.class()),
        );
    }
    assert_no_mismatch(&failed);
}

#[test]
fn the_order_and_strictness_rows_are_present() {
    let parse_names = [
        "first_entry_added_2",
        "entry_fault_after_key_fault",
        "duplicate_with_no_signers",
        "too_long_with_cr",
        "exactly_16384_bytes",
    ];
    let chain_names = [
        "signature_small_order_key_genesis",
        "join_small_order_key",
        "order_link_before_standing",
        "order_standing_before_signature",
        "order_signature_before_kind",
        "order_kind_before_join_proof",
        "kind_replace_retires_other_signer",
        "kind_replace_with_earlier_added_seq",
        "link_first_statement_other_user",
        "link_later_statement_as_first",
        "signature_scalar_plus_order_genesis",
        "signature_scalar_plus_order",
        "standing_removed_signer_signs",
        "signature_signer_key_swapped",
        "kind_promote_and_remove",
        "kind_two_added",
        "kind_entry_dropped",
        "kind_one_added_control",
    ];

    let mut failed = Vec::new();
    for name in parse_names {
        note(
            &mut failed,
            PARSE_ROWS.iter().any(|row| row.name == name),
            format!("parse row {name} is missing"),
        );
    }
    for name in chain_names {
        note(
            &mut failed,
            CHAIN_ROWS.iter().any(|row| row.name == name),
            format!("chain row {name} is missing"),
        );
    }

    // The one row whose body is exactly as long as a body may be.
    if let Some(row) = PARSE_ROWS
        .iter()
        .find(|row| row.name == "exactly_16384_bytes")
    {
        let body = apply(BASES[row.base], row.edits);
        note(
            &mut failed,
            body.len() == 16_384 && body.len() == MAX_LEDGER_BODY_LEN,
            format!("exactly_16384_bytes: the body is {} bytes long", body.len()),
        );
    }
    assert_no_mismatch(&failed);
}

#[test]
fn build_refuses_a_value_that_is_not_a_statement() {
    let statement = Statement::parse(V1[1].body).expect("an accepted step parses");
    assert!(statement.entries.len() >= 2, "the step lists two devices");

    // One field changed each time, with the class `build` has to answer.
    let mut changed: Vec<(&str, Statement, Reject)> = Vec::new();

    let mut value = statement.clone();
    value.entries[1].name = String::new();
    changed.push(("empty name", value, Reject::Entry));

    let mut value = statement.clone();
    value.user = value.user.to_lowercase();
    changed.push(("lower case user", value, Reject::Header));

    let mut value = statement.clone();
    value.at = 9_007_199_254_740_992;
    changed.push(("time above the largest", value, Reject::Header));

    let mut value = statement.clone();
    value.entries[1].curve25519 = [0xff; 32];
    changed.push(("curve25519 key of all ones", value, Reject::Key));

    let mut value = statement.clone();
    let first_id = value.entries[0].device_id.clone();
    value.entries[1].device_id = first_id;
    changed.push(("device id listed twice", value, Reject::Duplicate));

    let mut value = statement.clone();
    value.signer = "0".repeat(32);
    changed.push(("signer that is not listed", value, Reject::SignerEntry));

    let mut failed = Vec::new();
    note(
        &mut failed,
        statement.clone().build() == Ok(V1[1].body.to_string()),
        "unchanged value: build differs from the body".to_string(),
    );
    for (name, value, reject) in changed {
        note(
            &mut failed,
            value != statement,
            format!("{name}: the value did not change"),
        );
        let got = value.build();
        if got != Err(reject) {
            failed.push(format!(
                "{name}: expected {}, got {}",
                reject.class(),
                outcome(got)
            ));
        }
    }
    assert_no_mismatch(&failed);
}

#[test]
fn join_proof_bytes_names_the_user_first() {
    let statement = Statement::parse(V1[1].body).expect("an accepted step parses");
    let entry = statement.entries.last().expect("a statement has entries");
    let root = statement_hash(V1[0].body);
    let lower_user = USER.to_lowercase();
    let upper_device = entry.device_id.to_uppercase();
    assert_ne!(lower_user, USER);
    assert_ne!(upper_device, entry.device_id);

    let mut failed = Vec::new();
    for (user, device) in [("", ""), (lower_user.as_str(), upper_device.as_str())] {
        note(
            &mut failed,
            join_proof_bytes(user, &root, device, &entry.ed25519, &entry.curve25519)
                == Err(Reject::Header),
            format!("user {user:?} with device id {device:?} is not Reject::Header"),
        );
        note(
            &mut failed,
            join_proof_bytes(USER, &root, device, &entry.ed25519, &entry.curve25519)
                == Err(Reject::Entry),
            format!("device id {device:?} under a well formed user is not Reject::Entry"),
        );
    }
    assert_no_mismatch(&failed);
}

#[test]
fn join_proof_check_answers_one_class_for_every_failure() {
    let root = statement_hash(V1[0].body);
    let statement = Statement::parse(V1[1].body).expect("an accepted step parses");
    let entry = statement.entries.last().expect("a statement has entries");
    let other_id = "0123456789abcdef0123456789abcdef";
    assert_ne!(entry.device_id, other_id);

    let mut failed = Vec::new();
    note_outcome(
        &mut failed,
        "entry as listed",
        verify_join_proof(USER, &root, entry),
        "ok",
    );

    let device_ids = [
        other_id.to_string(),
        "not a device id".to_string(),
        String::new(),
        entry.device_id.to_uppercase(),
        format!("{}0", entry.device_id),
    ];
    for device_id in device_ids {
        let mut changed = entry.clone();
        changed.device_id = device_id;
        note(
            &mut failed,
            verify_join_proof(USER, &root, &changed) == Err(Reject::JoinProof),
            format!("device id {:?} is not Reject::JoinProof", changed.device_id),
        );
    }

    let users = [
        String::new(),
        "not a user".to_string(),
        USER.to_lowercase(),
        format!("{USER}0"),
    ];
    for user in &users {
        note(
            &mut failed,
            verify_join_proof(user, &root, entry) == Err(Reject::JoinProof),
            format!("user {user:?} is not Reject::JoinProof"),
        );
    }
    assert_no_mismatch(&failed);
}

/// Every step of an accepted chain: its hash and chain root as hex, and the
/// row made from it for storing.
fn stored_row_mismatches(label: &str, chain: &'static [Step]) -> Vec<String> {
    let mut failed = Vec::new();
    let steps = match check_chain(USER, None, pairs(chain)) {
        Ok(steps) => steps,
        Err(reject) => {
            failed.push(format!("{label}: expected ok, got {}", reject.class()));
            return failed;
        }
    };
    note(
        &mut failed,
        steps.len() == chain.len(),
        format!("{label}: {} results for {} steps", steps.len(), chain.len()),
    );

    for (index, (checked, step)) in steps.iter().zip(chain).enumerate() {
        let name = format!("{label}[{index}]");
        note(
            &mut failed,
            checked.held().hash_hex() == step.hash,
            format!("{name}: hash as hex"),
        );
        note(
            &mut failed,
            checked.held().chain_root_hex() == chain[0].hash,
            format!("{name}: chain root as hex"),
        );

        let stored = checked
            .clone()
            .into_stored(step.body.to_string(), step.sig.to_string());
        note(
            &mut failed,
            u32::try_from(index + 1).ok() == Some(stored.seq),
            format!("{name}: stored seq is {}", stored.seq),
        );
        note(
            &mut failed,
            stored.hash == step.hash,
            format!("{name}: stored hash"),
        );
        note(
            &mut failed,
            stored.body == step.body,
            format!("{name}: stored body"),
        );
        note(
            &mut failed,
            stored.signature == step.sig,
            format!("{name}: stored signature"),
        );
    }
    failed
}

#[test]
fn stored_row_and_hex_helpers_match_the_data() {
    let mut failed = stored_row_mismatches("V1", V1);
    failed.extend(stored_row_mismatches("V1B", V1B));
    assert_no_mismatch(&failed);
}

#[test]
fn chain_check_names_a_parse_fault_before_the_root() {
    let root = statement_hash(V1[0].body);
    let other_root = [0u8; 32];
    assert_ne!(root, other_root);

    let unparsed = outcome(check_chain(
        USER,
        Some(&other_root),
        [("not a statement", V1[0].sig)],
    ));
    assert_ne!(unparsed, "link");
    assert_eq!(unparsed, "header");

    // A first statement beside a signature that is not one: with another
    // root expected the answer is about the root, with its own root expected
    // it is about the signature.
    assert_eq!(
        check_chain(USER, Some(&other_root), [(V1[0].body, "!!")]).err(),
        Some(Reject::Link)
    );
    assert_eq!(
        check_chain(USER, Some(&root), [(V1[0].body, "!!")]).err(),
        Some(Reject::Signature)
    );
}

/// A chain table row checked in its place: as a first statement, or against
/// the base it names as the statement before it.
fn check_chain_row(row: &ChainRow, body: &str) -> Result<Checked, Reject> {
    if row.prev == NO_PREV {
        check_genesis(USER, body, row.sig)
    } else {
        let previous = Held::from_stored(BASES[row.prev])?;
        check_next(&previous, body, row.sig)
    }
}

#[test]
fn only_a_replace_has_the_replace_shape() {
    let mut failed = Vec::new();

    // Every step of the accepted chains, against the kind the data lists.
    let mut replaces = 0usize;
    let mut others = 0usize;
    for (label, chain) in [("V1", V1), ("V1B", V1B)] {
        for (index, step) in chain.iter().enumerate() {
            let name = format!("{label}[{index}]");
            let is_replace = step.kind == "Replace";
            if is_replace {
                replaces += 1;
            } else {
                others += 1;
            }
            let statement = match Statement::parse(step.body) {
                Ok(statement) => statement,
                Err(reject) => {
                    failed.push(format!("{name}: parse refused with {}", reject.class()));
                    continue;
                }
            };
            let shape = statement.is_replace_shape();
            note(
                &mut failed,
                shape == is_replace,
                format!("{name}: a {} step answers {shape}", step.kind),
            );
        }
    }
    note(
        &mut failed,
        replaces >= 1 && others >= 3,
        format!("the chains list {replaces} replace step(s) and {others} other(s)"),
    );

    // Every accepted row of the chain table, against the kind its check gives.
    let mut replace_rows = 0usize;
    let mut other_rows = 0usize;
    for row in CHAIN_ROWS.iter().filter(|row| row.class == "ok") {
        let body = apply(BASES[row.base], row.edits);
        let statement = match Statement::parse(&body) {
            Ok(statement) => statement,
            Err(reject) => {
                failed.push(format!("{}: parse refused with {}", row.name, reject.class()));
                continue;
            }
        };
        let kind = match check_chain_row(row, &body) {
            Ok(checked) => checked.kind(),
            Err(reject) => {
                failed.push(format!("{}: expected ok, got {}", row.name, reject.class()));
                continue;
            }
        };
        let is_replace = kind == Kind::Replace;
        if is_replace {
            replace_rows += 1;
        } else {
            other_rows += 1;
        }
        let shape = statement.is_replace_shape();
        note(
            &mut failed,
            shape == is_replace,
            format!("{}: a {} row answers {shape}", row.name, kind.name()),
        );
    }
    note(
        &mut failed,
        replace_rows >= 1 && other_rows >= 1,
        format!("the table accepts {replace_rows} replace row(s) and {other_rows} other(s)"),
    );

    // A replace step with one field changed each time. The values are not
    // statements any more; the answer reads only the fields.
    let step = V1
        .iter()
        .find(|step| step.kind == "Replace")
        .expect("the short chain has a replace step");
    let statement = Statement::parse(step.body).expect("an accepted step parses");
    let position = statement
        .entries
        .iter()
        .position(|entry| entry.device_id == statement.signer)
        .expect("the signer is listed");
    note(
        &mut failed,
        statement.is_replace_shape(),
        "unchanged replace step: answers false".to_string(),
    );

    for removed_seq in [statement.seq - 1, statement.seq + 1] {
        let mut value = statement.clone();
        value.entries[position].removed_seq = removed_seq;
        note(
            &mut failed,
            value != statement && !value.is_replace_shape(),
            format!("signer entry removed at {removed_seq}: answers true"),
        );
    }

    let mut value = statement.clone();
    value.signer = "0".repeat(32);
    note(
        &mut failed,
        value
            .entries
            .iter()
            .all(|entry| entry.device_id != value.signer)
            && !value.is_replace_shape(),
        "signer that is not listed: answers true".to_string(),
    );

    assert_no_mismatch(&failed);
}

#[test]
fn the_first_document_takes_its_head_from_its_statement() {
    let step = &V1[0];
    let row = check_genesis(USER, step.body, step.sig)
        .expect("the first step is accepted")
        .into_stored(step.body.to_string(), step.sig.to_string());
    assert_eq!(row.hash, step.hash);

    let ledger = E2EEDeviceLedger::first(USER.to_string(), row.clone());
    assert_eq!(ledger.id, USER);
    assert_eq!(ledger.root, row.hash);
    assert_eq!(ledger.root, step.hash);
    assert_eq!(ledger.head_hash, row.hash);
    assert_eq!(ledger.seq, 1);
    assert_eq!(ledger.statements, vec![row]);
}

#[test]
fn a_first_statement_is_bound_to_the_expected_user() {
    let other_user = "01HZXV6D3M8Q4T7W9Y2B5C0FGM";
    assert_eq!(other_user.len(), USER.len());
    assert_ne!(other_user, USER);
    let first = &V1[0];
    let root = statement_hash(first.body);
    let other_root = [0u8; 32];
    assert_ne!(root, other_root);

    let mut failed = Vec::new();

    // The first step as listed, under its own user and under others.
    note_outcome(
        &mut failed,
        "first step, its own user expected",
        check_genesis(USER, first.body, first.sig),
        "ok",
    );
    note_outcome(
        &mut failed,
        "first step, another user expected",
        check_genesis(other_user, first.body, first.sig),
        "link",
    );
    note_outcome(
        &mut failed,
        "first step, an empty user expected",
        check_genesis("", first.body, first.sig),
        "link",
    );

    // The expected user is compared as plain text: nothing is trimmed and
    // case counts.
    let inexact_users = [
        String::new(),
        other_user.to_string(),
        USER.to_lowercase(),
        format!("{USER} "),
        format!(" {USER}"),
        format!("{USER}\n"),
        format!("{USER}0"),
        USER[..25].to_string(),
    ];
    for user in &inexact_users {
        note(
            &mut failed,
            user != USER
                && check_genesis(user, first.body, first.sig).err() == Some(Reject::Link),
            format!("first step, expected user {user:?}: not Reject::Link"),
        );
    }

    // The user is compared before the signature is read.
    note_outcome(
        &mut failed,
        "first step beside a signature that is not one, its own user expected",
        check_genesis(USER, first.body, "!!"),
        "signature",
    );
    note_outcome(
        &mut failed,
        "first step beside a signature that is not one, another user expected",
        check_genesis(other_user, first.body, "!!"),
        "link",
    );

    // The same first statement made out to the other user and signed again
    // with the same key: it is that user's and nobody else's.
    let mut moved = Statement::parse(first.body).expect("the first step parses");
    moved.user = other_user.to_string();
    let moved_body = moved.build().expect("the changed first step is a statement");
    assert_ne!(moved_body, first.body);
    let signature = signing_key(first.seed).sign(moved_body.as_bytes());
    let moved_sig = STANDARD_NO_PAD.encode(signature.to_bytes());
    assert_ne!(moved_sig, first.sig);

    note_outcome(
        &mut failed,
        "signed again for another user, that user expected",
        check_genesis(other_user, &moved_body, &moved_sig),
        "ok",
    );
    note_outcome(
        &mut failed,
        "signed again for another user, the first user expected",
        check_genesis(USER, &moved_body, &moved_sig),
        "link",
    );
    note_outcome(
        &mut failed,
        "chain of one signed again for another user, that user expected",
        check_chain(other_user, None, [(moved_body.as_str(), moved_sig.as_str())]),
        "ok",
    );
    note_outcome(
        &mut failed,
        "chain of one signed again for another user, the first user expected",
        check_chain(USER, None, [(moved_body.as_str(), moved_sig.as_str())]),
        "link",
    );

    // Whole chains.
    note_outcome(
        &mut failed,
        "whole chain, its own user expected",
        check_chain(USER, None, pairs(V1)),
        "ok",
    );
    note_outcome(
        &mut failed,
        "whole chain, another user expected",
        check_chain(other_user, None, pairs(V1)),
        "link",
    );
    note_outcome(
        &mut failed,
        "whole chain, another user and its own root expected",
        check_chain(other_user, Some(&root), pairs(V1)),
        "link",
    );
    note(
        &mut failed,
        check_chain(other_user, None, pairs(V1)).err() == Some(Reject::Link),
        "whole chain, another user expected: not Reject::Link".to_string(),
    );

    // Several things wrong with the first statement at once: the user is
    // named before the signature, and a body that does not parse before both.
    note_outcome(
        &mut failed,
        "another user, another root and a signature that is not one",
        check_chain(other_user, Some(&other_root), [(first.body, "!!")]),
        "link",
    );
    note_outcome(
        &mut failed,
        "another user, its own root and a signature that is not one",
        check_chain(other_user, Some(&root), [(first.body, "!!")]),
        "link",
    );
    note_outcome(
        &mut failed,
        "a body that is no statement, another user expected",
        check_chain(other_user, None, [("not a statement", first.sig)]),
        "header",
    );
    note_outcome(
        &mut failed,
        "a body that is no statement beside another root, another user expected",
        check_chain(other_user, Some(&other_root), [("not a statement", "!!")]),
        "header",
    );

    // A later step is not a first statement.
    let mut later = 0usize;
    for (label, chain) in [("V1", V1), ("V1B", V1B)] {
        for (index, step) in chain.iter().enumerate().skip(1) {
            later += 1;
            note_outcome(
                &mut failed,
                &format!("{label}[{index}] as a first statement"),
                check_genesis(USER, step.body, step.sig),
                "link",
            );
        }
    }
    note(
        &mut failed,
        later >= 2,
        format!("the chains list {later} later step(s)"),
    );

    assert_no_mismatch(&failed);
}

#[test]
fn a_removed_device_is_not_removed_a_second_time() {
    // The fourth step of the short chain removes the first device and is
    // signed by the second one, which signs the next statement here.
    let before = &V1[3];
    let previous = Held::from_stored(before.body).expect("an accepted step parses");
    let mut statement = previous.statement().clone();
    let old = statement.entries[0].clone();
    assert!(!old.active);
    statement.seq += 1;
    statement.prev = *previous.hash();
    statement.entries[0].removed_seq = statement.seq;
    assert_ne!(statement.entries[0], old);

    let body = statement.build().expect("the changed list is a statement");
    let signature = signing_key(before.seed).sign(body.as_bytes());
    let signature = STANDARD_NO_PAD.encode(signature.to_bytes());
    assert_eq!(outcome(check_next(&previous, &body, &signature)), "kind");
}

#[test]
fn url_safe_base64_is_refused() {
    let mut failed = Vec::new();
    // How many characters were swapped: in signatures, then in bodies.
    let mut swapped = [[0usize; 2]; 2];
    for (label, chain) in [("V1", V1), ("V1B", V1B)] {
        let mut previous: Option<Held> = None;
        for (index, step) in chain.iter().enumerate() {
            for (sign, (standard, url_safe)) in [("+", "-"), ("/", "_")].into_iter().enumerate() {
                for (position, _) in step.sig.match_indices(standard) {
                    swapped[0][sign] += 1;
                    let mut signature = step.sig.to_string();
                    signature.replace_range(position..=position, url_safe);
                    let result = match &previous {
                        Some(previous) => check_next(previous, step.body, &signature),
                        None => check_genesis(USER, step.body, &signature),
                    };
                    note_outcome(
                        &mut failed,
                        &format!("{label}[{index}] signature at {position}"),
                        result,
                        "signature",
                    );
                }
                for (position, _) in step.body.match_indices(standard) {
                    swapped[1][sign] += 1;
                    let mut body = step.body.to_string();
                    body.replace_range(position..=position, url_safe);
                    note(
                        &mut failed,
                        matches!(Statement::parse(&body), Err(Reject::Entry | Reject::Key)),
                        format!("{label}[{index}] body at {position}: not refused as entry or key"),
                    );
                }
            }
            previous = Some(Held::from_stored(step.body).expect("an accepted step parses"));
        }
    }
    assert!(
        swapped.iter().flatten().all(|&count| count > 0),
        "swapped {swapped:?}"
    );
    assert_no_mismatch(&failed);
}
