//! Support for the device ledger route tests: accounts with published
//! devices, signed statements, the three requests, and reads and writes that
//! go straight to the store.

use std::future::Future;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::Signer;
use iso8601_timestamp::Timestamp;
use revolt_database::{
    device_ledger::{join_proof_bytes, statement_hash, Entry, Held, Proof, Statement},
    E2EEDeviceLedger, E2EEDeviceLedgerStatement, Session, User, LEDGER_SIGNATURE_LEN,
    MAX_LEDGER_RANGE,
};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::LocalResponse;
use serde_json::{json, Value};

use super::tests::{mfa_ticket, publish_device, TestDevice};
use crate::util::test::{rt, TestHarness};

/// `at` of a first statement built here. Every later statement is one higher
/// than the statement before it.
const FIRST_AT: u64 = 1_750_000_000_000;

/// Run `case` with the node-wide `features.e2ee_enabled` and
/// `[features.e2ee] device_ledger` as given. The config of a process can be
/// set once, so a test calls this once.
pub(crate) fn with_ledger(
    e2ee_enabled: bool,
    device_ledger: bool,
    case: impl Future<Output = ()>,
) {
    rt().block_on(async {
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee_enabled = e2ee_enabled;
            settings.features.e2ee.device_ledger = device_ledger;
        })
        .await;
        Box::pin(case).await
    })
}

/// A statement body and the signature that goes with it, the two strings of
/// a `PUT /e2ee/device_ledger`
#[derive(Clone, Debug)]
pub(crate) struct Signed {
    pub body: String,
    pub signature: String,
}

/// One account, one of its sessions, and the published device bound to that
/// session
pub(crate) struct Member {
    pub user: User,
    pub session: Session,
    pub token: String,
    pub device: TestDevice,
}

/// A new account with one session and one device published from it. `user`
/// is read back after the publish.
pub(crate) async fn member(harness: &TestHarness) -> Member {
    let (account, session, user) = harness.new_user().await;
    let device = publish_device(harness, &account.id, &session.token, 0).await;
    let user = harness.db.fetch_user(&user.id).await.expect("`User`");
    let token = session.token.clone();

    Member {
        user,
        session,
        token,
        device,
    }
}

/// A new session of `of`'s account with a device of its own published from
/// it. The device of `of` stays published and bound to `of`'s session.
pub(crate) async fn second_device(harness: &TestHarness, of: &Member) -> Member {
    let (session, token) = unbound_session(harness, of).await;
    let device = publish_device(harness, &of.user.id, &token, 0).await;

    Member {
        user: of.user.clone(),
        session,
        token,
        device,
    }
}

/// A new session of `of`'s account that no device is bound to, and its token
pub(crate) async fn unbound_session(harness: &TestHarness, of: &Member) -> (Session, String) {
    let account = harness
        .db
        .fetch_account(&of.user.id)
        .await
        .expect("`Account`");
    let session = account
        .create_session(&harness.db, String::new())
        .await
        .expect("`Session`");
    let token = session.token.clone();

    (session, token)
}

/// Lowercase hex of `bytes`
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The Ed25519 public key of `device`
fn ed25519_of(device: &TestDevice) -> [u8; 32] {
    device.signing_key.verifying_key().to_bytes()
}

/// The Curve25519 key `device` is listed with. A statement takes only a key
/// whose number is below the field prime, and the key of a test device is 32
/// random bytes, so the top bit of the last byte is cleared here. The key
/// the device published keeps that bit.
fn curve25519_of(device: &TestDevice) -> [u8; 32] {
    let decoded = STANDARD_NO_PAD
        .decode(&device.curve25519_key)
        .expect("the curve key is unpadded base64");
    assert_eq!(decoded.len(), 32, "the curve key is 32 bytes");

    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    key[31] &= 0x7f;
    key
}

/// The name a builder here gives `device`: `device-` and the first eight
/// characters of its id. Valid as a name, and different for every device.
fn name_of(device: &TestDevice) -> String {
    format!("device-{}", &device.device_id[..8])
}

/// The signature of `signer` over the bytes of `body`: unpadded standard
/// base64 of the 64 signature bytes, 86 characters
fn signature_of(body: &str, signer: &TestDevice) -> String {
    STANDARD_NO_PAD.encode(signer.signing_key.sign(body.as_bytes()).to_bytes())
}

/// Sign a statement that has to be one the parser accepts
fn sign_valid(statement: Statement, signer: &TestDevice) -> Signed {
    let body = statement.build().expect("a well-formed statement");
    sign_body(&body, signer)
}

/// The first statement of `user_id`'s ledger: `device` alone, as an active
/// signer, signed by `device`
pub(crate) fn genesis(user_id: &str, device: &TestDevice) -> Signed {
    let statement = Statement {
        user: user_id.to_string(),
        root: [0u8; 32],
        seq: 1,
        prev: [0u8; 32],
        at: FIRST_AT,
        signer: device.device_id.clone(),
        entries: vec![Entry {
            device_id: device.device_id.clone(),
            active: true,
            is_signer: true,
            ed25519: ed25519_of(device),
            curve25519: curve25519_of(device),
            added_seq: 1,
            removed_seq: 0,
            proof: Proof::Genesis,
            name: name_of(device),
        }],
    };

    sign_valid(statement, device)
}

/// The statement after `previous` that adds `new`, with the signer role when
/// `as_signer` is set, signed by `signer`
pub(crate) fn add_device(
    previous: &Signed,
    signer: &TestDevice,
    new: &TestDevice,
    as_signer: bool,
) -> Signed {
    let mut statement = successor(previous, signer);
    let entry = joining_entry(&statement, new, as_signer, &name_of(new));
    statement.entries.push(entry);

    sign_valid(statement, signer)
}

/// The statement after `previous` that removes the listed device
/// `removed_device_id`, signed by `signer`. The removed device has to be
/// another one than `signer`.
pub(crate) fn remove_device(
    previous: &Signed,
    signer: &TestDevice,
    removed_device_id: &str,
) -> Signed {
    let mut statement = successor(previous, signer);
    let seq = statement.seq;
    let entry = statement
        .entries
        .iter_mut()
        .find(|entry| entry.device_id == removed_device_id)
        .expect("the removed device is listed");
    entry.active = false;
    entry.removed_seq = seq;

    sign_valid(statement, signer)
}

/// The statement after `previous` in which `old_signer` retires itself and
/// `new` is added as a signer in its place, signed by `old_signer`. `new` is
/// the last entry.
pub(crate) fn replace_signer(
    previous: &Signed,
    old_signer: &TestDevice,
    new: &TestDevice,
) -> Signed {
    let mut statement = successor(previous, old_signer);
    let seq = statement.seq;
    let retired = statement
        .entries
        .iter_mut()
        .find(|entry| entry.device_id == old_signer.device_id)
        .expect("the old signer is listed");
    retired.active = false;
    retired.removed_seq = seq;

    let entry = joining_entry(&statement, new, true, &name_of(new));
    statement.entries.push(entry);

    sign_valid(statement, old_signer)
}

/// The statement that follows `previous` before anything is changed: the
/// same user and entries, the root of the ledger `previous` belongs to, the
/// next `seq`, `prev` the hash of `previous`, `signer` the id of `signer`,
/// and `at` one higher. `previous` has to be a body the parser accepts.
pub(crate) fn successor(previous: &Signed, signer: &TestDevice) -> Statement {
    let held = Held::from_stored(&previous.body).expect("`previous` is a well-formed statement");
    let before = held.statement();

    Statement {
        user: before.user.clone(),
        root: held.chain_root(),
        seq: before.seq + 1,
        prev: *held.hash(),
        at: before.at + 1,
        signer: signer.device_id.clone(),
        entries: before.entries.clone(),
    }
}

/// The entry of a device that `statement` adds: active, added at
/// `statement.seq`, with the keys of `device` and the proof `device` signs
/// for `statement.user` and `statement.root`. The entry is returned, not
/// pushed.
pub(crate) fn joining_entry(
    statement: &Statement,
    device: &TestDevice,
    as_signer: bool,
    name: &str,
) -> Entry {
    let ed25519 = ed25519_of(device);
    let curve25519 = curve25519_of(device);
    let text = join_proof_bytes(
        &statement.user,
        &statement.root,
        &device.device_id,
        &ed25519,
        &curve25519,
    )
    .expect("a well-formed user id and device id");

    Entry {
        device_id: device.device_id.clone(),
        active: true,
        is_signer: as_signer,
        ed25519,
        curve25519,
        added_seq: statement.seq,
        removed_seq: 0,
        proof: Proof::Join(device.signing_key.sign(text.as_bytes()).to_bytes()),
        name: name.to_string(),
    }
}

/// The text of `statement` exactly as its fields give it, valid or not,
/// signed by `signer`
pub(crate) fn sign_statement(statement: &Statement, signer: &TestDevice) -> Signed {
    sign_body(&statement.render(), signer)
}

/// `body`, byte for byte, with the signature of `signer` over it
pub(crate) fn sign_body(body: &str, signer: &TestDevice) -> Signed {
    Signed {
        body: body.to_string(),
        signature: signature_of(body, signer),
    }
}

/// Status and JSON body of an answer (`Null` when the body is empty or is
/// not JSON)
async fn answer(response: LocalResponse<'_>) -> (Status, Value) {
    let status = response.status();
    let body = response
        .into_string()
        .await
        .and_then(|body| serde_json::from_str(&body).ok())
        .unwrap_or(Value::Null);
    (status, body)
}

/// `PUT /e2ee/device_ledger` with the session `token`, and with `ticket` as
/// the MFA ticket header when one is given
pub(crate) async fn put_ledger(
    harness: &TestHarness,
    token: &str,
    ticket: Option<&str>,
    signed: &Signed,
) -> (Status, Value) {
    let data = json!({
        "body": signed.body,
        "signature": signed.signature,
    });

    let mut request = harness
        .client
        .put("/e2ee/device_ledger")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", token.to_string()))
        .body(data.to_string());
    if let Some(ticket) = ticket {
        request = request.header(Header::new("X-MFA-Ticket", ticket.to_string()));
    }

    answer(request.dispatch().await).await
}

/// `GET /e2ee/device_ledger/<target>` with the session `token`, with
/// `?from=` when `from` is given
pub(crate) async fn get_ledger(
    harness: &TestHarness,
    token: &str,
    target: &str,
    from: Option<u32>,
) -> (Status, Value) {
    let path = match from {
        Some(from) => format!("/e2ee/device_ledger/{target}?from={from}"),
        None => format!("/e2ee/device_ledger/{target}"),
    };

    answer(
        harness
            .client
            .get(path)
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await,
    )
    .await
}

/// `POST /e2ee/device_ledgers/fetch` with the session `token`. Each target
/// is a user id and the `from` sent for it; `channel_id` is left out of the
/// request when it is `None`.
pub(crate) async fn fetch_ledgers(
    harness: &TestHarness,
    token: &str,
    channel_id: Option<&str>,
    targets: &[(&str, u32)],
) -> (Status, Value) {
    let targets: Vec<Value> = targets
        .iter()
        .map(|(user_id, from)| json!({ "user_id": user_id, "from": from }))
        .collect();
    let mut data = json!({ "targets": targets });
    if let Some(channel_id) = channel_id {
        data["channel_id"] = json!(channel_id);
    }

    answer(
        harness
            .client
            .post("/e2ee/device_ledgers/fetch")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(data.to_string())
            .dispatch()
            .await,
    )
    .await
}

/// Store the first statement of `member`'s ledger through the route, with a
/// fresh MFA ticket. The answer has to be 200 with `unchanged: false`. Call
/// it while the account has no other published device.
pub(crate) async fn start_ledger(harness: &TestHarness, member: &Member) -> Signed {
    let signed = genesis(&member.user.id, &member.device);
    let ticket = mfa_ticket(harness, &member.user.id).await;

    let (status, body) = put_ledger(harness, &member.token, Some(&ticket), &signed).await;
    assert_eq!(status, Status::Ok, "the first statement: {body}");
    assert_eq!(body["unchanged"], false, "the first statement: {body}");

    signed
}

/// Store `signed` through the route from the session `token`, with no MFA
/// ticket. The answer has to be 200 with `unchanged: false`.
pub(crate) async fn append_ok(harness: &TestHarness, token: &str, signed: &Signed) {
    let (status, body) = put_ledger(harness, token, None, signed).await;
    assert_eq!(status, Status::Ok, "the next statement: {body}");
    assert_eq!(body["unchanged"], false, "the next statement: {body}");
}

/// `size` bytes of ASCII that are not a statement. The text starts with
/// `seq` and is padded with a letter chosen by `seq`, so two bodies of one
/// ledger differ whenever they are long enough to hold the number.
fn filler_body(seq: u32, size: usize) -> String {
    let mut body = format!("filler statement {seq} ");
    let letter = char::from(b'a' + (seq % 26) as u8);
    if body.len() < size {
        let missing = size - body.len();
        body.extend(std::iter::repeat(letter).take(missing));
    }
    body.truncate(size);
    body
}

/// Insert a ledger document for `user_id` into the database without the
/// route: one statement per entry of `body_sizes`, numbered from 1, each
/// body filler text of exactly that many bytes and each `hash` the SHA-256
/// of its body. `root` is the first hash and `head_hash` the last. The
/// bodies are not statements and the signatures are filler of the right
/// length, so the document suits only the read routes, which never parse
/// what they serve. At least one size is needed, and the user must not have
/// a ledger yet.
pub(crate) async fn store_filler_ledger(
    harness: &TestHarness,
    user_id: &str,
    body_sizes: &[usize],
) -> E2EEDeviceLedger {
    let statements: Vec<E2EEDeviceLedgerStatement> = body_sizes
        .iter()
        .zip(1u32..)
        .map(|(size, seq)| {
            let body = filler_body(seq, *size);
            E2EEDeviceLedgerStatement {
                seq,
                hash: hex(&statement_hash(&body)),
                body,
                signature: "A".repeat(LEDGER_SIGNATURE_LEN),
            }
        })
        .collect();

    let root = statements
        .first()
        .expect("at least one body size")
        .hash
        .clone();
    let newest = statements.last().expect("at least one body size");
    let seq = newest.seq;
    let head_hash = newest.hash.clone();

    let ledger = E2EEDeviceLedger {
        id: user_id.to_string(),
        root,
        seq,
        head_hash,
        statements,
        // Whole milliseconds, which both databases give back unchanged
        updated_at: Timestamp::from_unix_timestamp_ms(Timestamp::now_utc().to_unix_timestamp_ms()),
    };

    let inserted = harness
        .db
        .insert_e2ee_device_ledger(&ledger)
        .await
        .expect("the ledger insert");
    assert!(inserted, "the user had a ledger already");

    ledger
}

/// The whole stored ledger of `user_id`, every statement included, read in
/// ranges; `None` when the user has none. The head fields are those of the
/// last range read.
pub(crate) async fn stored_ledger(
    harness: &TestHarness,
    user_id: &str,
) -> Option<E2EEDeviceLedger> {
    let mut statements: Vec<E2EEDeviceLedgerStatement> = Vec::new();

    loop {
        // Statement `k` is the `k`th of the stored list
        let from = statements.len() as u32 + 1;
        let mut page = harness
            .db
            .fetch_e2ee_device_ledger_range(user_id, from, MAX_LEDGER_RANGE)
            .await
            .expect("the ledger read")?;

        let read = page.statements.len();
        statements.append(&mut page.statements);

        if read == 0 || statements.len() >= page.seq as usize {
            page.statements = statements;
            return Some(page);
        }
    }
}

/// The `type` field of an error answer; empty when the body has none
pub(crate) fn error_type(body: &Value) -> &str {
    body.get("type").and_then(Value::as_str).unwrap_or_default()
}

mod self_tests {
    use revolt_database::device_ledger::{
        check_chain, check_genesis, check_next, verify_join_proof, Checked, Kind,
    };
    use revolt_database::MAX_LEDGER_BODY_LEN;

    use super::*;

    /// `next` passes the chain check after `previous` as a change of `kind`
    fn follows(previous: &Checked, next: &Signed, kind: Kind) -> Checked {
        let checked = check_next(previous.held(), &next.body, &next.signature)
            .unwrap_or_else(|reject| panic!("{}: refused as {}", kind.name(), reject.class()));
        assert_eq!(checked.kind(), kind);
        assert_eq!(next.signature.len(), LEDGER_SIGNATURE_LEN);
        assert!(next.body.len() <= MAX_LEDGER_BODY_LEN);
        checked
    }

    #[test]
    fn built_statements_pass_the_chain_checks_in_order() {
        let user_id = ulid::Ulid::new().to_string();
        let first = TestDevice::new();
        let second = TestDevice::new();
        let third = TestDevice::new();
        let fourth = TestDevice::new();

        // A first statement
        let started = genesis(&user_id, &first);
        let checked = check_genesis(&user_id, &started.body, &started.signature)
            .unwrap_or_else(|reject| panic!("Genesis: refused as {}", reject.class()));
        assert_eq!(checked.kind(), Kind::Genesis);
        assert_eq!(started.signature.len(), LEDGER_SIGNATURE_LEN);
        assert_eq!(checked.held().statement().at, FIRST_AT);

        // A second signer, then a device without the role added by that
        // second signer, then that device removed, then the first signer
        // replaced
        let added_signer = add_device(&started, &first, &second, true);
        let checked = follows(&checked, &added_signer, Kind::Add);

        let added_other = add_device(&added_signer, &second, &third, false);
        let checked = follows(&checked, &added_other, Kind::Add);

        let removed = remove_device(&added_other, &first, &third.device_id);
        let checked = follows(&checked, &removed, Kind::Remove);

        let replaced = replace_signer(&removed, &first, &fourth);
        let checked = follows(&checked, &replaced, Kind::Replace);

        // The last statement lists all four devices as the steps left them
        let last = checked.held().statement();
        assert!(last.is_replace_shape());
        assert_eq!(last.user, user_id);
        assert_eq!(last.seq, 5);
        assert_eq!(last.at, FIRST_AT + 4);
        assert_eq!(last.signer, first.device_id);
        assert_eq!(last.root, statement_hash(&started.body));
        assert_eq!(last.prev, statement_hash(&removed.body));

        let listed: Vec<(&str, bool, bool, u16, u16)> = last
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.device_id.as_str(),
                    entry.active,
                    entry.is_signer,
                    entry.added_seq,
                    entry.removed_seq,
                )
            })
            .collect();
        assert_eq!(
            listed,
            vec![
                (first.device_id.as_str(), false, true, 1, 5),
                (second.device_id.as_str(), true, true, 2, 0),
                (third.device_id.as_str(), false, false, 3, 4),
                (fourth.device_id.as_str(), true, true, 5, 0),
            ]
        );

        // Each entry carries its device's keys; only the top bit of the
        // curve key may differ from the key the device holds
        let devices = [&first, &second, &third, &fourth];
        for (entry, device) in last.entries.iter().zip(devices.iter()) {
            assert_eq!(entry.ed25519, device.signing_key.verifying_key().to_bytes());

            let held = STANDARD_NO_PAD
                .decode(&device.curve25519_key)
                .expect("the curve key");
            assert_eq!(entry.curve25519[..31], held[..31]);
            assert_eq!(entry.curve25519[31], held[31] & 0x7f);
            assert_eq!(entry.name, name_of(device));
        }

        // The five statements are one chain from the first hash on
        let chain = [&started, &added_signer, &added_other, &removed, &replaced];
        let steps = check_chain(
            &user_id,
            Some(&statement_hash(&started.body)),
            chain
                .iter()
                .map(|signed| (signed.body.as_str(), signed.signature.as_str())),
        )
        .unwrap_or_else(|reject| panic!("the whole chain: refused as {}", reject.class()));
        assert_eq!(steps.len(), 5);
    }

    #[test]
    fn successor_and_joining_entry_rebuild_an_added_device() {
        let user_id = ulid::Ulid::new().to_string();
        let first = TestDevice::new();
        let started = genesis(&user_id, &first);
        let before = Statement::parse(&started.body).expect("the first statement");

        for as_signer in [true, false].iter().copied() {
            let joining = TestDevice::new();

            // The successor changes nothing in the list
            let mut statement = successor(&started, &first);
            assert_eq!(statement.user, user_id);
            assert_eq!(statement.root, statement_hash(&started.body));
            assert_eq!(statement.seq, 2);
            assert_eq!(statement.prev, statement_hash(&started.body));
            assert_eq!(statement.at, before.at + 1);
            assert_eq!(statement.signer, first.device_id);
            assert_eq!(statement.entries, before.entries);

            // The entry is new, active, and proves its own key
            let entry = joining_entry(&statement, &joining, as_signer, &name_of(&joining));
            assert_eq!(entry.device_id, joining.device_id);
            assert!(entry.active);
            assert_eq!(entry.is_signer, as_signer);
            assert_eq!(entry.added_seq, 2);
            assert_eq!(entry.removed_seq, 0);
            assert_eq!(
                verify_join_proof(&statement.user, &statement.root, &entry),
                Ok(())
            );
            assert_eq!(statement.entries.len(), 1, "the entry is not pushed");

            // Signatures are deterministic, so the two ways give the same
            // body and the same signature
            statement.entries.push(entry);
            let by_hand = sign_statement(&statement, &first);
            let made = add_device(&started, &first, &joining, as_signer);
            assert_eq!(by_hand.body, made.body);
            assert_eq!(by_hand.signature, made.signature);
            assert_eq!(by_hand.body, statement.render());

            // The same body signed again, and signed by another device
            let again = sign_body(&made.body, &first);
            assert_eq!(again.body, made.body);
            assert_eq!(again.signature, made.signature);
            let other = sign_body(&made.body, &joining);
            assert_eq!(other.body, made.body);
            assert_ne!(other.signature, made.signature);
            assert_eq!(other.signature.len(), LEDGER_SIGNATURE_LEN);

            // After the second statement the root stays the first hash
            let third = successor(&made, &joining);
            assert_eq!(third.root, statement_hash(&started.body));
            assert_eq!(third.prev, statement_hash(&made.body));
            assert_eq!(third.seq, 3);
            assert_eq!(third.at, before.at + 2);
            assert_eq!(third.signer, joining.device_id);
            assert_eq!(third.entries, statement.entries);
        }
    }

    #[test]
    fn filler_ledger_is_stored_with_exact_body_sizes() {
        with_ledger(true, true, filler_ledger_is_stored_with_exact_body_sizes_case())
    }

    async fn filler_ledger_is_stored_with_exact_body_sizes_case() {
        let harness = TestHarness::new().await;
        let user_id = ulid::Ulid::new().to_string();
        let other_id = ulid::Ulid::new().to_string();

        // Empty, tiny, at and above the longest statement the write route
        // takes, and then more statements than one range read returns
        let mut sizes: Vec<usize> = vec![
            0,
            1,
            17,
            MAX_LEDGER_BODY_LEN,
            MAX_LEDGER_BODY_LEN + 1,
            100_000,
        ];
        sizes.extend((0..MAX_LEDGER_RANGE as usize).map(|extra| 40 + extra));

        let ledger = store_filler_ledger(&harness, &user_id, &sizes).await;
        assert_eq!(ledger.id, user_id);
        assert_eq!(ledger.statements.len(), sizes.len());
        assert_eq!(ledger.seq as usize, sizes.len());
        for ((statement, size), seq) in ledger.statements.iter().zip(sizes.iter()).zip(1u32..) {
            assert_eq!(statement.seq, seq);
            assert_eq!(statement.body.len(), *size, "statement {seq}");
            assert!(statement.body.is_ascii(), "statement {}", seq);
            assert_eq!(statement.hash, hex(&statement_hash(&statement.body)));
            assert_eq!(statement.signature.len(), LEDGER_SIGNATURE_LEN);
            assert!(Statement::parse(&statement.body).is_err(), "statement {}", seq);
        }
        let first = ledger.statements.first().expect("a first statement");
        let newest = ledger.statements.last().expect("a newest statement");
        assert_eq!(ledger.root, first.hash);
        assert_eq!(ledger.head_hash, newest.hash);
        assert_ne!(ledger.root, ledger.head_hash);

        // The store holds exactly the returned document
        let stored = stored_ledger(&harness, &user_id)
            .await
            .expect("the stored ledger");
        assert_eq!(stored, ledger);

        let head = harness
            .db
            .fetch_e2ee_device_ledger_head(&user_id)
            .await
            .expect("the head read")
            .expect("the stored head");
        assert_eq!(head.seq, ledger.seq);
        assert_eq!(head.statements.as_slice(), std::slice::from_ref(newest));

        // Another user has nothing
        assert!(stored_ledger(&harness, &other_id).await.is_none());
    }

    #[test]
    fn built_statements_are_stored_and_read_through_the_routes() {
        with_ledger(
            true,
            true,
            built_statements_are_stored_and_read_through_the_routes_case(),
        )
    }

    async fn built_statements_are_stored_and_read_through_the_routes_case() {
        let harness = TestHarness::new().await;
        let owner = member(&harness).await;
        let user_id = owner.user.id.clone();
        assert_eq!(owner.token, owner.session.token);
        assert_eq!(owner.session.user_id, user_id);
        assert!(stored_ledger(&harness, &user_id).await.is_none());

        // Without a ticket the first statement is refused and nothing is
        // stored
        let unticketed = genesis(&user_id, &owner.device);
        let (status, body) = put_ledger(&harness, &owner.token, None, &unticketed).await;
        assert_ne!(status, Status::Ok, "{body}");
        assert_eq!(error_type(&body), "InvalidToken", "{body}");
        assert!(stored_ledger(&harness, &user_id).await.is_none());

        let started = start_ledger(&harness, &owner).await;

        // A second and a third session, each with a device of its own; the
        // first device stays published
        let second = second_device(&harness, &owner).await;
        let third = second_device(&harness, &owner).await;
        assert_eq!(second.user.id, user_id);
        assert_ne!(second.session.id, owner.session.id);
        assert_ne!(second.device.device_id, owner.device.device_id);
        let published = harness
            .db
            .fetch_e2ee_identities(&user_id)
            .await
            .expect("the published devices");
        assert_eq!(published.len(), 3);

        // Add from the first device, replace the first device from the
        // third device's session, remove the second device
        let added = add_device(&started, &owner.device, &second.device, true);
        append_ok(&harness, &owner.token, &added).await;

        let replaced = replace_signer(&added, &owner.device, &third.device);
        append_ok(&harness, &third.token, &replaced).await;

        let removed = remove_device(&replaced, &third.device, &second.device.device_id);
        append_ok(&harness, &third.token, &removed).await;

        // The store holds the four statements byte for byte
        let stored = stored_ledger(&harness, &user_id)
            .await
            .expect("the stored ledger");
        let sent = [&started, &added, &replaced, &removed];
        assert_eq!(stored.seq, 4);
        assert_eq!(stored.root, hex(&statement_hash(&started.body)));
        assert_eq!(stored.head_hash, hex(&statement_hash(&removed.body)));
        assert_eq!(stored.statements.len(), sent.len());
        for ((row, signed), seq) in stored.statements.iter().zip(sent.iter()).zip(1u32..) {
            assert_eq!(row.seq, seq);
            assert_eq!(row.body, signed.body);
            assert_eq!(row.signature, signed.signature);
        }

        // The account's own ledger from a session without a device
        let (session, token) = unbound_session(&harness, &owner).await;
        assert_eq!(session.token, token);
        assert_eq!(session.user_id, user_id);
        assert_ne!(session.id, owner.session.id);

        let (status, body) = get_ledger(&harness, &token, &user_id, None).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["seq"], 4, "{body}");
        assert_eq!(body["statements"].as_array().map(Vec::len), Some(4), "{body}");
        assert_eq!(
            body["statements"][0]["body"].as_str(),
            Some(started.body.as_str())
        );

        let (status, body) = get_ledger(&harness, &token, &user_id, Some(4)).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["statements"].as_array().map(Vec::len), Some(1), "{body}");
        assert_eq!(
            body["statements"][0]["signature"].as_str(),
            Some(removed.signature.as_str())
        );

        // The batch read from a session with a device, from statement 2 on
        let (status, body) =
            fetch_ledgers(&harness, &third.token, None, &[(user_id.as_str(), 2)]).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["results"][0]["type"], "Ledger", "{body}");
        assert_eq!(body["results"][0]["user_id"].as_str(), Some(user_id.as_str()));
        assert_eq!(
            body["results"][0]["statements"].as_array().map(Vec::len),
            Some(3),
            "{body}"
        );
        assert_eq!(body["results"][0]["statements"][0]["seq"], 2, "{body}");
    }
}
