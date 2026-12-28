//! Device ledger of an account: the stored rows, the text format of a signed
//! statement, and the checks that link one statement to the one before it.

use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;
use iso8601_timestamp::Timestamp;
use sha2::{Digest, Sha256};

auto_derived!(
    /// Device ledger of one account
    pub struct E2EEDeviceLedger {
        /// User id
        #[serde(rename = "_id")]
        pub id: String,
        /// Hash of the first statement, lowercase hex
        pub root: String,
        /// Sequence number of the newest statement
        pub seq: u32,
        /// Hash of the newest statement, lowercase hex
        pub head_hash: String,
        /// Every statement of the ledger, oldest first
        pub statements: Vec<E2EEDeviceLedgerStatement>,
        /// When the newest statement was stored
        pub updated_at: Timestamp,
    }

    /// One stored statement of a device ledger
    pub struct E2EEDeviceLedgerStatement {
        /// Sequence number, starting at 1
        pub seq: u32,
        /// Statement body, the exact bytes that were signed
        pub body: String,
        /// Signature over the body, unpadded base64
        pub signature: String,
        /// SHA-256 of the body, lowercase hex
        pub hash: String,
    }
);

impl E2EEDeviceLedger {
    /// The document of a ledger that holds only its first statement
    pub fn first(user_id: String, statement: E2EEDeviceLedgerStatement) -> E2EEDeviceLedger {
        E2EEDeviceLedger {
            id: user_id,
            root: statement.hash.clone(),
            seq: statement.seq,
            head_hash: statement.hash.clone(),
            statements: vec![statement],
            // Whole milliseconds, which is what both drivers keep
            updated_at: Timestamp::from_unix_timestamp_ms(
                Timestamp::now_utc().to_unix_timestamp_ms(),
            ),
        }
    }
}

/// Longest statement body, in bytes
pub const MAX_LEDGER_BODY_LEN: usize = 16_384;
/// Length of a statement signature in its text form
pub const LEDGER_SIGNATURE_LEN: usize = 86;
/// Most statement body bytes in one answer that covers several ledgers
pub const MAX_LEDGER_ANSWER_BYTES: usize = 2 * 1024 * 1024;
/// Most statement body bytes in one answer for a single ledger
pub const MAX_LEDGER_GET_BYTES: usize = 256 * 1024;
/// Most statements in one requested range
pub const MAX_LEDGER_RANGE: u32 = 32;
/// Most ledgers in one request
pub const MAX_LEDGER_TARGETS: usize = 100;
/// Most ledgers in one request that names no channel
pub const MAX_LEDGER_TARGETS_PAIR: usize = 20;

/// How many leading statements fit in `budget` bytes, counting the byte
/// length of each body. A statement is never split. When not even the first
/// one fits and `at_least_one` is set, the answer is 1 for a non-empty slice.
pub fn pack_ledger_statements(
    statements: &[E2EEDeviceLedgerStatement],
    budget: usize,
    at_least_one: bool,
) -> usize {
    let mut used = 0usize;
    let mut count = 0usize;
    for statement in statements {
        let Some(next) = used.checked_add(statement.body.len()) else {
            break;
        };
        if next > budget {
            break;
        }
        used = next;
        count += 1;
    }

    if count == 0 && at_least_one && !statements.is_empty() {
        1
    } else {
        count
    }
}

// ---------------------------------------------------------------------------
// Statement format
// ---------------------------------------------------------------------------

/// First line of a statement body
const CONTEXT_STATEMENT: &str = "sloga-device-ledger-v1";
/// First line of the text a joining device signs
const CONTEXT_JOIN: &str = "sloga-device-join-v1";
/// Second line of both texts
const FORMAT_LINE: &str = "v:1";
/// Proof text of the first entry
const PROOF_GENESIS: &str = "genesis";

/// Highest sequence number
const MAX_SEQ: u64 = 192;
/// Highest `at` value
const MAX_AT: u64 = 9_007_199_254_740_991;
/// Most entries in one statement
const MAX_ENTRIES: u64 = 64;
/// Most active entries in one statement
const MAX_ACTIVE: usize = 10;
/// Most active signer entries in one statement
const MAX_ACTIVE_SIGNERS: usize = 3;
/// Longest device name, in bytes
const MAX_NAME_LEN: usize = 24;
/// Length of a 32-byte key in its text form
const KEY_TEXT_LEN: usize = 43;
/// Root and previous hash of a first statement
const ZERO_HASH: [u8; 32] = [0u8; 32];

/// A parsed statement: the device list of one account at one sequence number
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// User id
    pub user: String,
    /// Hash of the first statement; all zeros in the first statement itself
    pub root: [u8; 32],
    /// Sequence number, starting at 1
    pub seq: u16,
    /// Hash of the statement before this one; all zeros in the first
    pub prev: [u8; 32],
    /// Time the signing device put on the statement
    pub at: u64,
    /// Device id of the signing device
    pub signer: String,
    /// Every device ever listed, in the order they were added
    pub entries: Vec<Entry>,
}

/// One device of a statement
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Device id, 32 lowercase hex characters
    pub device_id: String,
    /// Whether the device is currently listed (state `a`); false once removed
    pub active: bool,
    /// Whether the device has the signer role (role `s`); kept after removal
    pub is_signer: bool,
    /// Ed25519 public key
    pub ed25519: [u8; 32],
    /// Curve25519 public key
    pub curve25519: [u8; 32],
    /// Sequence number of the statement that added the device
    pub added_seq: u16,
    /// Sequence number of the statement that removed the device; 0 while active
    pub removed_seq: u16,
    /// How the device entered the list
    pub proof: Proof,
    /// Device name
    pub name: String,
}

/// How a device entered the list
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// The device that created the ledger
    Genesis,
    /// Signature of the joining device over its own join text
    Join([u8; 64]),
}

/// What a statement does to the list of the statement before it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The first statement of a ledger
    Genesis,
    /// One device is added
    Add,
    /// One device is removed
    Remove,
    /// One device gains the signer role
    Promote,
    /// The signing device is removed and one new signer device is added
    Replace,
}

impl Kind {
    /// Name of the kind
    pub fn name(self) -> &'static str {
        match self {
            Kind::Genesis => "Genesis",
            Kind::Add => "Add",
            Kind::Remove => "Remove",
            Kind::Promote => "Promote",
            Kind::Replace => "Replace",
        }
    }
}

/// Why a statement was refused
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The body is longer than `MAX_LEDGER_BODY_LEN`
    TooLong,
    /// The body holds a byte other than a line feed or printable ASCII
    BadChar,
    /// One of the nine leading lines is missing, malformed or out of range
    Header,
    /// The number of entry lines differs from the announced number
    LineCount,
    /// An entry line is malformed
    Entry,
    /// A key is malformed
    Key,
    /// A device id, name or key appears twice
    Duplicate,
    /// Too many active entries, or a wrong number of active signers
    Counts,
    /// The signing device is not a listed signer
    SignerEntry,
    /// The statement does not follow the one before it
    Link,
    /// The signing device was not an active signer before this statement
    SignerStanding,
    /// The statement signature is malformed or does not verify
    Signature,
    /// The change to the list is not one of the allowed kinds
    Kind,
    /// The proof of the added device does not verify
    JoinProof,
}

impl Reject {
    /// Short machine-readable name of the reason
    pub fn class(self) -> &'static str {
        match self {
            Reject::TooLong => "too_long",
            Reject::BadChar => "bad_char",
            Reject::Header => "header",
            Reject::LineCount => "line_count",
            Reject::Entry => "entry",
            Reject::Key => "key",
            Reject::Duplicate => "duplicate",
            Reject::Counts => "counts",
            Reject::SignerEntry => "signer_entry",
            Reject::Link => "link",
            Reject::SignerStanding => "signer_standing",
            Reject::Signature => "signature",
            Reject::Kind => "kind",
            Reject::JoinProof => "join_proof",
        }
    }
}

/// An entry line whose keys are still text
struct EntryLine<'a> {
    device_id: &'a str,
    active: bool,
    is_signer: bool,
    ed25519: &'a str,
    curve25519: &'a str,
    added_seq: u16,
    removed_seq: u16,
    proof: Proof,
    name: &'a str,
}

impl Statement {
    /// Parses a statement body, or says why it is refused. A valid statement
    /// has exactly one byte form, so nothing is trimmed, normalized or
    /// reordered.
    pub fn parse(body: &str) -> Result<Statement, Reject> {
        // Size
        if body.len() > MAX_LEDGER_BODY_LEN {
            return Err(Reject::TooLong);
        }

        // Bytes
        if !body
            .bytes()
            .all(|byte| byte == b'\n' || (0x20..=0x7e).contains(&byte))
        {
            return Err(Reject::BadChar);
        }

        // The nine leading lines
        let lines: Vec<&str> = body.split('\n').collect();
        let [context, format, user, root, seq, prev, at, signer, count, entry_lines @ ..] =
            lines.as_slice()
        else {
            return Err(Reject::Header);
        };
        if entry_lines.is_empty() || *context != CONTEXT_STATEMENT || *format != FORMAT_LINE {
            return Err(Reject::Header);
        }
        let user = labeled(user, "user")
            .filter(|value| is_user(value))
            .ok_or(Reject::Header)?;
        let root = labeled(root, "root")
            .and_then(decode_hash)
            .ok_or(Reject::Header)?;
        let seq = labeled(seq, "seq")
            .and_then(parse_decimal)
            .filter(|value| (1..=MAX_SEQ).contains(value))
            .and_then(|value| u16::try_from(value).ok())
            .ok_or(Reject::Header)?;
        let prev = labeled(prev, "prev")
            .and_then(decode_hash)
            .ok_or(Reject::Header)?;
        let at = labeled(at, "at")
            .and_then(parse_decimal)
            .filter(|value| *value <= MAX_AT)
            .ok_or(Reject::Header)?;
        let signer = labeled(signer, "signer")
            .filter(|value| is_device_id(value))
            .ok_or(Reject::Header)?;
        let count = labeled(count, "n")
            .and_then(parse_decimal)
            .filter(|value| (1..=MAX_ENTRIES).contains(value))
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(Reject::Header)?;
        let is_first = seq == 1;
        if (root == ZERO_HASH) != is_first || (prev == ZERO_HASH) != is_first {
            return Err(Reject::Header);
        }

        // Number of entry lines
        if entry_lines.len() != count {
            return Err(Reject::LineCount);
        }

        // Entry lines, keys still text
        let mut entry_texts: Vec<EntryLine<'_>> = Vec::with_capacity(count);
        let mut last_added: u16 = 0;
        for (position, line) in entry_lines.iter().enumerate() {
            let entry = parse_entry_line(line, seq, position == 0).ok_or(Reject::Entry)?;
            if (position == 0 && entry.added_seq != 1) || entry.added_seq <= last_added {
                return Err(Reject::Entry);
            }
            last_added = entry.added_seq;
            entry_texts.push(entry);
        }

        // Keys
        let mut entries: Vec<Entry> = Vec::with_capacity(count);
        for entry in entry_texts {
            let ed25519 = decode_key(entry.ed25519)
                .filter(is_ed25519_point)
                .ok_or(Reject::Key)?;
            let curve25519 = decode_key(entry.curve25519)
                .filter(is_curve25519_key)
                .ok_or(Reject::Key)?;
            entries.push(Entry {
                device_id: entry.device_id.to_string(),
                active: entry.active,
                is_signer: entry.is_signer,
                ed25519,
                curve25519,
                added_seq: entry.added_seq,
                removed_seq: entry.removed_seq,
                proof: entry.proof,
                name: entry.name.to_string(),
            });
        }

        // Nothing listed twice, removed entries included
        if has_duplicates(&entries) {
            return Err(Reject::Duplicate);
        }

        // Active entries and active signers
        let active = entries.iter().filter(|entry| entry.active).count();
        let active_signers = entries
            .iter()
            .filter(|entry| entry.active && entry.is_signer)
            .count();
        if active > MAX_ACTIVE || !(1..=MAX_ACTIVE_SIGNERS).contains(&active_signers) {
            return Err(Reject::Counts);
        }

        // The signing device: a signer that is active, or removed by this
        // very statement
        let signer_entry = entries
            .iter()
            .find(|entry| entry.device_id == signer)
            .ok_or(Reject::SignerEntry)?;
        if !signer_entry.is_signer || !(signer_entry.active || signer_entry.removed_seq == seq) {
            return Err(Reject::SignerEntry);
        }

        Ok(Statement {
            user: user.to_string(),
            root,
            seq,
            prev,
            at,
            signer: signer.to_string(),
            entries,
        })
    }

    /// The body text of this value. Formatting only: nothing is checked, so
    /// the result is not necessarily a body `parse` accepts.
    pub fn render(&self) -> String {
        let mut body = format!(
            "{CONTEXT_STATEMENT}\n{FORMAT_LINE}\nuser:{}\nroot:{}\nseq:{}\nprev:{}\nat:{}\nsigner:{}\nn:{}",
            self.user,
            encode_hex(&self.root),
            self.seq,
            encode_hex(&self.prev),
            self.at,
            self.signer,
            self.entries.len()
        );
        for entry in &self.entries {
            let proof = match &entry.proof {
                Proof::Genesis => PROOF_GENESIS.to_string(),
                Proof::Join(signature) => encode_base64(signature),
            };
            body.push_str(&format!(
                "\nd:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                entry.device_id,
                if entry.active { "a" } else { "r" },
                if entry.is_signer { "s" } else { "n" },
                encode_base64(&entry.ed25519),
                encode_base64(&entry.curve25519),
                entry.added_seq,
                entry.removed_seq,
                proof,
                entry.name
            ));
        }
        body
    }

    /// The body of this value, if it is one a parser accepts and reads back
    /// the same.
    pub fn build(self) -> Result<String, Reject> {
        let body = self.render();
        if Statement::parse(&body)? == self {
            Ok(body)
        } else {
            // No known input reaches this branch
            Err(Reject::Entry)
        }
    }

    /// True when the signer's own entry is retired by this very statement
    pub fn is_replace_shape(&self) -> bool {
        self.entries
            .iter()
            .find(|entry| entry.device_id == self.signer)
            .is_some_and(|entry| !entry.active && entry.removed_seq == self.seq)
    }
}

/// SHA-256 of the body bytes
pub fn statement_hash(body: &str) -> [u8; 32] {
    Sha256::digest(body.as_bytes()).into()
}

/// The text a joining device signs: its user, the chain root of the ledger,
/// and its own device id and keys. Refuses a malformed user id with
/// `Reject::Header` and a malformed device id with `Reject::Entry`; the key
/// bytes are not checked.
pub fn join_proof_bytes(
    user: &str,
    chain_root: &[u8; 32],
    device_id: &str,
    ed25519: &[u8; 32],
    curve25519: &[u8; 32],
) -> Result<String, Reject> {
    if !is_user(user) {
        return Err(Reject::Header);
    }
    if !is_device_id(device_id) {
        return Err(Reject::Entry);
    }

    Ok(format!(
        "{CONTEXT_JOIN}\n{FORMAT_LINE}\nuser:{}\nroot:{}\ndevice:{}\ned25519:{}\ncurve25519:{}",
        user,
        encode_hex(chain_root),
        device_id,
        encode_base64(ed25519),
        encode_base64(curve25519)
    ))
}

// ---------------------------------------------------------------------------
// Chain checks
// ---------------------------------------------------------------------------

/// A parsed statement together with the hash of its body
#[derive(Debug, Clone)]
pub struct Held {
    statement: Statement,
    hash: [u8; 32],
}

impl Held {
    /// Parse and hash a body that is already stored. The signature is not
    /// checked here.
    pub fn from_stored(body: &str) -> Result<Held, Reject> {
        let statement = Statement::parse(body)?;
        Ok(Held {
            statement,
            hash: statement_hash(body),
        })
    }

    /// The parsed statement
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// Hash of the body
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Hash of the body, lowercase hex
    pub fn hash_hex(&self) -> String {
        encode_hex(&self.hash)
    }

    /// Hash of the first statement of the ledger this statement belongs to:
    /// its own hash for a first statement, otherwise its `root` field
    pub fn chain_root(&self) -> [u8; 32] {
        if self.statement.seq == 1 {
            self.hash
        } else {
            self.statement.root
        }
    }

    /// Chain root, lowercase hex
    pub fn chain_root_hex(&self) -> String {
        encode_hex(&self.chain_root())
    }
}

/// A statement that passed every check for its place in the chain
#[derive(Debug, Clone)]
pub struct Checked {
    held: Held,
    kind: Kind,
}

impl Checked {
    /// The statement and its hash
    pub fn held(&self) -> &Held {
        &self.held
    }

    /// What the statement does to the list
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The statement and its hash, by value
    pub fn into_held(self) -> Held {
        self.held
    }

    /// The row to store for this statement. `body` and `signature` are the
    /// strings that were checked.
    pub fn into_stored(self, body: String, signature: String) -> E2EEDeviceLedgerStatement {
        E2EEDeviceLedgerStatement {
            seq: u32::from(self.held.statement.seq),
            body,
            signature,
            hash: encode_hex(&self.held.hash),
        }
    }
}

/// Check the first statement of the ledger of `expected_user`, in this
/// order: it parses; its user is exactly `expected_user`, compared as plain
/// text; its sequence number is 1; the signature verifies under the key of
/// its own signer entry. `expected_user` is taken as given: when it is not a
/// well-formed user id, a body that parses is answered `Reject::Link`.
pub fn check_genesis(
    expected_user: &str,
    body: &str,
    signature_b64: &str,
) -> Result<Checked, Reject> {
    let held = Held::from_stored(body)?;
    if held.statement.user.as_str() != expected_user {
        return Err(Reject::Link);
    }

    check_first(body, held, signature_b64)
}

/// Check a statement against the one held before it, in this order: it
/// parses; it continues the same ledger at the next sequence number; its
/// signer was an active signer in the previous statement; the signature
/// verifies under the key the previous statement lists for that signer; the
/// change to the list is exactly one allowed kind; a newly added device
/// proves that it holds its own key.
pub fn check_next(previous: &Held, body: &str, signature_b64: &str) -> Result<Checked, Reject> {
    let held = Held::from_stored(body)?;
    let statement = &held.statement;
    let before = &previous.statement;
    let chain_root = previous.chain_root();

    if statement.user != before.user
        || statement.root != chain_root
        || before.seq.checked_add(1) != Some(statement.seq)
        || statement.prev != previous.hash
    {
        return Err(Reject::Link);
    }

    let signer = before
        .entries
        .iter()
        .find(|entry| entry.device_id == statement.signer)
        .filter(|entry| entry.active && entry.is_signer)
        .ok_or(Reject::SignerStanding)?;

    let signature = decode_signature(signature_b64).ok_or(Reject::Signature)?;
    if !verify_signed(&signer.ed25519, body.as_bytes(), &signature) {
        return Err(Reject::Signature);
    }

    let (kind, joined) = classify(before, statement).ok_or(Reject::Kind)?;
    if let Some(entry) = joined {
        verify_join_proof(&statement.user, &chain_root, entry)?;
    }

    Ok(Checked { held, kind })
}

/// Check the whole chain of `expected_user`, oldest statement first, passed
/// in `(body, signature)` pairs. The first statement is checked in this
/// order: the chain is not empty; the body parses; its user is exactly
/// `expected_user`, compared as plain text; its sequence number is 1; when
/// `expected_root` is given, its hash is that root; its signature verifies
/// under the key of its own signer entry. Every later statement is checked
/// against the one before it. Returns one result per statement.
pub fn check_chain<'a>(
    expected_user: &str,
    expected_root: Option<&[u8; 32]>,
    chain: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Vec<Checked>, Reject> {
    let mut chain = chain.into_iter();
    let (body, signature_b64) = chain.next().ok_or(Reject::Link)?;
    let held = Held::from_stored(body)?;
    if held.statement.user.as_str() != expected_user
        || held.statement.seq != 1
        || expected_root.is_some_and(|root| *root != held.hash)
    {
        return Err(Reject::Link);
    }

    let mut steps = vec![check_first(body, held, signature_b64)?];
    for (body, signature_b64) in chain {
        let step = match steps.last() {
            Some(previous) => check_next(&previous.held, body, signature_b64)?,
            None => return Err(Reject::Link),
        };
        steps.push(step);
    }
    Ok(steps)
}

/// Checks the proof of a joined device under its own key: a signature over
/// the join text for this user, chain root and entry. The only refusal is
/// `Reject::JoinProof`.
pub fn verify_join_proof(user: &str, chain_root: &[u8; 32], entry: &Entry) -> Result<(), Reject> {
    let Proof::Join(signature) = &entry.proof else {
        return Err(Reject::JoinProof);
    };
    let text = join_proof_bytes(
        user,
        chain_root,
        &entry.device_id,
        &entry.ed25519,
        &entry.curve25519,
    )
    .map_err(|_| Reject::JoinProof)?;

    if verify_signed(&entry.ed25519, text.as_bytes(), signature) {
        Ok(())
    } else {
        Err(Reject::JoinProof)
    }
}

/// The checks of a first statement that come after parsing
fn check_first(body: &str, held: Held, signature_b64: &str) -> Result<Checked, Reject> {
    let statement = &held.statement;
    if statement.seq != 1 {
        return Err(Reject::Link);
    }

    let signature = decode_signature(signature_b64).ok_or(Reject::Signature)?;
    let signer = statement
        .entries
        .iter()
        .find(|entry| entry.device_id == statement.signer)
        .ok_or(Reject::Signature)?;
    if !verify_signed(&signer.ed25519, body.as_bytes(), &signature) {
        return Err(Reject::Signature);
    }

    Ok(Checked {
        held,
        kind: Kind::Genesis,
    })
}

/// Which kind of change `after` makes to `before`, and the entry it adds, if
/// any. `None` when the change is not exactly one kind.
fn classify<'a>(before: &Statement, after: &'a Statement) -> Option<(Kind, Option<&'a Entry>)> {
    if after.entries.len() < before.entries.len() {
        return None;
    }

    let mut changes = 0usize;
    let mut changed = None;
    for (old, new) in before.entries.iter().zip(after.entries.iter()) {
        if old.device_id != new.device_id
            || old.ed25519 != new.ed25519
            || old.curve25519 != new.curve25519
            || old.name != new.name
            || old.added_seq != new.added_seq
            || old.proof != new.proof
        {
            return None;
        }
        if old.active != new.active
            || old.is_signer != new.is_signer
            || old.removed_seq != new.removed_seq
        {
            changes += 1;
            changed = Some((old, new));
        }
    }

    let mut appended = after.entries.iter().skip(before.entries.len());
    let added = appended.next();
    if appended.next().is_some() {
        return None;
    }
    let is_new_active =
        |entry: &Entry| entry.active && entry.added_seq == after.seq && entry.removed_seq == 0;

    match (changes, changed, added) {
        (0, _, Some(entry)) => is_new_active(entry).then_some((Kind::Add, Some(entry))),
        (1, Some((old, new)), None) => {
            let removed = old.active
                && !new.active
                && new.removed_seq == after.seq
                && new.is_signer == old.is_signer
                && new.device_id != after.signer;
            let promoted = old.active
                && !old.is_signer
                && new.active
                && new.is_signer
                && new.removed_seq == old.removed_seq;
            if removed {
                Some((Kind::Remove, None))
            } else if promoted {
                Some((Kind::Promote, None))
            } else {
                None
            }
        }
        (1, Some((old, new)), Some(entry)) => {
            let signer_retired = new.device_id == after.signer
                && old.active
                && old.is_signer
                && !new.active
                && new.is_signer
                && new.removed_seq == after.seq;
            (signer_retired && is_new_active(entry) && entry.is_signer)
                .then_some((Kind::Replace, Some(entry)))
        }
        _ => None,
    }
}

/// Strict Ed25519 verification of `signature` over `message` under `key`
fn verify_signed(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(key) {
        Ok(key) => key
            .verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
            .is_ok(),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Lexical forms
// ---------------------------------------------------------------------------

/// One entry line, everything but the key bytes. `first` says whether this
/// is the first entry, the only one that carries the genesis proof.
fn parse_entry_line(line: &str, seq: u16, first: bool) -> Option<EntryLine<'_>> {
    let mut parts = line.split(':');
    let tag = parts.next()?;
    let device_id = parts.next()?;
    let state = parts.next()?;
    let role = parts.next()?;
    let ed25519 = parts.next()?;
    let curve25519 = parts.next()?;
    let added = parts.next()?;
    let removed = parts.next()?;
    let proof = parts.next()?;
    let name = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if tag != "d" || !is_device_id(device_id) {
        return None;
    }
    let active = match state {
        "a" => true,
        "r" => false,
        _ => return None,
    };
    let is_signer = match role {
        "s" => true,
        "n" => false,
        _ => return None,
    };

    let added_seq = parse_decimal(added)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| (1..=seq).contains(value))?;
    let removed = parse_decimal(removed)?;
    let removed_seq = if active {
        if removed != 0 {
            return None;
        }
        0
    } else {
        u16::try_from(removed)
            .ok()
            .filter(|value| *value > added_seq && *value <= seq)?
    };

    let proof = if proof == PROOF_GENESIS {
        Proof::Genesis
    } else {
        Proof::Join(decode_signature(proof)?)
    };
    if first != (proof == Proof::Genesis) {
        return None;
    }

    if !is_name(name) {
        return None;
    }

    Some(EntryLine {
        device_id,
        active,
        is_signer,
        ed25519,
        curve25519,
        added_seq,
        removed_seq,
        proof,
        name,
    })
}

/// Whether two entries share a device id, a name (compared without ASCII
/// case) or a key. All keys of both types are compared with each other, so
/// an entry whose two keys are equal counts too.
fn has_duplicates(entries: &[Entry]) -> bool {
    let mut device_ids: BTreeSet<&str> = BTreeSet::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    for entry in entries {
        if !device_ids.insert(entry.device_id.as_str())
            || !names.insert(entry.name.to_ascii_lowercase())
            || !keys.insert(entry.ed25519)
            || !keys.insert(entry.curve25519)
        {
            return true;
        }
    }
    false
}

/// The value of a `label:value` line
fn labeled<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    line.strip_prefix(label)?.strip_prefix(':')
}

/// User id: 26 characters of the upper case Crockford base32 alphabet
fn is_user(value: &str) -> bool {
    value.len() == 26
        && value.bytes().all(|byte| {
            matches!(byte, b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z')
        })
}

/// `len` lowercase hex characters
fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Device id: 32 lowercase hex characters
fn is_device_id(value: &str) -> bool {
    is_lower_hex(value, 32)
}

/// Device name: 1 to 24 letters, digits, spaces and hyphens, with no space at
/// either end and no two spaces in a row
fn is_name(value: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b' ' || byte == b'-')
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && !value.contains("  ")
}

/// Canonical decimal: digits only, no sign, no leading zero except for `0`
/// itself. A value that does not fit is `None`.
fn parse_decimal(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }

    let mut value: u64 = 0;
    for byte in text.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            _ => return None,
        };
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

/// A hash: 64 lowercase hex characters
fn decode_hash(text: &str) -> Option<[u8; 32]> {
    if !is_lower_hex(text, 64) {
        return None;
    }

    let mut out = [0u8; 32];
    let mut digits = text.bytes();
    for slot in out.iter_mut() {
        let high = hex_value(digits.next()?)?;
        let low = hex_value(digits.next()?)?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

/// Value of one lowercase hex digit
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Lowercase hex of `bytes`
fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A 32-byte key in its text form
fn decode_key(text: &str) -> Option<[u8; 32]> {
    decode_base64::<32>(text, KEY_TEXT_LEN)
}

/// A 64-byte signature in its text form
fn decode_signature(text: &str) -> Option<[u8; 64]> {
    decode_base64::<64>(text, LEDGER_SIGNATURE_LEN)
}

/// Strict base64, standard alphabet, no padding: exactly `chars` characters
/// that decode to exactly `N` bytes, with the unused low bits of the last
/// character zero. Each byte string has one accepted spelling.
fn decode_base64<const N: usize>(text: &str, chars: usize) -> Option<[u8; N]> {
    if text.len() != chars {
        return None;
    }

    let mut out = [0u8; N];
    let mut slots = out.iter_mut();
    let mut pending: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        pending = (pending << 6) | u32::from(base64_value(byte)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            *slots.next()? = u8::try_from(pending >> bits).ok()?;
            pending &= (1u32 << bits) - 1;
        }
    }
    if slots.next().is_some() || pending != 0 {
        return None;
    }
    Some(out)
}

/// Value of one character of the standard base64 alphabet
fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Base64 of `bytes`, standard alphabet, no padding
fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        match *chunk {
            [a, b, c] => {
                out.push(base64_char(a >> 2));
                out.push(base64_char(((a & 0x03) << 4) | (b >> 4)));
                out.push(base64_char(((b & 0x0f) << 2) | (c >> 6)));
                out.push(base64_char(c & 0x3f));
            }
            [a, b] => {
                out.push(base64_char(a >> 2));
                out.push(base64_char(((a & 0x03) << 4) | (b >> 4)));
                out.push(base64_char((b & 0x0f) << 2));
            }
            [a] => {
                out.push(base64_char(a >> 2));
                out.push(base64_char((a & 0x03) << 4));
            }
            _ => {}
        }
    }
    out
}

/// Character of the standard base64 alphabet for a 6-bit value
fn base64_char(value: u8) -> char {
    char::from(match value {
        0..=25 => b'A' + value,
        26..=51 => b'a' + (value - 26),
        52..=61 => b'0' + (value - 52),
        62 => b'+',
        _ => b'/',
    })
}

/// Whether the bytes decode to a point of the Ed25519 curve. A point of
/// small order is a point.
fn is_ed25519_point(bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(bytes).is_ok()
}

/// Whether the bytes, taken little-endian, are a number below the field
/// prime 2^255 - 19
fn is_curve25519_key(bytes: &[u8; 32]) -> bool {
    let [lowest, middle @ .., highest] = bytes;
    if *highest > 0x7f {
        return false;
    }
    !(*highest == 0x7f && *lowest >= 0xed && middle.iter().all(|byte| *byte == 0xff))
}

#[cfg(test)]
mod pack_tests {
    use super::{pack_ledger_statements, E2EEDeviceLedgerStatement};

    fn statement(seq: u32, body_len: usize) -> E2EEDeviceLedgerStatement {
        E2EEDeviceLedgerStatement {
            seq,
            body: "x".repeat(body_len),
            signature: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn empty_slice() {
        assert_eq!(pack_ledger_statements(&[], 100, false), 0);
        assert_eq!(pack_ledger_statements(&[], 100, true), 0);
        assert_eq!(pack_ledger_statements(&[], 0, true), 0);
    }

    #[test]
    fn one_statement_that_fits() {
        let statements = [statement(1, 40)];
        assert_eq!(pack_ledger_statements(&statements, 100, false), 1);
        assert_eq!(pack_ledger_statements(&statements, 100, true), 1);
    }

    #[test]
    fn exact_fit() {
        let statements = [statement(1, 60), statement(2, 40)];
        assert_eq!(pack_ledger_statements(&statements, 100, false), 2);
        assert_eq!(pack_ledger_statements(&statements, 100, true), 2);
    }

    #[test]
    fn one_byte_over() {
        let statements = [statement(1, 60), statement(2, 41)];
        assert_eq!(pack_ledger_statements(&statements, 100, false), 1);
        assert_eq!(pack_ledger_statements(&statements, 100, true), 1);

        let single = [statement(1, 101)];
        assert_eq!(pack_ledger_statements(&single, 100, false), 0);
        assert_eq!(pack_ledger_statements(&single, 100, true), 1);
    }

    #[test]
    fn zero_budget() {
        let statements = [statement(1, 10), statement(2, 10)];
        assert_eq!(pack_ledger_statements(&statements, 0, false), 0);
        assert_eq!(pack_ledger_statements(&statements, 0, true), 1);
    }

    #[test]
    fn third_statement_does_not_fit() {
        let statements = [
            statement(1, 30),
            statement(2, 30),
            statement(3, 50),
            statement(4, 5),
        ];
        assert_eq!(pack_ledger_statements(&statements, 100, false), 2);
        assert_eq!(pack_ledger_statements(&statements, 100, true), 2);
    }

    #[test]
    fn first_document_holds_one_statement() {
        let stored = E2EEDeviceLedgerStatement {
            seq: 1,
            body: "body".to_string(),
            signature: "signature".to_string(),
            hash: "ab".repeat(32),
        };

        let user_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

        // The document keeps whole milliseconds, so the lower bound is cut
        // the same way
        let before = iso8601_timestamp::Timestamp::from_unix_timestamp_ms(
            iso8601_timestamp::Timestamp::now_utc().to_unix_timestamp_ms(),
        );
        let ledger = super::E2EEDeviceLedger::first(user_id.to_string(), stored.clone());
        let after = iso8601_timestamp::Timestamp::now_utc();

        assert_eq!(ledger.id, user_id);
        assert_eq!(ledger.root, stored.hash);
        assert_eq!(ledger.seq, 1);
        assert_eq!(ledger.head_hash, stored.hash);
        assert_eq!(ledger.statements.len(), 1);
        assert_eq!(ledger.statements.first(), Some(&stored));
        assert!(before <= ledger.updated_at && ledger.updated_at <= after);
    }
}
