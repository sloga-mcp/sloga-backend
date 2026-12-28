use std::collections::HashSet;

use revolt_database::{
    pack_ledger_statements, util::reference::Reference, Channel, Database, E2EEDeviceLedger,
    E2EEIdentity, Session, User, MAX_LEDGER_ANSWER_BYTES, MAX_LEDGER_GET_BYTES, MAX_LEDGER_RANGE,
    MAX_LEDGER_TARGETS, MAX_LEDGER_TARGETS_PAIR,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::{serde::json::Json, State};

use crate::routes::mls::require_channel_access;

/// # Fetch Device Ledger
///
/// The signed device statements of one user, oldest first, starting at
/// statement `from` (absent or 0 means the first one).
///
/// Your own ledger can be read from any session. Another user's ledger needs
/// a session bound to one of your published devices, and you must be allowed
/// to fetch that user's device keys (`GET /e2ee/keys/<target>` has the
/// rule). `NotFound` covers a user that does not exist and a user whose
/// ledger you are not given alike.
///
/// A user without a ledger answers `root: null`, `seq: 0`, `hash: null` and
/// no statements. `seq` and `hash` describe the newest stored statement,
/// which can be later than the last one in `statements`.
///
/// One answer carries at most 256 KiB of statement bodies. A statement is
/// never cut, and when there is a statement at `from` the answer has at
/// least one. `more` is true when statements exist after the last one in
/// this answer: ask again with `from` set to the last received `seq` plus 1.
/// A `from` past the newest statement answers no statements and
/// `more: false`.
///
/// No one-time key is used up. Bots are refused. Answers `FeatureDisabled`
/// (`e2ee_device_ledger`) while the ledger is switched off on this node.
#[openapi(tag = "E2EE")]
#[get("/device_ledger/<target>?<from>")]
pub async fn fetch_device_ledger(
    db: &State<Database>,
    user: User,
    session: Session,
    target: Reference<'_>,
    from: Option<u32>,
) -> Result<Json<v0::ResponseE2EEDeviceLedger>> {
    super::require_device_ledger().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let user_id = if target.id == user.id {
        user.id.clone()
    } else {
        E2EEIdentity::require_device_bound_session(db, &user.id, &session.id).await?;

        let target = target.as_user(db).await?;

        // The rule of the key fetch: a blocked pair and a pair with no
        // connection are refused as `NotFound`
        super::require_e2ee_fetch_eligible(db, &user, &target).await?;

        target.id
    };

    // An absent `from` and a `from` of 0 both start at statement 1
    let from = from.map_or(1, |from| from.max(1));
    let read = read_ledger(db, &user_id, from, MAX_LEDGER_GET_BYTES, true).await?;

    Ok(Json(match read {
        Some(read) => v0::ResponseE2EEDeviceLedger {
            user_id,
            root: Some(read.root),
            seq: read.seq,
            hash: Some(read.hash),
            statements: read.statements,
            more: read.more,
        },
        None => v0::ResponseE2EEDeviceLedger {
            user_id,
            root: None,
            seq: 0,
            hash: None,
            statements: Vec::new(),
            more: false,
        },
    }))
}

/// # Fetch Device Ledgers
///
/// The device ledgers of several users in one answer: one result per target,
/// in the order of the request. Needs a session bound to one of your
/// published devices. Bots are refused.
///
/// `targets` names 1 to 100 different users when `channel_id` is given and 1
/// to 20 without it; anything else is `InvalidOperation`. Each target says in
/// `from` which statement to start at (absent or 0 means the first one).
///
/// Whose ledger you are given:
///
/// - Your own, always.
/// - Without `channel_id`: a user whose device keys you may fetch
///   (`GET /e2ee/keys/<target>` has the rule).
/// - With `channel_id`: the channel must exist and you must be able to view
///   it, otherwise the whole request is `NotFound`. In a direct message or a
///   group: the other recipients, when you are a recipient yourself and
///   neither of the two of you has blocked the other. In a channel with
///   seats: the users who hold an active seat or signed the channel's newest
///   seat list, when you do so yourself. In any other channel: nobody else.
///
/// A result is `Ledger` with the statements, `NoLedger` for a user you may
/// read who has no ledger, or `NotFound`, which covers a user that does not
/// exist and a user whose ledger you are not given alike.
///
/// The whole answer carries at most 2 MiB of statement bodies. A statement
/// is never cut, and the first ledger with anything to send gets at least
/// one statement. Once a statement did not fit, every ledger after it comes
/// with its `root`, `seq` and `hash` and no statements. `more` is true when
/// statements exist after the last one in that result: ask again with `from`
/// set to the last received `seq` plus 1, or with the same `from` when the
/// result has no statements. A `from` past the newest statement answers no
/// statements and `more: false`.
///
/// No one-time key is used up. Answers `FeatureDisabled`
/// (`e2ee_device_ledger`) while the ledger is switched off on this node.
#[openapi(tag = "E2EE")]
#[post("/device_ledgers/fetch", data = "<data>")]
pub async fn fetch_device_ledgers(
    db: &State<Database>,
    user: User,
    session: Session,
    data: Json<v0::DataFetchE2EEDeviceLedgers>,
) -> Result<Json<v0::ResponseFetchE2EEDeviceLedgers>> {
    super::require_device_ledger().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    E2EEIdentity::require_device_bound_session(db, &user.id, &session.id).await?;

    let data = data.into_inner();

    let count = data.targets.len();
    if count == 0
        || count > MAX_LEDGER_TARGETS
        || (data.channel_id.is_none() && count > MAX_LEDGER_TARGETS_PAIR)
        || names_a_user_twice(&data.targets)
    {
        return Err(create_error!(InvalidOperation));
    }

    let audience = match data.channel_id.as_deref() {
        Some(channel_id) => channel_audience(db, &user, channel_id).await?,
        None => pair_audience(db, &user, &data.targets).await?,
    };

    let mut results = Vec::with_capacity(count);
    // Statement body bytes the answer can still take; 0 once a statement
    // did not fit
    let mut left = MAX_LEDGER_ANSWER_BYTES;
    let mut sent_any = false;

    for target in data.targets {
        let user_id = target.user_id;

        if !allowed(db, &user, &audience, &user_id).await {
            results.push(v0::E2EEDeviceLedgerResult::NotFound { user_id });
            continue;
        }

        // Until one statement is in the answer, the next ledger with
        // anything to send gets one whatever its size
        let result = match read_ledger(db, &user_id, target.from, left, !sent_any).await? {
            Some(read) => {
                left = read.left;
                sent_any = sent_any || !read.statements.is_empty();

                v0::E2EEDeviceLedgerResult::Ledger {
                    user_id,
                    root: read.root,
                    seq: read.seq,
                    hash: read.hash,
                    statements: read.statements,
                    more: read.more,
                }
            }
            None => v0::E2EEDeviceLedgerResult::NoLedger { user_id },
        };
        results.push(result);
    }

    Ok(Json(v0::ResponseFetchE2EEDeviceLedgers { results }))
}

/// Whether one user is named by more than one target
fn names_a_user_twice(targets: &[v0::DataE2EEDeviceLedgerTarget]) -> bool {
    let mut seen = HashSet::with_capacity(targets.len());
    !targets
        .iter()
        .all(|target| seen.insert(target.user_id.as_str()))
}

/// Whose ledgers one request is given besides the caller's own, read once
/// per request
enum Audience {
    /// No channel was named: the users who pass the rule of the key fetch.
    /// `users` holds the targets that exist, `group_peers` those of them
    /// the caller shares a group with
    Pair {
        users: Vec<User>,
        group_peers: HashSet<String>,
    },
    /// A direct message or a group, with its recipients
    Recipients(Vec<String>),
    /// A channel that has seat rows, with the users who hold an active seat
    /// there and the signer of its stored seat list
    Seats(HashSet<String>),
    /// Any other channel: nobody but the caller
    Nobody,
}

/// Whether `target_id`'s ledger is given to `caller`. The caller's own
/// ledger always is, whatever the request was made for.
async fn allowed(db: &Database, caller: &User, audience: &Audience, target_id: &str) -> bool {
    if target_id == caller.id {
        return true;
    }

    match audience {
        Audience::Pair { users, group_peers } => {
            pair_allowed(db, caller, users, group_peers, target_id).await
        }
        Audience::Recipients(recipients) => recipient_allowed(caller, recipients, target_id),
        Audience::Seats(seated) => seat_allowed(&caller.id, seated, target_id),
        Audience::Nobody => false,
    }
}

/// No channel: the target exists, the pair is not blocked in either
/// direction, and the two share a group or are friends or otherwise
/// connected. The same steps in the same order as
/// `require_e2ee_fetch_eligible`, with the caller's groups already read.
async fn pair_allowed(
    db: &Database,
    caller: &User,
    users: &[User],
    group_peers: &HashSet<String>,
    target_id: &str,
) -> bool {
    let Some(target) = users.iter().find(|user| user.id == target_id) else {
        return false;
    };

    if super::is_blocked_pair(caller, target_id) {
        return false;
    }

    group_peers.contains(target_id) || super::friend_or_mutual_eligible(db, caller, target).await
}

/// A direct message or a group: caller and target are both recipients and
/// the pair is not blocked in either direction
fn recipient_allowed(caller: &User, recipients: &[String], target_id: &str) -> bool {
    recipients.iter().any(|id| id == &caller.id)
        && recipients.iter().any(|id| id == target_id)
        && !super::is_blocked_pair(caller, target_id)
}

/// A channel with seats: caller and target each hold an active seat or
/// signed the stored seat list
fn seat_allowed(caller_id: &str, seated: &HashSet<String>, target_id: &str) -> bool {
    seated.contains(caller_id) && seated.contains(target_id)
}

/// The one `NotFound` of a request made for a channel, for a missing channel
/// and a channel the caller cannot view alike
fn no_channel() -> Error {
    create_error!(NotFound)
}

/// A channel read that ends in `NotFound` answers `no_channel`; any other
/// error of the read is returned unchanged
pub(super) fn or_no_channel<T>(read: Result<T>) -> Result<T> {
    match read {
        Err(Error {
            error_type: ErrorType::NotFound,
            ..
        }) => Err(no_channel()),
        other => other,
    }
}

/// The audience of a request made for `channel_id`. A channel that does not
/// exist, a thread whose parent is missing or is not a text or forum
/// channel, and a channel `caller` cannot view answer `no_channel`. Any
/// other error of the two channel reads is returned unchanged.
///
/// Which kind of audience it is comes from the channel type and from the
/// seat rows; the channel's own protection flag is not read.
async fn channel_audience(db: &Database, caller: &User, channel_id: &str) -> Result<Audience> {
    let channel = or_no_channel(Reference::from_unchecked(channel_id).as_channel(db).await)?;

    // A thread is viewed through its parent channel
    let permission_channel = or_no_channel(channel.permission_target(db).await)?;
    if require_channel_access(db, caller, &permission_channel)
        .await
        .is_err()
    {
        return Err(no_channel());
    }

    if let Channel::DirectMessage { recipients, .. } | Channel::Group { recipients, .. } = &channel
    {
        return Ok(Audience::Recipients(recipients.clone()));
    }

    let seats = db.fetch_channel_seats(channel.id()).await?;
    if seats.is_empty() {
        return Ok(Audience::Nobody);
    }

    let mut seated: HashSet<String> = seats
        .into_iter()
        .filter(|seat| seat.channel_id == channel.id() && seat.is_active())
        .map(|seat| seat.user_id)
        .collect();

    // The collection keeps one seat list per channel, the newest
    if let Some(list) = db.fetch_seat_list(channel.id()).await? {
        if list.id == channel.id() {
            seated.insert(list.signer_user_id);
        }
    }

    Ok(Audience::Seats(seated))
}

/// The audience of a request that names no channel: the targets that exist,
/// from one read, and the caller's groups, from one read, instead of both
/// once per target
async fn pair_audience(
    db: &Database,
    caller: &User,
    targets: &[v0::DataE2EEDeviceLedgerTarget],
) -> Result<Audience> {
    let others: Vec<String> = targets
        .iter()
        .filter(|target| target.user_id != caller.id)
        .map(|target| target.user_id.clone())
        .collect();

    // Only the caller's own ledger was asked for
    if others.is_empty() {
        return Ok(Audience::Pair {
            users: Vec::new(),
            group_peers: HashSet::new(),
        });
    }

    let users = db.fetch_users(&others).await?;
    let group_peers = shared_group_peers(db, &caller.id, &others).await?;

    Ok(Audience::Pair { users, group_peers })
}

/// Those of `others` who are a recipient of at least one group `caller_id`
/// is a recipient of. Reads the caller's groups once, the way
/// `users_share_group` does for one target, and stops when every one of
/// `others` is found. `others` holds no user twice.
async fn shared_group_peers(
    db: &Database,
    caller_id: &str,
    others: &[String],
) -> Result<HashSet<String>> {
    let mut peers = HashSet::new();

    let mut generator = db.find_group_message_channels(caller_id).await?;
    while let Some(groups) = generator.next_n(100).await? {
        for channel in groups {
            if let Channel::Group { recipients, .. } = channel {
                if recipients.iter().any(|id| id == caller_id) {
                    peers.extend(recipients.into_iter().filter(|id| others.contains(id)));
                }
            }
        }

        if peers.len() >= others.len() {
            break;
        }
    }

    Ok(peers)
}

/// What one user's ledger adds to an answer
struct LedgerRead {
    /// Stored `root`
    root: String,
    /// Stored `seq` at the last read
    seq: u32,
    /// Stored `head_hash` at the last read
    hash: String,
    /// The statements to send, oldest first
    statements: Vec<v0::E2EEDeviceLedgerStatementInfo>,
    /// Whether a statement after the last one in `statements` exists; with
    /// no statement to send, whether one exists at or after the start
    more: bool,
    /// What is left of the byte budget; 0 once a statement did not fit
    left: usize,
}

/// Reads `user_id`'s statements from `from` on (0 is read as 1), as many
/// whole statements as fit in `budget` bytes of statement bodies. `None`
/// when the user has no ledger.
///
/// The head is read first; a start past the newest statement, and a budget
/// of 0 without `at_least_one`, end there. Otherwise ranges of at most
/// `MAX_LEDGER_RANGE` statements are read until the newest statement is
/// reached or a statement does not fit. With `at_least_one` the first
/// statement is sent even when it is larger than the budget.
///
/// Every read is its own snapshot: `seq` and `hash` are those of the last
/// one. `InternalError` when a range does not hold the statements that were
/// asked for, in order, or when the ledger's root changes between two reads.
async fn read_ledger(
    db: &Database,
    user_id: &str,
    from: u32,
    budget: usize,
    at_least_one: bool,
) -> Result<Option<LedgerRead>> {
    let start = from.max(1);

    let Some(head) = db.fetch_e2ee_device_ledger_head(user_id).await? else {
        return Ok(None);
    };
    let mut read = LedgerRead {
        root: head.root,
        seq: head.seq,
        hash: head.head_hash,
        statements: Vec::new(),
        more: false,
        left: budget,
    };

    // Nothing is stored at or after the start
    if start > read.seq {
        return Ok(Some(read));
    }

    // Nothing fits any more
    if budget == 0 && !at_least_one {
        read.more = true;
        return Ok(Some(read));
    }

    let mut next = start;
    let mut need_one = at_least_one;
    let mut last_sent: Option<u32> = None;

    loop {
        let Some(ledger) = db
            .fetch_e2ee_device_ledger_range(user_id, next, MAX_LEDGER_RANGE)
            .await?
        else {
            // The ledger was deleted between two reads
            return Ok(None);
        };
        let E2EEDeviceLedger {
            root,
            seq,
            head_hash,
            statements,
            ..
        } = ledger;

        // Statements of two ledgers never share an answer
        if root != read.root {
            return Err(create_error!(InternalError));
        }

        // The range holds exactly `next`, `next + 1`, ...
        for (statement, offset) in statements.iter().zip(0u32..) {
            if next.checked_add(offset) != Some(statement.seq) {
                return Err(create_error!(InternalError));
            }
        }

        read.seq = seq;
        read.hash = head_hash;

        let held = statements.len();
        if held == 0 {
            // A statement the same read says is stored was not returned
            if next <= seq {
                return Err(create_error!(InternalError));
            }
            break;
        }

        let fit = pack_ledger_statements(&statements, read.left, need_one);
        for statement in statements.into_iter().take(fit) {
            read.left = read.left.saturating_sub(statement.body.len());
            last_sent = Some(statement.seq);
            read.statements.push(statement.into());
        }

        // A statement did not fit: the budget is spent
        if fit < held {
            read.left = 0;
            break;
        }
        need_one = false;

        match last_sent.and_then(|sent| sent.checked_add(1)) {
            Some(after) if after <= read.seq && read.left > 0 => next = after,
            _ => break,
        }
    }

    read.more = match last_sent {
        Some(sent) => sent < read.seq,
        None => start <= read.seq,
    };

    Ok(Some(read))
}
