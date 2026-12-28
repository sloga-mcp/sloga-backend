use revolt_database::{
    device_ledger::{check_genesis, check_next, Entry, Held, Reject, Statement},
    events::client::EventV1,
    Database, E2EEDeviceLedger, E2EEDeviceLedgerStatement, E2EEIdentity, Session, User,
    ValidatedTicket, LEDGER_SIGNATURE_LEN, MAX_LEDGER_BODY_LEN,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::{serde::json::Json, State};

use crate::routes::mls::Arbitrated;

/// What this route answers: 200 or 409, both with a ledger head
pub(super) type Answer = Arbitrated<v0::ResponseE2EEDeviceLedgerHead>;

/// 200 with `head`
fn accepted(head: v0::ResponseE2EEDeviceLedgerHead) -> Answer {
    Arbitrated {
        conflict: false,
        body: Json(head),
    }
}

/// 409 with `head`
fn conflict(head: v0::ResponseE2EEDeviceLedgerHead) -> Answer {
    Arbitrated {
        conflict: true,
        body: Json(head),
    }
}

/// The stored head of `ledger`
fn head_answer(ledger: E2EEDeviceLedger, unchanged: bool) -> v0::ResponseE2EEDeviceLedgerHead {
    v0::ResponseE2EEDeviceLedgerHead {
        root: Some(ledger.root),
        seq: ledger.seq,
        hash: Some(ledger.head_hash),
        unchanged,
    }
}

/// The head of a user that has no ledger
fn no_ledger_answer() -> v0::ResponseE2EEDeviceLedgerHead {
    v0::ResponseE2EEDeviceLedgerHead {
        root: None,
        seq: 0,
        hash: None,
        unchanged: false,
    }
}

/// Lowercase hex of `bytes`
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whatever the reason a statement is refused for, the caller gets
/// `InvalidOperation`
fn or_invalid<T>(checked: Result<T, Reject>) -> Result<T> {
    checked.map_err(|_| create_error!(InvalidOperation))
}

/// The entry of the device the session must be bound to: the signing
/// device, or, when the statement retires its own signer, the last entry
/// (the device that takes the signer's place)
fn bound_device_entry(statement: &Statement) -> Result<&Entry> {
    let entry = if statement.is_replace_shape() {
        statement.entries.last()
    } else {
        statement
            .entries
            .iter()
            .find(|entry| entry.device_id == statement.signer)
    };

    entry.ok_or_else(|| create_error!(InvalidOperation))
}

/// The caller's own published device `device_id`. A device the caller has
/// not published is `InvalidOperation`; any other read error is returned
async fn own_device(db: &Database, user_id: &str, device_id: &str) -> Result<E2EEIdentity> {
    match db.fetch_e2ee_identity(user_id, device_id).await {
        Err(Error {
            error_type: ErrorType::NotFound,
            ..
        }) => Err(create_error!(InvalidOperation)),
        other => other,
    }
}

/// What became of a first document right after it was stored
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FirstDocument {
    /// Its device is still published, and the document stays
    Stands,
    /// Its device is no longer published, and the document was removed
    Removed,
    /// Its device is no longer published, but the document is no longer the
    /// one that was stored, so nothing was removed
    MovedOn,
}

/// Whether the document that starts with the statement hash `root` stands:
/// it does while `device_id` is still a published device of `user_id`.
/// Otherwise it is removed, but only while that first statement is all the
/// user's ledger holds
pub(super) async fn first_document_stands(
    db: &Database,
    user_id: &str,
    device_id: &str,
    root: &str,
) -> Result<FirstDocument> {
    match db.fetch_e2ee_identity(user_id, device_id).await {
        Ok(_) => Ok(FirstDocument::Stands),
        Err(Error {
            error_type: ErrorType::NotFound,
            ..
        }) => {
            let removed = db.delete_first_e2ee_device_ledger(user_id, root).await?;
            Ok(if removed {
                FirstDocument::Removed
            } else {
                FirstDocument::MovedOn
            })
        }
        Err(other) => Err(other),
    }
}

/// The newest statement of a head read together with its parsed form.
/// `None` unless the read holds exactly one statement and that statement
/// agrees with the `root`, `seq` and `head_hash` stored beside it
fn stored_head(ledger: &E2EEDeviceLedger) -> Option<(&E2EEDeviceLedgerStatement, Held)> {
    let mut statements = ledger.statements.iter();
    let (Some(newest), None) = (statements.next(), statements.next()) else {
        return None;
    };

    let held = Held::from_stored(&newest.body).ok()?;
    let agrees = held.hash_hex() == ledger.head_hash
        && held.chain_root_hex() == ledger.root
        && u32::from(held.statement().seq) == ledger.seq;

    agrees.then_some((newest, held))
}

/// Tell the account's own sessions and every direct message and group the
/// account is in about the new head, then answer 200 with it
async fn publish_head(
    db: &Database,
    user_id: &str,
    root: String,
    seq: u32,
    hash: String,
) -> Answer {
    E2EEIdentity::broadcast_device_change(
        db,
        user_id,
        EventV1::E2EEDeviceLedgerUpdate {
            user_id: user_id.to_string(),
            root: root.clone(),
            seq,
        },
    )
    .await;

    accepted(v0::ResponseE2EEDeviceLedgerHead {
        root: Some(root),
        seq,
        hash: Some(hash),
        unchanged: false,
    })
}

/// How a statement that was not written is looked for in the ledger
pub(super) enum Sent<'a> {
    /// A first statement: the hash of its body, which is the root of the
    /// ledger it starts
    First(&'a str),
    /// A later statement: the row that was offered to the store
    Next(&'a E2EEDeviceLedgerStatement),
}

/// The answer after an insert or an append that wrote nothing because
/// another request changed the ledger first, and after a first document
/// that another request changed before it could be removed. The head is read
/// again: no ledger is 409 with the empty head; a ledger that already holds
/// what was sent is 200 `unchanged`; any other ledger is 409 with its head.
/// Nothing is written and no event is sent.
pub(super) async fn after_lost_write(
    db: &Database,
    user_id: &str,
    sent: Sent<'_>,
) -> Result<Answer> {
    let Some(ledger) = db.fetch_e2ee_device_ledger_head(user_id).await? else {
        return Ok(conflict(no_ledger_answer()));
    };

    let already_stored = match sent {
        Sent::First(body_hash) => ledger.root == body_hash,
        Sent::Next(row) => ledger
            .statements
            .last()
            .is_some_and(|newest| newest.body == row.body && newest.signature == row.signature),
    };

    Ok(if already_stored {
        accepted(head_answer(ledger, true))
    } else {
        conflict(head_answer(ledger, false))
    })
}

/// # Store Device Ledger Statement
///
/// Store the next signed statement of the current user's device ledger. The
/// first statement (`seq` 1) creates the ledger; every later one is added
/// to its end. Body and signature are kept byte for byte.
///
/// Refusals, in this order; the first that applies answers:
///
/// 1. `FeatureDisabled` while E2EE (`e2ee`) or the device ledger
///    (`e2ee_device_ledger`) is switched off on this node.
/// 2. `IsBot` for a bot.
/// 3. `InvalidOperation` for a body above 16,384 bytes or a signature that
///    is not 86 characters long.
/// 4. `InvalidOperation` for a body that is not a well-formed statement.
/// 5. `InvalidOperation` for a statement that names another user.
/// 6. The session must be bound to the device that signed the statement.
///    When the statement retires its own signer and lists a new signer
///    device in its place, the session must be bound to that new device
///    (the last one listed) instead. `InvalidOperation` when the current
///    user has not published that device, `NotAuthenticated` when this
///    session is not bound to it, `InvalidOperation` when its published
///    Ed25519 key is not the one the statement lists for it.
/// 7. For a first statement: `InvalidOperation` when the signature does not
///    verify under the signing device's listed key. Then, when the user
///    already has a ledger, one of the answers below (200 `unchanged` if
///    this statement is the one that started it, 409 otherwise). With no
///    ledger yet: `InvalidToken` without a validated MFA ticket, and
///    `InvalidOperation` unless the signing device is the only device the
///    user has published. A first statement whose device is no longer
///    published at the moment it is stored is refused with
///    `InvalidOperation`: it is removed again, nothing is kept and no event
///    is sent. If another request changed the ledger before that, nothing
///    is removed and no event is sent for this statement: the answer is 200
///    `unchanged` while the ledger still starts with it, 409 otherwise.
/// 8. For a later statement: 409 when the user has no ledger; 200
///    `unchanged` when body and signature are the newest stored ones; 409
///    when the statement does not follow the newest stored one (next `seq`,
///    same `root`, `prev` equal to the stored head hash); `InvalidOperation`
///    when its signer was not an active signer before it, its signature
///    does not verify, it makes anything other than one allowed change, or
///    a device it adds does not prove that it holds its own key.
///
/// Answers, all with the same body shape:
///
/// - 200 with `unchanged: false`: the statement is stored and is the new
///   head. The account's own sessions and every direct message and group
///   the account is in get `E2EEDeviceLedgerUpdate`.
/// - 200 with `unchanged: true`: the ledger already holds this statement,
///   from an earlier request, from one that ran at the same time, or, in
///   the last case under 7, from this one. The body is the stored head,
///   which can be past this statement when it is a first one. Nothing more
///   is written and no event is sent. A first statement answered this way
///   while the request that stored it still runs can yet be removed under 7.
/// - 409: the stored ledger does not continue the way this statement needs.
///   The body is the stored head (`root` and `hash` are `null` and `seq`
///   is 0 when there is no ledger). Fetch the ledger and build on it.
///
/// The generated API description carries the texts every route with this
/// pair of answers shares: "Arbitration won" for 200 and "Arbitration lost"
/// for 409, where the body it calls the winner is the stored head.
///
/// A first statement needs a validated MFA ticket; a later one needs none.
/// The ticket guard consumes a ticket header before this route runs,
/// whatever the route then answers. So read your own ledger first
/// (`GET /e2ee/device_ledger/<your user id>`), ask for a ticket only when
/// there is no ledger, and send no ticket header with later statements.
///
/// After a server error the statement may or may not be stored: read the
/// ledger again before sending anything else.
///
/// The checks here keep malformed statements out of the store and away
/// from other apps. They are not a reason to trust a ledger: the server is
/// outside the trust boundary, and every app verifies each statement of a
/// ledger itself after fetching it, whatever this route accepted.
#[openapi(tag = "E2EE")]
#[put("/device_ledger", data = "<data>")]
pub async fn put_device_ledger(
    db: &State<Database>,
    user: User,
    session: Session,
    ticket: Option<ValidatedTicket>,
    data: Json<v0::DataPutE2EEDeviceLedger>,
) -> Result<Arbitrated<v0::ResponseE2EEDeviceLedgerHead>> {
    super::require_device_ledger().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let v0::DataPutE2EEDeviceLedger { body, signature } = data.into_inner();

    // Sizes before anything is parsed
    if body.len() > MAX_LEDGER_BODY_LEN || signature.len() != LEDGER_SIGNATURE_LEN {
        return Err(create_error!(InvalidOperation));
    }

    let statement = or_invalid(Statement::parse(&body))?;

    // Only the caller's own ledger
    if statement.user != user.id {
        return Err(create_error!(InvalidOperation));
    }

    // The session is bound to the device the statement speaks for, and the
    // key that device published is the key the statement lists for it
    let entry = bound_device_entry(&statement)?;
    let identity = own_device(db, &user.id, &entry.device_id).await?;
    identity.assert_bound_session(&session.id)?;
    if identity.verifying_key().map(|key| key.to_bytes()) != Some(entry.ed25519) {
        return Err(create_error!(InvalidOperation));
    }

    if statement.seq == 1 {
        let checked = or_invalid(check_genesis(&user.id, &body, &signature))?;
        let body_hash = checked.held().hash_hex();

        // A ledger exists: it either starts with this statement or it does
        // not. Neither answer writes, so neither needs a ticket
        if let Some(ledger) = db.fetch_e2ee_device_ledger_head(&user.id).await? {
            return Ok(if ledger.root == body_hash {
                accepted(head_answer(ledger, true))
            } else {
                conflict(head_answer(ledger, false))
            });
        }

        // Creating a ledger requires MFA
        if ticket.is_none() {
            return Err(create_error!(InvalidToken));
        }

        // The signing device is the only device the account has published
        if db.fetch_e2ee_identities(&user.id).await?.len() != 1 {
            return Err(create_error!(InvalidOperation));
        }

        // The strings stored are the ones checked above
        let first = E2EEDeviceLedger::first(user.id.clone(), checked.into_stored(body, signature));
        if db.insert_e2ee_device_ledger(&first).await? {
            // The document is kept only if the device checked above is still
            // published now that it is stored. If it is not, the document is
            // removed again; if another request changed the ledger before
            // that, the answer comes from the ledger as it is now. Only the
            // first of the three sends an event
            let outcome =
                first_document_stands(db, &user.id, &entry.device_id, &first.root).await?;
            return match outcome {
                FirstDocument::Stands => {
                    Ok(publish_head(db, &user.id, first.root, first.seq, first.head_hash).await)
                }
                FirstDocument::Removed => Err(create_error!(InvalidOperation)),
                FirstDocument::MovedOn => {
                    after_lost_write(db, &user.id, Sent::First(&body_hash)).await
                }
            };
        }

        return after_lost_write(db, &user.id, Sent::First(&body_hash)).await;
    }

    let Some(ledger) = db.fetch_e2ee_device_ledger_head(&user.id).await? else {
        return Ok(conflict(no_ledger_answer()));
    };

    // A stored document that does not agree with itself is a server fault
    let Some((newest, held)) = stored_head(&ledger) else {
        return Err(create_error!(InternalError));
    };

    // The newest stored statement sent again
    let sent_again = body == newest.body && signature == newest.signature;
    if sent_again {
        return Ok(accepted(head_answer(ledger, true)));
    }

    // The statement has to follow the stored head: the next number, the
    // stored root and the stored head hash, each compared in its hex form
    let follows_head = ledger.seq.checked_add(1) == Some(u32::from(statement.seq))
        && hex(&statement.root) == ledger.root
        && hex(&statement.prev) == ledger.head_hash;
    if !follows_head {
        return Ok(conflict(head_answer(ledger, false)));
    }

    let checked = or_invalid(check_next(&held, &body, &signature))?;

    // The strings stored are the ones checked above. The append names the
    // stored root and head hash, so it lands only on the head read above
    let row = checked.into_stored(body, signature);
    if db
        .append_e2ee_device_ledger(&user.id, &ledger.root, &ledger.head_hash, &row)
        .await?
    {
        return Ok(publish_head(db, &user.id, ledger.root, row.seq, row.hash).await);
    }

    after_lost_write(db, &user.id, Sent::Next(&row)).await
}
