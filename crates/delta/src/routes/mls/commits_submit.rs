use std::collections::HashSet;

use iso8601_timestamp::{Duration, Timestamp};
use revolt_database::{
    events::client::EventV1, is_valid_device_id, mls_text_enforced_device_cap,
    mls_text_rejoin_window_seconds, retain_member_pending_device_removals,
    seat_list_history_visible, util::protected_access::barred_privileged, Channel,
    ChannelEntitlement, Database, E2EEContentType, E2EEEnvelope, E2EEMailbox, EnvelopeScope,
    MlsAddedProtocol, MlsCommit, MlsCommitOutcome, MlsEnvelopeRejoinIntent, MlsGroup,
    MlsJoinIntent, MlsMemberDevice, SeatList, SeatListBody, Server, Session, User,
    E2EE_PROTOCOL_VERSION, MAX_MLS_GROUP_MEMBERS, MAX_MLS_TEXT_GROUP_MEMBERS, MIN_TEXT_PROTOCOL_V2,
    PROTECTED_SCOPE_TEXT_GROUP,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use ulid::Ulid;

use crate::routes::e2ee::{require_e2ee_deliver_eligible, MAX_QUEUE_BYTES, MAX_QUEUE_DEPTH};

use super::{
    encoded_len, text, Arbitrated, GroupDispatch, TextGate, MAX_MLS_COMMIT_RAW_SIZE,
    MAX_MLS_WELCOME_RAW_SIZE, MAX_TEXT_QUEUE_BYTES, MAX_TEXT_QUEUE_DEPTH,
};

/// # Submit MLS Commit
///
/// Submit the commit for the group's next epoch. **The unique-index insert
/// on `{group_id}:{epoch}` IS the arbitration** (plan §2.2.3): exactly one
/// submission per epoch wins (200); the loser receives **409** with the
/// winning commit and rebases onto it.
///
/// On win, the commit is fanned out as an envelope to every member device
/// (queue-first, then live push) and the Welcome to each added device. The
/// added/removed lists are committer-asserted and the server cannot validate
/// them against the ciphertext — a malicious MEMBER can under-fan-out to
/// desync targets. This is availability-only (victims gap-refetch or
/// rejoin; no secrecy impact — plan T-19).
///
/// A protected channel's Text group takes its own path (protected-channels
/// design §6.1, §3.12.2): the caller must view the channel, be seated and
/// commit from the device its session is bound to; a commit row already at
/// the epoch answers before any validity check; the commit's
/// `authenticated_data` must be the channel's newest stored seat list;
/// Adds need the growth flag (recovery Adds do not), an entitlement that
/// allows text traffic (Active or Grace) and eligible, seated targets within
/// the device and leaf caps; Removes follow the Remove rule. On a channel
/// whose stored list is v2, every added device must have joined with a text
/// protocol of at least 2: its join intent's, or for a rejoin re-Add the
/// protocol its eviction recorded (`ProtectedClientOutdated`). Every Text
/// Add stores each added device's protocol on the row for the Welcome route.
/// Its commit envelopes carry the declarations (`committer`, `added`,
/// `removed`, `rejoin_intents`) receivers bind the commit to.
#[openapi(tag = "MLS")]
#[post("/groups/<group_id>/commits", data = "<data>")]
pub async fn submit_commit(
    db: &State<Database>,
    user: User,
    session: Session,
    group_id: String,
    data: Json<v0::DataSubmitMlsCommit>,
) -> Result<Arbitrated<v0::ResponseSubmitMlsCommit>> {
    // Kind dispatch first (decision 1 (W2)). Request validation runs only
    // inside a branch: placed here, a hidden Text group would answer a
    // malformed body differently from an unknown id with the media flag off
    match super::dispatch_group(db, &group_id).await? {
        GroupDispatch::CallOrUnknown(None) => {
            super::as_unknown_group(db, &user, Some(&session)).await
        }
        GroupDispatch::CallOrUnknown(Some(_)) => {
            submit_call_commit(db, user, session, group_id, data.into_inner()).await
        }
        GroupDispatch::Text(group) => {
            submit_text_commit(db, user, session, group, data.into_inner()).await
        }
    }
}

/// The request checks both paths share: the Call path runs them at their
/// existing position, the Text path right after the caller checks (design
/// §6.1 step 5). They read the request only, so the identical resubmit of a
/// commit that won always passes them again (§2.5 step 0 stays idempotent).
fn validate_submission(data: &v0::DataSubmitMlsCommit) -> Result<()> {
    if !is_valid_device_id(&data.device_id) {
        return Err(create_error!(FailedValidation {
            error: "device_id must be 128 bits of lowercase hex".to_string()
        }));
    }

    if data.epoch < 1 {
        return Err(create_error!(FailedValidation {
            error: "epoch must be at least 1".to_string()
        }));
    }

    // Per-content_type size caps (plan §2.2.4) — stated raw, enforced on
    // the encoded field
    if data.commit.is_empty() || data.commit.len() > encoded_len(MAX_MLS_COMMIT_RAW_SIZE) {
        return Err(create_error!(PayloadTooLarge));
    }

    match (&data.welcome, data.added.is_empty()) {
        (Some(welcome), false) => {
            if welcome.is_empty() || welcome.len() > encoded_len(MAX_MLS_WELCOME_RAW_SIZE) {
                return Err(create_error!(PayloadTooLarge));
            }
        }
        (None, true) => {}
        (Some(_), true) => {
            return Err(create_error!(FailedValidation {
                error: "welcome without added devices".to_string()
            }));
        }
        (None, false) => {
            return Err(create_error!(FailedValidation {
                error: "added devices require a welcome".to_string()
            }));
        }
    }

    if data.added.len() > MAX_MLS_GROUP_MEMBERS || data.removed.len() > MAX_MLS_GROUP_MEMBERS {
        return Err(create_error!(FailedValidation {
            error: "fan-out list too large".to_string()
        }));
    }

    let mut seen = HashSet::new();
    for member in data.added.iter().chain(data.removed.iter()) {
        if !is_valid_device_id(&member.device_id) {
            return Err(create_error!(FailedValidation {
                error: "invalid device id in fan-out list".to_string()
            }));
        }
        if !seen.insert((member.user_id.as_str(), member.device_id.as_str())) {
            return Err(create_error!(FailedValidation {
                error: "duplicate device in fan-out lists".to_string()
            }));
        }
    }

    Ok(())
}

/// A Call group's commit: the pre-W2 route, with [`super::call_insider`] on
/// the committer and on every added device
async fn submit_call_commit(
    db: &Database,
    user: User,
    session: Session,
    group_id: String,
    data: v0::DataSubmitMlsCommit,
) -> Result<Arbitrated<v0::ResponseSubmitMlsCommit>> {
    super::require_media_e2ee_enabled().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    validate_submission(&data)?;

    let v0::DataSubmitMlsCommit {
        device_id,
        epoch,
        commit: commit_ciphertext,
        welcome,
        added,
        removed,
    } = data;

    // The committing session must be bound to the registered device
    let identity = db
        .fetch_e2ee_identity(&user.id, &device_id)
        .await
        .map_err(|_| {
            create_error!(FailedValidation {
                error: "committing device is not registered".to_string()
            })
        })?;
    identity.assert_bound_session(&session.id)?;

    let (group, channel) = super::fetch_authorized_group(db, &user, &group_id).await?;
    if !group.open {
        return Err(create_error!(FailedValidation {
            error: "group is closed".to_string()
        }));
    }

    // Every ADDED device must be a real device whose user may receive MLS
    // envelopes for this group: call co-presence (channel access) or the
    // text-E2EE deliver gates. Rejecting here (not skipping) keeps the
    // roster mirror clean and closes the welcome-spam/queue-fill vector —
    // an honest committer only adds devices that sent verified join
    // intents, which required channel access.
    for added in &added {
        if db
            .fetch_e2ee_identity(&added.user_id, &added.device_id)
            .await
            .is_err()
        {
            return Err(create_error!(FailedValidation {
                error: "added device is not registered".to_string()
            }));
        }

        let insider = if added.user_id == user.id {
            super::call_insider(db, &user, &channel).await?
        } else {
            let target_user = db.fetch_user(&added.user_id).await.map_err(|_| {
                create_error!(FailedValidation {
                    error: "added device is not registered".to_string()
                })
            })?;

            // Deliver-eligibility (blocked co-members allowed — E2EE
            // delivery is neither weaker nor stronger than plaintext
            // channel behaviour, slice-5 asymmetry)
            let eligible = super::require_channel_access(db, &target_user, &channel)
                .await
                .is_ok()
                || require_e2ee_deliver_eligible(db, &user, &target_user)
                    .await
                    .is_ok();

            eligible && super::call_insider(db, &target_user, &channel).await?
        };

        if !insider {
            return Err(create_error!(FailedValidation {
                error: "added device is not eligible for this call".to_string()
            }));
        }
    }

    let committer = MlsMemberDevice {
        user_id: user.id.clone(),
        device_id: device_id.clone(),
    };

    // Raw (decoded) size from the unpadded-base64 length
    let commit_raw_size = (commit_ciphertext.len() * 3) / 4;

    let commit = MlsCommit {
        id: MlsCommit::composite_id(&group.id, epoch),
        group_id: group.id.clone(),
        epoch,
        committer: committer.clone(),
        commit: commit_ciphertext,
        size: commit_raw_size as i64,
        added: added
            .iter()
            .map(|member| MlsMemberDevice {
                user_id: member.user_id.clone(),
                device_id: member.device_id.clone(),
            })
            .collect(),
        removed: removed
            .iter()
            .map(|member| MlsMemberDevice {
                user_id: member.user_id.clone(),
                device_id: member.device_id.clone(),
            })
            .collect(),
        created_at: Timestamp::now_utc(),
        // Call commits never carry rejoin intents (Text-only, design §2.5)
        rejoin_intents: vec![],
        // Nor removal reasons (Text-only, B48): never serialized for Call
        removed_reasons: vec![],
        welcome: None,
        history_visible: None,
        added_protocols: vec![],
    };

    // The CAS — one winner per epoch; membership, epoch monotonicity, the
    // one-device-per-user rule and the roster ceiling are enforced inside
    // (per driver, under its atomicity primitive)
    match db.insert_mls_commit(&commit).await? {
        MlsCommitOutcome::Lost { winning } => Ok(Arbitrated {
            conflict: true,
            body: Json(v0::ResponseSubmitMlsCommit::Lost {
                winning: winning.into_commit_info(&group.channel_id),
            }),
        }),
        MlsCommitOutcome::Won => {
            // Fan out. Commit envelopes go to the PRE-commit roster minus
            // the committer's own device (added devices get the Welcome —
            // they cannot read a commit for a group they are not in yet;
            // removed devices still receive the commit that removes them).
            let commit_recipients: Vec<&MlsMemberDevice> = group
                .members
                .iter()
                .filter(|member| **member != committer)
                .collect();

            let mut envelopes = Vec::new();

            // Call envelopes carry no declarations (design §6.1 errors)
            let build =
                |recipient: &MlsMemberDevice, content_type: E2EEContentType, ciphertext: String| {
                    envelope(
                        &user,
                        &device_id,
                        &group.id,
                        epoch,
                        recipient,
                        content_type,
                        ciphertext,
                    )
                };

            for recipient in commit_recipients {
                envelopes.push(build(
                    recipient,
                    E2EEContentType::MlsCommit,
                    commit.commit.clone(),
                ));
            }

            if let Some(welcome) = &welcome {
                for added in &added {
                    envelopes.push(build(
                        &MlsMemberDevice {
                            user_id: added.user_id.clone(),
                            device_id: added.device_id.clone(),
                        },
                        E2EEContentType::MlsWelcome,
                        welcome.clone(),
                    ));
                }
            }

            deliver(db, envelopes).await?;

            Ok(Arbitrated {
                conflict: false,
                body: Json(v0::ResponseSubmitMlsCommit::Won),
            })
        }
    }
}

/// A protected channel's Text group commit (design §6.1, §2.5 "Commit
/// transaction", §3.12.2). Checks, in order:
///
/// 1. the channel and ViewChannel (any failure answers exactly as an unknown
///    group, the §6.1 invariant);
/// 2. the caller checks, then request validation;
/// 3. the maintenance gate, seated, and the session bound to the committing
///    device: with ViewChannel, the commit-fetch authorization;
/// 4. a row already at `{group}:{epoch}` answers `Lost` with that row,
///    BEFORE every validity check, so an identical resubmit stays
///    idempotent after the group, the seat list or the growth flag moved on
///    (W0-fix8, §11);
/// 5. validity: open; the AD binding; for Adds the growth gate (unless every
///    Add is a recovery Add), an entitlement that allows text traffic
///    (Active or Grace) and Add-clears-pending; the Remove rule; the Add
///    targets and caps; on a v2 list, the minimum text protocol of every
///    added device, from its join intent or else its `rejoin_readd` entry
///    (S4, last). The commit transaction checks them again on its own read,
///    and that check is the one that binds, except for the growth gate, the
///    entitlement state and the protocol: the transaction is handed only the
///    entitlement's device cap, so the state is checked here and nowhere
///    else, and it does not check the protocol. Residual (S5b BR7): an Add
///    checked in Grace can still commit right after the clock writes Frozen.
///    It only adds a seated member's device, so it costs policy, not
///    confidentiality.
async fn submit_text_commit(
    db: &Database,
    user: User,
    session: Session,
    group: MlsGroup,
    data: v0::DataSubmitMlsCommit,
) -> Result<Arbitrated<v0::ResponseSubmitMlsCommit>> {
    let Ok(channel) = db.fetch_channel(&group.channel_id).await else {
        return super::as_unknown_group(db, &user, Some(&session)).await;
    };
    if super::require_channel_access(db, &user, &channel)
        .await
        .is_err()
    {
        return super::as_unknown_group(db, &user, Some(&session)).await;
    }

    super::require_mls_caller(db, &user, Some(&session)).await?;
    validate_submission(&data)?;
    super::require_text_gate(TextGate::Available).await?;
    super::require_seated(db, &group.channel_id, &user.id).await?;

    // The committing session must be bound to the registered device
    let identity = db
        .fetch_e2ee_identity(&user.id, &data.device_id)
        .await
        .map_err(|_| failed("committing device is not registered"))?;
    identity.assert_bound_session(&session.id)?;

    let v0::DataSubmitMlsCommit {
        device_id,
        epoch,
        commit: commit_ciphertext,
        welcome,
        added,
        removed,
    } = data;

    // Existing-row check: after access, before every validity check. Only
    // a Text-marked row counts (R22): an unmarked row at the id is a
    // Call-plane stray the commit transaction replaces
    if let Some(winning) = db
        .fetch_mls_text_commits_from(&group.id, epoch, 1)
        .await?
        .into_iter()
        .find(|row| row.epoch == epoch)
    {
        return Ok(Arbitrated {
            conflict: true,
            body: Json(v0::ResponseSubmitMlsCommit::Lost {
                winning: winning.into_commit_info(&group.channel_id),
            }),
        });
    }

    if !group.open {
        return Err(failed("group is closed"));
    }

    // AD binding (decision 2 (W2)): the AD parsed from the received commit
    // must be byte-identical to the stored newest list's `commit_ad`, and
    // the transaction then filters on the hash of THAT row. Never the
    // group's own `seat_list_ad_sha256`, which may already describe a newer
    // list than the row compared here.
    let received_ad = text::parse_commit_ad(&commit_ciphertext, &group.id, epoch)?;
    let stored = db
        .fetch_seat_list(&group.channel_id)
        .await?
        .ok_or_else(|| failed("channel has no seat list"))?;
    if received_ad != stored.commit_ad()? {
        return Err(resecuring("stale_seat_list"));
    }
    let ad_sha256 = stored.commit_ad_sha256()?;
    let signed = SeatListBody::parse(&stored.body)?;

    let config = revolt_config::config().await;
    let entitlement = db.fetch_channel_entitlement(&group.channel_id).await?;
    let entitlement_device_cap = match &entitlement {
        Some(entitlement) => {
            super::effective_device_cap(entitlement, &config.features.protected_channels)
        }
        // Only a commit without Adds goes on from here (refused below), and
        // the cap binds Adds only
        None => config.features.protected_channels.default_device_cap,
    };

    let committer = MlsMemberDevice {
        user_id: user.id.clone(),
        device_id: device_id.clone(),
    };
    let added: Vec<MlsMemberDevice> = added
        .into_iter()
        .map(|member| MlsMemberDevice {
            user_id: member.user_id,
            device_id: member.device_id,
        })
        .collect();
    let removed: Vec<MlsMemberDevice> = removed
        .into_iter()
        .map(|member| MlsMemberDevice {
            user_id: member.user_id,
            device_id: member.device_id,
        })
        .collect();

    // Growth is Adds only: Remove and Update commits go on with the flag
    // off (decision 5 (W2)) and in every entitlement state, Frozen and
    // Deleted included (S5b). A recovery Add passes without the flag
    // (S2-D32): the available gate above and the entitlement check here are
    // its gate. Every Add needs an entitlement that allows text traffic,
    // Active or Grace (decision 7, #220, S5b D14), and Add-clears-pending
    // (S2-D17b).
    if !added.is_empty() {
        if !is_recovery_add(db, &group, &stored, &added).await? {
            super::require_text_gate(TextGate::Growth).await?;
        }
        if !allows_text_traffic(entitlement.as_ref()) {
            return Err(create_error!(InvalidOperation));
        }
        // While the signer device is lost only the signer user's devices may
        // be added (S2-D17d). This answers before `pending_removal`, as the
        // commit transaction (W1 note (t)) and the encrypted send do
        if let Some(lost) = &group.signer_lost {
            if added.iter().any(|target| target.user_id != lost.user_id) {
                return Err(resecuring("owner_device_lost"));
            }
        }
        if !add_clears_pending(&group, &removed) {
            return Err(resecuring("pending_removal"));
        }
    }

    let now = Timestamp::now_utc();
    let rejoin_window_seconds =
        mls_text_rejoin_window_seconds(config.features.protected_channels.text_rejoin_window_secs);
    check_removals(
        db,
        &group,
        &signed,
        &committer,
        &removed,
        now,
        rejoin_window_seconds,
    )
    .await?;

    if !added.is_empty() {
        // The staff-owner rule reads the server (its owner and creator
        // flag): one read for the whole commit, never one per target. A
        // missing server leaves every target unseated.
        let server = match channel.server() {
            Some(server_id) => match db.fetch_server(server_id).await {
                Ok(server) => Some(server),
                Err(error) if matches!(error.error_type, ErrorType::NotFound) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        for target in &added {
            check_add_target(db, &channel, server.as_ref(), target).await?;
        }

        let roster: Vec<&MlsMemberDevice> = group
            .members
            .iter()
            .filter(|member| !removed.contains(member))
            .chain(added.iter())
            .collect();
        if roster.len() > MAX_MLS_TEXT_GROUP_MEMBERS {
            return Err(create_error!(MlsCallFull {
                max: MAX_MLS_TEXT_GROUP_MEMBERS
            }));
        }

        let cap = mls_text_enforced_device_cap(signed.device_cap, entitlement_device_cap);
        if cap != 0
            && added.iter().any(|target| {
                roster
                    .iter()
                    .filter(|member| member.user_id == target.user_id)
                    .count()
                    > cap as usize
            })
        {
            return Err(create_error!(DeviceCapReached { max: cap as usize }));
        }
    }

    // Each added device's text protocol, read for every Text Add on a v1
    // and a v2 list alike and stored on the row (ruling R-WELCOME): the Add
    // consumes the intent, so the Welcome route's floor reads the row
    let added_protocols = if added.is_empty() {
        vec![]
    } else {
        protocols_of_added(db, &group, &added).await?
    };

    // Minimum text protocol (S4 plan appendix (2) item 3, design 8.3
    // "Text protocol"): on a v2 list an S1-only device must never be
    // pulled into a group whose v2 commits it cannot read. The last
    // validity check, so every earlier answer is unchanged; a v1 list is
    // never refused for it. A commit that took this epoch meanwhile has
    // consumed the intents it added, so a row now at the epoch answers
    // `Lost` with that row, as the existing-row check would have.
    if stored.is_v2()
        && !added_protocols.iter().all(|added| {
            added
                .protocol
                .is_some_and(|protocol| protocol >= MIN_TEXT_PROTOCOL_V2)
        })
    {
        if let Some(winning) = db
            .fetch_mls_text_commits_from(&group.id, epoch, 1)
            .await?
            .into_iter()
            .find(|row| row.epoch == epoch)
        {
            return Ok(Arbitrated {
                conflict: true,
                body: Json(v0::ResponseSubmitMlsCommit::Lost {
                    winning: winning.into_commit_info(&group.channel_id),
                }),
            });
        }
        return Err(create_error!(ProtectedClientOutdated {
            min: MIN_TEXT_PROTOCOL_V2
        }));
    }

    // Raw (decoded) size from the unpadded-base64 length
    let commit_raw_size = (commit_ciphertext.len() * 3) / 4;

    let commit = MlsCommit {
        id: MlsCommit::composite_id(&group.id, epoch),
        group_id: group.id.clone(),
        epoch,
        committer: committer.clone(),
        commit: commit_ciphertext,
        size: commit_raw_size as i64,
        added,
        removed,
        created_at: now,
        // Both filled by the commit transaction from its own reads: the
        // stored intents, and the reasons stamped in the §6.1 S2 order
        // (`removal_reason_rank`, #222)
        rejoin_intents: vec![],
        removed_reasons: vec![],
        // Stored on the row for the Welcome route (S2-D29); never part of
        // a commit fetch or a 409 body
        welcome: welcome.clone(),
        // The visibility of the transition into `epoch` (2.5 "S4"), from the
        // list the AD binding matched: `false` for a v2 `hidden` list and
        // for every v1 list (O-2). Never served (`MlsCommitInfo` omits it)
        history_visible: Some(seat_list_history_visible(&signed)),
        // For the Welcome route's floor (R-WELCOME); never served
        added_protocols,
    };

    match db
        .insert_mls_text_commit(&commit, &ad_sha256, entitlement_device_cap)
        .await?
    {
        MlsCommitOutcome::Lost { winning } => Ok(Arbitrated {
            conflict: true,
            body: Json(v0::ResponseSubmitMlsCommit::Lost {
                winning: winning.into_commit_info(&group.channel_id),
            }),
        }),
        MlsCommitOutcome::Won => {
            // 7.5 (S2-D18, W2 audit MAJOR-1): a won commit that cleared a
            // pending entry is announced on the channel topic (viewers
            // only), first, so a failed read or fan-out below cannot lose
            // it. A lost or an unchanged commit announces nothing.
            if commit_clears_pending(&group, &commit) {
                EventV1::ProtectedChannelChanged {
                    id: group.channel_id.clone(),
                    scope: vec![PROTECTED_SCOPE_TEXT_GROUP.to_string()],
                }
                .p(group.channel_id.clone())
                .await;
            }

            // The declarations come from the STORED row: the transaction
            // filled its `rejoin_intents`. Receivers treat a Text commit
            // envelope without them as a mismatch, so nothing goes out
            // without them; an error here sends the committer down the
            // outcome recovery (§2.5) and members gap-refetch.
            let stored_commit = db
                .fetch_mls_text_commits_from(&group.id, epoch, 1)
                .await?
                .into_iter()
                .find(|row| {
                    row.epoch == epoch && row.committer == committer && row.commit == commit.commit
                })
                .ok_or_else(|| create_error!(InternalError))?;
            let rejoin_intents: Vec<MlsEnvelopeRejoinIntent> = stored_commit
                .rejoin_intents
                .iter()
                .map(|intent| MlsEnvelopeRejoinIntent::from_join_intent(intent, &group.channel_id))
                .collect();

            // Everything queued here waits in the text mailbox
            let build =
                |recipient: &MlsMemberDevice, content_type: E2EEContentType, ciphertext: String| {
                    E2EEEnvelope {
                        scope: Some(EnvelopeScope::Text),
                        ..envelope(
                            &user,
                            &device_id,
                            &group.id,
                            epoch,
                            recipient,
                            content_type,
                            ciphertext,
                        )
                    }
                };

            let mut envelopes = Vec::new();

            // Commit envelopes go to the PRE-commit roster minus the
            // committer (removed devices included). The group read is that
            // roster when it was at `epoch - 1`. The transaction accepted
            // `epoch`, so a read at any other epoch raced the rows, and the
            // members gap-refetch instead of getting a guessed fan-out.
            if group.current_epoch + 1 == epoch {
                for recipient in group.members.iter().filter(|member| **member != committer) {
                    envelopes.push(E2EEEnvelope {
                        committer: Some(stored_commit.committer.clone()),
                        added: stored_commit.added.clone(),
                        removed: stored_commit.removed.clone(),
                        rejoin_intents: rejoin_intents.clone(),
                        removed_reasons: stored_commit.removed_reasons.clone(),
                        ..build(
                            recipient,
                            E2EEContentType::MlsCommit,
                            stored_commit.commit.clone(),
                        )
                    });
                }
            } else {
                log::warn!(
                    "text commit {}:{} won over a group read at epoch {}; commit fan-out skipped",
                    group.id,
                    epoch,
                    group.current_epoch
                );
            }

            // Welcomes carry no declarations (design §8.1)
            if let Some(welcome) = &welcome {
                for added in &stored_commit.added {
                    envelopes.push(build(added, E2EEContentType::MlsWelcome, welcome.clone()));
                }
            }

            deliver(db, envelopes).await?;

            Ok(Arbitrated {
                conflict: false,
                body: Json(v0::ResponseSubmitMlsCommit::Won),
            })
        }
    }
}

/// The entitlement predicate every Text Add needs, a new device and a
/// recovery Add alike (design §6.3 "Recovery gates", #220): S5b's
/// `ChannelEntitlement::allows_text_traffic` (`Active` or `Grace`, D14), and
/// a missing entitlement refuses. Remove and Update commits never read it.
fn allows_text_traffic(entitlement: Option<&ChannelEntitlement>) -> bool {
    entitlement.is_some_and(|entitlement| entitlement.allows_text_traffic())
}

/// Whether every added device is a recovery Add (design §6.1 "S2
/// additions", S2-D32, §6.3 "Recovery gates"), decided from the stored
/// group, list and directory, never from the request: the re-Add of a
/// device whose rule-6 eviction `rejoin_readd` records, or a replacement
/// device of the stored list's signer user (a device of that user that is
/// not a member of the group) while the signer's recovery is open
/// ([`signer_recovery_open`]). One Add of any other device makes the commit
/// a growth Add. The join-intent and KeyPackage-claim routes decide the
/// same way.
///
/// The group is the route's read. A stale read cannot turn a growth Add
/// into a recovery one: a `rejoin_readd` entry goes only with that device's
/// re-Add (the device is then a member, which the transaction refuses), and
/// `signer_lost` clears in two places only. A seat-list write moves the AD
/// hash the transaction filters on. The signer device signing back in (key
/// publication, `clear_returned_signer_lost`) does not move it, so a commit
/// that read the mark just before that clear can still land as a recovery
/// Add. Such a commit adds only devices of the stored list's signer user
/// (`replacement` below), and it was a recovery Add until that clear. Not
/// here yet: the Add of a device that held a leaf in the predecessor
/// generation (#226).
async fn is_recovery_add(
    db: &Database,
    group: &MlsGroup,
    seat_list: &SeatList,
    added: &[MlsMemberDevice],
) -> Result<bool> {
    let readd = |target: &MlsMemberDevice| {
        group
            .rejoin_readd
            .iter()
            .any(|entry| entry.user_id == target.user_id && entry.device_id == target.device_id)
    };
    if added.is_empty() {
        return Ok(false);
    }
    if added.iter().all(|target| readd(target)) {
        return Ok(true);
    }

    let replacement = |target: &MlsMemberDevice| {
        target.user_id == seat_list.signer_user_id
            && !group.has_member(&target.user_id, &target.device_id)
    };
    if !added
        .iter()
        .all(|target| readd(target) || replacement(target))
    {
        return Ok(false);
    }

    signer_recovery_open(db, group, seat_list).await
}

/// Whether the signer user's recovery is open (§6.1, widened in #213): the
/// group carries `signer_lost`, OR the stored list's signer device has no
/// registered E2EE identity. The second is the server's own directory, so
/// recovery never depends on `signer_lost` having been written. A read
/// error other than an absent identity is returned, so it refuses (fails
/// closed).
async fn signer_recovery_open(
    db: &Database,
    group: &MlsGroup,
    seat_list: &SeatList,
) -> Result<bool> {
    if group.signer_lost.is_some() {
        return Ok(true);
    }

    match db
        .fetch_e2ee_identity(&seat_list.signer_user_id, &seat_list.signer_device_id)
        .await
    {
        Ok(_) => Ok(false),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Add-clears-pending (design §6.1 "S2 additions", S2-D17b), as the commit
/// transaction's planner checks it: a commit with Adds must remove every
/// member device of each pending-removal user and every member device in
/// `pending_device_removals`. An entry naming no member is satisfied. A
/// partial clear is refused.
fn add_clears_pending(group: &MlsGroup, removed: &[MlsMemberDevice]) -> bool {
    let removes = |user_id: &str, device_id: &str| {
        removed
            .iter()
            .any(|device| device.user_id == user_id && device.device_id == device_id)
    };

    group.pending_removals.iter().all(|pending| {
        group
            .member_devices_of(&pending.user_id)
            .all(|device| removes(&device.user_id, &device.device_id))
    }) && group.pending_device_removals.iter().all(|pending| {
        !group.has_member(&pending.user_id, &pending.device_id)
            || removes(&pending.user_id, &pending.device_id)
    })
}

/// Whether the won `commit` cleared a pending entry (design 2.5 "Clearing",
/// 7.5), by the commit transaction's own clearing rule on the route's group
/// read: a pending-removal user left with no member device, or a pending
/// device entry whose device holds no leaf after the commit. Only a read at
/// `epoch - 1` is the pre-commit group (the fan-out's check). A read that
/// raced another commit cannot tell, so a commit with Removes then counts
/// as clearing: a needless refetch costs less than a channel left paused
/// until someone opens it. No new read: the transaction's outcome carries
/// no clearing.
fn commit_clears_pending(group: &MlsGroup, commit: &MlsCommit) -> bool {
    if group.current_epoch + 1 != commit.epoch {
        return !commit.removed.is_empty();
    }

    let mut after = MlsGroup {
        members: group
            .members
            .iter()
            .filter(|member| !commit.removed.contains(member))
            .chain(commit.added.iter())
            .cloned()
            .collect(),
        ..group.clone()
    };
    let users_cleared = group
        .pending_removals
        .iter()
        .any(|pending| after.member_devices_of(&pending.user_id).next().is_none());
    retain_member_pending_device_removals(&mut after);
    users_cleared || after.pending_device_removals.len() < group.pending_device_removals.len()
}

/// The Remove rule (design §3.12.2, §6.1 "S2 additions"), the route's
/// pre-check on the group and seat list it read. It admits a device exactly
/// when the commit transaction's planner would on the same reads; the
/// transaction checks again on its own read, and that check is the one that
/// binds. It stamps nothing: the transaction stamps `removed_reasons` from
/// its own reads (#222). `signed` is the newest stored list, `now` the
/// commit's time, `rejoin_window_seconds` the Text rule-6 window.
///
/// The current list signer's device may be removed only in the rejoin case
/// (rule 1). Any other device may be removed when it belongs to the
/// committer's own user (2), its user is pending removal (3), it is in
/// `pending_device_removals` (3a), its identity is revoked (4), its user is
/// off the list and the committer is the signer's device (5), or in the
/// rejoin case (6). Every device stops at the first rule that admits it, so
/// the intent read runs only for a device no other rule admits. An identity
/// read error is no evidence of revocation: it refuses only when rejoin does
/// not admit the device either.
async fn check_removals(
    db: &Database,
    group: &MlsGroup,
    signed: &SeatListBody,
    committer: &MlsMemberDevice,
    removed: &[MlsMemberDevice],
    now: Timestamp,
    rejoin_window_seconds: i64,
) -> Result<()> {
    if removed.is_empty() {
        return Ok(());
    }

    let committer_is_signer = committer.user_id == signed.signer_user_id
        && committer.device_id == signed.signer_device_id;
    let window_start = now
        .checked_sub(Duration::seconds(rejoin_window_seconds))
        .ok_or_else(|| failed("invalid commit time"))?;
    let mut intents: Option<Vec<MlsJoinIntent>> = None;

    for device in removed {
        if !group.has_member(&device.user_id, &device.device_id) {
            return Err(failed("removed device is not a member"));
        }

        if device == committer {
            return Err(failed("a device cannot remove itself"));
        }

        let is_signer_device =
            device.user_id == signed.signer_user_id && device.device_id == signed.signer_device_id;

        // Rules 2 to 5 and 3a; none applies to the signer's device
        let mut identity_error = None;
        if !is_signer_device {
            let pending_device = group.pending_device_removals.iter().any(|pending| {
                pending.user_id == device.user_id && pending.device_id == device.device_id
            });
            let off_list =
                committer_is_signer && !signed.seats.iter().any(|seat| *seat == device.user_id);
            if group.has_pending_removal(&device.user_id)
                || device.user_id == committer.user_id
                || pending_device
                || off_list
            {
                continue;
            }

            // Revoked = no identity row; a read error is no evidence
            match db
                .fetch_e2ee_identity(&device.user_id, &device.device_id)
                .await
            {
                Ok(_) => {}
                Err(error) if matches!(error.error_type, ErrorType::NotFound) => continue,
                Err(error) => identity_error = Some(error),
            }
        }

        // Rejoin case, for every device: a stored intent of this device,
        // inside the Text window and newer than the device's latest Add (no
        // `member_added` entry = refused, never "added at time zero")
        if intents.is_none() {
            intents = Some(db.fetch_mls_join_intents_for_group(&group.id).await?);
        }
        let intent_id = MlsJoinIntent::composite_id(&group.id, &device.user_id, &device.device_id);
        let added_at = group
            .member_added
            .iter()
            .find(|entry| entry.user_id == device.user_id && entry.device_id == device.device_id)
            .map(|entry| entry.at);
        let outstanding = intents.iter().flatten().any(|intent| {
            intent.id == intent_id
                && intent.group_id == group.id
                && intent.user_id == device.user_id
                && intent.device_id == device.device_id
                && added_at
                    .is_some_and(|at| intent.created_at >= window_start && intent.created_at > at)
        });
        if !outstanding {
            return Err(identity_error.unwrap_or_else(|| failed("removal not permitted")));
        }
    }

    Ok(())
}

/// One ADDED device (design §6.1 "Commit with `added`", decision 7 (W2)): a
/// registered E2EE device (else `FailedValidation`) of a user who is not a
/// bot or staff (the server's owner in a server it created excepted,
/// `barred_privileged`, S1 amendment 2026-11), is a member of the
/// channel's server, can view the channel and holds an active seat (else
/// `NotSeated`). The Call path's friend/DM eligibility does not apply, and
/// blocked pairs are not checked. `server` is the channel's server, read
/// once by the caller (`None`: not found).
async fn check_add_target(
    db: &Database,
    channel: &Channel,
    server: Option<&Server>,
    target: &MlsMemberDevice,
) -> Result<()> {
    if db
        .fetch_e2ee_identity(&target.user_id, &target.device_id)
        .await
        .is_err()
    {
        return Err(failed("added device is not registered"));
    }

    let user = match db.fetch_user(&target.user_id).await {
        Ok(user) => user,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(create_error!(NotSeated))
        }
        Err(error) => return Err(error),
    };
    let Some(server) = server else {
        return Err(create_error!(NotSeated));
    };
    if user.bot.is_some() || barred_privileged(&user, server) {
        return Err(create_error!(NotSeated));
    }

    let server_id = channel.server().ok_or_else(|| create_error!(NotSeated))?;
    match db.fetch_member(server_id, &user.id).await {
        Ok(_) => {}
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(create_error!(NotSeated))
        }
        Err(error) => return Err(error),
    }

    if super::require_channel_access(db, &user, channel)
        .await
        .is_err()
    {
        return Err(create_error!(NotSeated));
    }

    super::require_seated(db, channel.id(), &user.id).await
}

/// Each added device's text protocol, in `added` order, from what
/// authorises its Add (S4 plan appendix (2) item 3, rulings R-REJOIN and
/// R-WELCOME): its stored join intent for `group`; with no intent, the
/// group's `rejoin_readd` entry for it, which keeps the `protocol` of the
/// rejoin intent its rule-6 eviction consumed. `None` when the source has
/// none (stored before S4 or sent by an S1 client) or there is no source.
/// An intent without `protocol` is never topped up from `rejoin_readd`.
/// `protocol` is CLIENT-CLAIMED: it turns away an honest S1 client cleanly
/// and protects nothing against a dishonest one. The commit transaction
/// consumes the intent and the entry and does not read `protocol`, so this
/// runs on the route's reads only.
async fn protocols_of_added(
    db: &Database,
    group: &MlsGroup,
    added: &[MlsMemberDevice],
) -> Result<Vec<MlsAddedProtocol>> {
    let intents = db.fetch_mls_join_intents_for_group(&group.id).await?;
    Ok(added
        .iter()
        .map(|target| {
            let intent_id =
                MlsJoinIntent::composite_id(&group.id, &target.user_id, &target.device_id);
            let intent = intents.iter().find(|intent| {
                intent.id == intent_id
                    && intent.group_id == group.id
                    && intent.user_id == target.user_id
                    && intent.device_id == target.device_id
            });
            let protocol = match intent {
                Some(intent) => intent.protocol,
                None => group
                    .rejoin_readd
                    .iter()
                    .find(|entry| {
                        entry.user_id == target.user_id && entry.device_id == target.device_id
                    })
                    .and_then(|entry| entry.protocol),
            };
            MlsAddedProtocol {
                user_id: target.user_id.clone(),
                device_id: target.device_id.clone(),
                protocol,
            }
        })
        .collect())
}

/// An MLS envelope from the committing device, with no declarations and no
/// scope (the Text path sets both)
fn envelope(
    user: &User,
    device_id: &str,
    group_id: &str,
    epoch: i64,
    recipient: &MlsMemberDevice,
    content_type: E2EEContentType,
    ciphertext: String,
) -> E2EEEnvelope {
    E2EEEnvelope {
        id: Ulid::new().to_string(),
        recipient_user_id: recipient.user_id.clone(),
        recipient_device_id: recipient.device_id.clone(),
        // Sender stamped from the session, never from the payload
        sender_user_id: user.id.clone(),
        sender_device_id: device_id.to_string(),
        protocol_version: E2EE_PROTOCOL_VERSION,
        // MLS envelopes are ordered by (group_id, epoch), not by the olm
        // per-session sequence
        sequence: 0,
        ciphertext,
        timestamp: Timestamp::now_utc(),
        content_type,
        group_id: Some(group_id.to_string()),
        epoch: Some(epoch),
        committer: None,
        added: vec![],
        removed: vec![],
        rejoin_intents: vec![],
        removed_reasons: vec![],
        control: false,
        scope: None,
    }
}

/// The depth and byte limit of one mailbox of a device
fn mailbox_limits(mailbox: E2EEMailbox) -> (u64, u64) {
    match mailbox {
        E2EEMailbox::Ordinary => (MAX_QUEUE_DEPTH, MAX_QUEUE_BYTES),
        E2EEMailbox::Text => (MAX_TEXT_QUEUE_DEPTH, MAX_TEXT_QUEUE_BYTES),
    }
}

/// Queue the envelopes, then push them live
async fn deliver(db: &Database, envelopes: Vec<E2EEEnvelope>) -> Result<()> {
    // Per-device queue depth + BYTE budget (plan §2.2.4), each mailbox
    // against its own rows. A recipient over budget is skipped, not failed:
    // under-delivery is availability-only and the gap-refetch path recovers
    // it, a skipped Welcome from its own route.
    let mut accepted = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        let mailbox = envelope.mailbox();
        let (max_depth, max_bytes) = mailbox_limits(mailbox);
        let depth = db
            .count_e2ee_envelopes_in(
                &envelope.recipient_user_id,
                &envelope.recipient_device_id,
                mailbox,
            )
            .await?;
        let bytes = db
            .sum_e2ee_envelope_bytes_in(
                &envelope.recipient_user_id,
                &envelope.recipient_device_id,
                mailbox,
            )
            .await?;

        if depth >= max_depth || bytes + envelope.ciphertext.len() as u64 > max_bytes {
            log::debug!(
                "mls fan-out skipped for {}:{} ({mailbox:?} depth {depth}, bytes {bytes})",
                envelope.recipient_user_id,
                envelope.recipient_device_id
            );
            continue;
        }

        accepted.push(envelope);
    }

    // Queue first, then push live: an envelope is never push-only; clients
    // dedup the drain-vs-live-push race by envelope ULID
    db.insert_e2ee_envelopes(&accepted).await?;

    for envelope in accepted {
        let recipient_user_id = envelope.recipient_user_id.clone();
        let event = match envelope.content_type {
            E2EEContentType::MlsWelcome => EventV1::MlsWelcome(envelope.into()),
            _ => EventV1::MlsCommit(envelope.into()),
        };
        event.private(recipient_user_id).await;
    }

    Ok(())
}

fn failed(error: &str) -> revolt_result::Error {
    create_error!(FailedValidation {
        error: error.to_string()
    })
}

fn resecuring(reason: &str) -> revolt_result::Error {
    create_error!(ProtectedChannelResecuring {
        reason: reason.to_string()
    })
}

/// Text commit submission (protected-channels design §6.1, §2.5, §3.12.2,
/// W2 decisions 1, 2, 5 and 7). The route is called directly, so a bot is
/// a user with `bot` set and every refusal is the exact error a client
/// would get. Each flag case is its own `#[test]` (nextest: one process per
/// test, `overwrite_config` before the harness). The test config has every
/// flag on.
#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{
        events::client::EventV1, Account, BotInformation, ChannelEntitlementState, Database,
        E2EEContentType, E2EEEnvelope, EnvelopeScope, MemberCompositeKey, MlsAddedProtocol,
        MlsCommit, MlsCommitOutcome, MlsEnvelopeRejoinIntent, MlsGroup, MlsGroupCreateOutcome,
        MlsGroupKind, MlsJoinIntent, MlsMemberDevice, MlsRemovalReason, MlsRemovedReason,
        PartialChannel, PartialMember, PartialUser, RelationshipStatus, SeatList, SeatListBody,
        SeatListHistory, SeatListPreHistory, SeatListV2Lines, Session, TextJoinPayload, User,
        E2EE_PROTOCOL_VERSION, MIN_TEXT_PROTOCOL_V2, PROTECTED_SCOPE_TEXT_GROUP,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use revolt_result::{Error, ErrorType, Result};
    use rocket::{serde::json::Json, State};
    use ulid::Ulid;

    use super::super::{dispatch_group, require_channel_access, Arbitrated, GroupDispatch};
    use super::submit_commit;
    use crate::util::test::{
        ProtectedChannel, TestE2EEDevice, TestHarness, FIXTURE_DEVICE_CAP, FIXTURE_ISSUED_AT,
        FIXTURE_SLOT_CAP, MEMBER_DEVICE_SEED, OWNER_DEVICE_SEED,
    };

    type Submitted = Result<Arbitrated<v0::ResponseSubmitMlsCommit>>;

    /// A user, one of their sessions and a device bound to it
    struct Party {
        user: User,
        session: Session,
        device_id: String,
    }

    impl Party {
        fn device(&self) -> v0::MlsMemberDevice {
            v0::MlsMemberDevice {
                user_id: self.user.id.clone(),
                device_id: self.device_id.clone(),
            }
        }
    }

    fn device_of(user: &User, device_id: &str) -> v0::MlsMemberDevice {
        v0::MlsMemberDevice {
            user_id: user.id.clone(),
            device_id: device_id.to_string(),
        }
    }

    struct Setup {
        harness: TestHarness,
        protected: ProtectedChannel,
        group_id: String,
        owner_account: Account,
        owner: Party,
        members: Vec<Party>,
    }

    impl Setup {
        fn db(&self) -> &Database {
            &self.harness.db
        }

        fn channel_id(&self) -> &str {
            self.protected.channel.id()
        }
    }

    /// A protected channel seating the owner and `count` members (each with
    /// a device bound to their session), and its generation-0 Text group,
    /// whose only member is the owner's device, the list signer
    async fn setup(count: usize) -> Setup {
        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let mut users = Vec::new();
        for _ in 0..count {
            let (_, session, user) = harness.new_user().await;
            users.push((user, session));
        }
        let seated: Vec<&User> = users.iter().map(|(user, _)| user).collect();
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &seated)
            .await;
        finish_setup(
            harness,
            owner_account,
            owner_session,
            owner,
            users,
            protected,
        )
        .await
    }

    /// As [`setup`], but the genesis list is a v2 list (design 4.1.1) with
    /// the `history:` line `history`, no authority, no boundary and
    /// `pre_history: kept`. Needs `formats_v2` on: protect takes a v2
    /// genesis only then (#218), and no v1 genesis while it is on
    async fn setup_v2(count: usize, history: SeatListHistory) -> Setup {
        let harness = TestHarness::new().await;
        let (owner_account, owner_session, owner) = harness.new_user().await;
        let mut users = Vec::new();
        for _ in 0..count {
            let (_, session, user) = harness.new_user().await;
            users.push((user, session));
        }
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        let entitlement = harness
            .grant_entitlement(&channel, FIXTURE_SLOT_CAP, None)
            .await;
        let owner_device = harness
            .new_e2ee_device(&owner, &owner_session.id, OWNER_DEVICE_SEED)
            .await;
        let mut seats = vec![owner.id.clone()];
        for (user, _) in &users {
            harness.join_server(&server, user).await;
            seats.push(user.id.clone());
        }
        seats.sort();

        let body = SeatListBody {
            channel_id: channel.id().to_string(),
            version: 1,
            device_cap: FIXTURE_DEVICE_CAP,
            issued_at: FIXTURE_ISSUED_AT,
            signer_user_id: owner.id.clone(),
            signer_device_id: owner_device.device_id.clone(),
            seats,
            v2: Some(SeatListV2Lines {
                authority_sha256: None,
                history,
                history_boundary: None,
                pre_history: SeatListPreHistory::Kept,
                group_salt: "cd".repeat(32),
            }),
        }
        .build()
        .expect("a canonical v2 seat list body");
        let seat_list = v0::DataSeatList {
            signature: owner_device.sign(&body),
            body,
            signer_device_id: owner_device.device_id.clone(),
            handover: None,
            authority: None,
        };
        harness
            .protect_with_db(
                &channel,
                &v0::DataProtectChannel {
                    seat_list: seat_list.clone(),
                    wipe_history: None,
                },
            )
            .await;
        let channel = harness
            .db
            .fetch_channel(channel.id())
            .await
            .expect("the protected channel");
        assert!(harness
            .db
            .fetch_seat_list(channel.id())
            .await
            .expect("seat list read")
            .expect("a seat list")
            .is_v2());

        let protected = ProtectedChannel {
            server,
            channel,
            entitlement,
            owner_device,
            seat_list,
        };
        finish_setup(
            harness,
            owner_account,
            owner_session,
            owner,
            users,
            protected,
        )
        .await
    }

    /// The common tail of [`setup`] and [`setup_v2`]: the generation-0 Text
    /// group and a device bound to each member's session
    async fn finish_setup(
        harness: TestHarness,
        owner_account: Account,
        owner_session: Session,
        owner: User,
        users: Vec<(User, Session)>,
        protected: ProtectedChannel,
    ) -> Setup {
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;

        let mut members = Vec::new();
        for (index, (user, session)) in users.into_iter().enumerate() {
            let device = harness
                .new_e2ee_device(&user, &session.id, MEMBER_DEVICE_SEED + index as u8)
                .await;
            members.push(Party {
                user,
                session,
                device_id: device.device_id,
            });
        }

        Setup {
            owner: Party {
                device_id: protected.owner_device.device_id.clone(),
                user: owner,
                session: owner_session,
            },
            harness,
            protected,
            group_id: group.id,
            owner_account,
            members,
        }
    }

    /// The route, called directly
    async fn submit(
        harness: &TestHarness,
        user: &User,
        session: &Session,
        group_id: &str,
        data: v0::DataSubmitMlsCommit,
    ) -> Submitted {
        let db = State::<Database>::get(harness.client.rocket()).expect("the managed `Database`");
        submit_commit(
            db,
            user.clone(),
            session.clone(),
            group_id.to_string(),
            Json(data),
        )
        .await
    }

    /// A Text commit framed as a client frames it (design §3.12.2): the MLS
    /// prefix for `group_id` at `epoch - 1`, the AD, then opaque bytes
    fn framed_commit(group_id: &str, epoch: i64, ad: &[u8]) -> String {
        let mut bytes = vec![0x00, 0x01, 0x00, 0x02, 0x20];
        for index in 0..32 {
            bytes.push(u8::from_str_radix(&group_id[index * 2..index * 2 + 2], 16).expect("hex"));
        }
        bytes.extend_from_slice(&((epoch - 1) as u64).to_be_bytes());
        bytes.push(0x03);
        if ad.len() < 0x40 {
            bytes.push(ad.len() as u8);
        } else {
            bytes.push(0x40 | (ad.len() >> 8) as u8);
            bytes.push((ad.len() & 0xff) as u8);
        }
        bytes.extend_from_slice(ad);
        bytes.extend_from_slice(b"opaque private message content");
        STANDARD_NO_PAD.encode(bytes)
    }

    /// The channel's newest stored seat list's commit AD
    async fn current_ad(harness: &TestHarness, channel_id: &str) -> Vec<u8> {
        harness
            .db
            .fetch_seat_list(channel_id)
            .await
            .expect("seat list read")
            .expect("a seat list")
            .commit_ad()
            .expect("commit ad")
    }

    fn request(
        device_id: &str,
        group_id: &str,
        epoch: i64,
        ad: &[u8],
        added: Vec<v0::MlsMemberDevice>,
        removed: Vec<v0::MlsMemberDevice>,
    ) -> v0::DataSubmitMlsCommit {
        v0::DataSubmitMlsCommit {
            device_id: device_id.to_string(),
            epoch,
            commit: framed_commit(group_id, epoch, ad),
            welcome: (!added.is_empty()).then(|| STANDARD_NO_PAD.encode(b"opaque welcome")),
            added,
            removed,
        }
    }

    /// `committer`'s commit for the group's next epoch with the current AD
    async fn commit_next(
        setup: &Setup,
        committer: &Party,
        added: Vec<v0::MlsMemberDevice>,
        removed: Vec<v0::MlsMemberDevice>,
    ) -> Submitted {
        let group = setup
            .db()
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        submit(
            &setup.harness,
            &committer.user,
            &committer.session,
            &setup.group_id,
            request(
                &committer.device_id,
                &setup.group_id,
                group.current_epoch + 1,
                &ad,
                added,
                removed,
            ),
        )
        .await
    }

    #[track_caller]
    fn assert_won(result: Submitted, case: &str) {
        match result {
            Ok(Arbitrated {
                conflict: false,
                body,
            }) => assert!(
                matches!(body.into_inner(), v0::ResponseSubmitMlsCommit::Won),
                "{}",
                case
            ),
            Ok(Arbitrated { body, .. }) => panic!("{}: lost {:?}", case, body.into_inner()),
            Err(error) => panic!("{}: refused {:?}", case, error),
        }
    }

    #[track_caller]
    fn assert_lost(result: Submitted, case: &str) -> v0::MlsCommitInfo {
        match result {
            Ok(Arbitrated {
                conflict: true,
                body,
            }) => match body.into_inner() {
                v0::ResponseSubmitMlsCommit::Lost { winning } => winning,
                other => panic!("{}: a 409 without a winner {:?}", case, other),
            },
            Ok(Arbitrated { body, .. }) => panic!("{}: won {:?}", case, body.into_inner()),
            Err(error) => panic!("{}: refused {:?}", case, error),
        }
    }

    #[track_caller]
    fn refusal(result: Submitted, case: &str) -> Error {
        match result {
            Err(error) => error,
            Ok(Arbitrated { conflict, body }) => panic!(
                "{}: served (409: {}) {:?}",
                case,
                conflict,
                body.into_inner()
            ),
        }
    }

    /// A refusal the delta route raised itself, not the commit transaction
    /// in the database crate
    #[track_caller]
    fn assert_route_refusal(error: &Error, case: &str) {
        assert!(
            error.location.contains("delta/src/routes/mls/"),
            "{}: raised at {}: {:?}",
            case,
            error.location,
            error
        );
    }

    #[track_caller]
    fn assert_failed_validation(error: &Error, case: &str) {
        assert!(
            matches!(error.error_type, ErrorType::FailedValidation { .. }),
            "{}: {:?}",
            case,
            error
        );
    }

    #[track_caller]
    fn assert_not_seated(error: &Error, case: &str) {
        assert!(
            matches!(error.error_type, ErrorType::NotSeated),
            "{}: {:?}",
            case,
            error
        );
    }

    #[track_caller]
    fn assert_resecuring(error: &Error, reason: &str, case: &str) {
        match &error.error_type {
            ErrorType::ProtectedChannelResecuring { reason: actual } => {
                assert_eq!(actual, reason, "{}", case)
            }
            _ => panic!(
                "{}: expected ProtectedChannelResecuring {{ {} }}, got {:?}",
                case, reason, error
            ),
        }
    }

    #[track_caller]
    fn assert_disabled(error: &Error, feature: &str, case: &str) {
        match &error.error_type {
            ErrorType::FeatureDisabled { feature: actual } => {
                assert_eq!(actual, feature, "{}", case)
            }
            _ => panic!(
                "{}: expected FeatureDisabled {{ {} }}, got {:?}",
                case, feature, error
            ),
        }
    }

    /// The envelopes queued for a device, oldest first
    async fn envelopes_of(
        harness: &TestHarness,
        user_id: &str,
        device_id: &str,
    ) -> Vec<E2EEEnvelope> {
        harness
            .db
            .fetch_e2ee_envelopes(user_id, device_id, 100)
            .await
            .expect("envelopes")
    }

    fn member_device(user_id: &str, device_id: &str) -> MlsMemberDevice {
        MlsMemberDevice {
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
        }
    }

    /// Overwrite the group's `seat_list_ad_sha256`. The route meets this
    /// state only in a race (a seat PUT between its seat-list read and the
    /// commit transaction); written directly, the race is deterministic.
    async fn set_group_ad_hash(db: &Database, group_id: &str, hash: &str) {
        match db {
            Database::Reference(reference) => {
                reference
                    .mls_groups
                    .lock()
                    .await
                    .get_mut(group_id)
                    .expect("the group")
                    .seat_list_ad_sha256 = Some(hash.to_string());
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};
                let result = mongo
                    .col::<Document>("mls_groups")
                    .update_one(
                        doc! { "_id": group_id },
                        doc! { "$set": { "seat_list_ad_sha256": hash } },
                    )
                    .await
                    .expect("write the group hash");
                assert_eq!(result.matched_count, 1);
            }
        }
    }

    /// Take ViewChannel from `user` alone (a role of theirs is denied it on
    /// the channel); the owner and every other member still view it
    async fn deny_view(setup: &Setup, user: &User) {
        let db = setup.db();
        let role = setup
            .harness
            .new_role(&setup.protected.server, 10, None)
            .await;
        db.update_member(
            &MemberCompositeKey {
                server: setup.protected.server.id.clone(),
                user: user.id.clone(),
            },
            &PartialMember {
                roles: Some(vec![role.id.clone()]),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("assign the role");
        let mut channel = db
            .fetch_channel(setup.channel_id())
            .await
            .expect("the channel");
        channel
            .update(
                db,
                PartialChannel {
                    role_permissions: Some(HashMap::from([(
                        role.id.clone(),
                        OverrideField {
                            a: 0,
                            d: ChannelPermission::ViewChannel as i64,
                        },
                    )])),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny view to the role");
        let channel = db
            .fetch_channel(setup.channel_id())
            .await
            .expect("the channel");
        assert!(require_channel_access(db, user, &channel).await.is_err());
        assert!(require_channel_access(db, &setup.owner.user, &channel)
            .await
            .is_ok());
    }

    /// Set the channel's entitlement state, or delete the entitlement
    /// (`None`). S1 has no primitive for either (states other than Active
    /// are S5), so the row is written directly.
    async fn set_entitlement(
        db: &Database,
        channel_id: &str,
        state: Option<ChannelEntitlementState>,
    ) {
        let expected = state.clone();
        match db {
            Database::Reference(reference) => {
                let mut entitlements = reference.channel_entitlements.lock().await;
                match state {
                    Some(state) => {
                        let mut found = 0;
                        for entitlement in entitlements
                            .values_mut()
                            .filter(|entitlement| entitlement.channel_id == channel_id)
                        {
                            entitlement.state = state.clone();
                            found += 1;
                        }
                        assert_eq!(found, 1);
                    }
                    None => {
                        entitlements.retain(|_, entitlement| entitlement.channel_id != channel_id)
                    }
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, to_bson, Document};
                let collection = mongo.col::<Document>("channel_entitlements");
                match state {
                    Some(state) => {
                        let result = collection
                            .update_one(
                                doc! { "channel_id": channel_id },
                                doc! { "$set": { "state": to_bson(&state).expect("bson") } },
                            )
                            .await
                            .expect("write the entitlement state");
                        assert_eq!(result.matched_count, 1);
                    }
                    None => {
                        let result = collection
                            .delete_one(doc! { "channel_id": channel_id })
                            .await
                            .expect("delete the entitlement");
                        assert_eq!(result.deleted_count, 1);
                    }
                }
            }
        }
        let stored = db
            .fetch_channel_entitlement(channel_id)
            .await
            .expect("entitlement read");
        assert_eq!(stored.map(|entitlement| entitlement.state), expected);
    }

    // ---------------------------------------------------------------------
    // The oracle (decision 1 (W2), design §6.1 invariant)
    // ---------------------------------------------------------------------

    /// For every caller class (a seated member who cannot view the channel,
    /// a bot, a member whose session is bound to none of its devices) and
    /// for a valid and a malformed request, a Text group whose channel is
    /// hidden and one whose channel was deleted answer EXACTLY as an unknown
    /// group id: the same serialized error body (it carries no `location`).
    /// The owner commits epoch 1 first, so a caller who reached the
    /// existing-row check would get `Lost` instead.
    async fn hidden_and_deleted_text_groups_answer_as_unknown() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, bot_session, mut bot) = harness.new_user().await;
        let (_, unbound_session, unbound) = harness.new_user().await;

        // Every caller is seated: only ViewChannel keeps them out
        let hidden = harness
            .new_protected_channel(&owner, &owner_session, &[&member, &bot, &unbound])
            .await;
        bot.bot = Some(BotInformation {
            owner: owner.id.clone(),
        });
        let member_device = harness
            .new_e2ee_device(&member, &member_session.id, 0x41)
            .await;
        let unbound_device = harness
            .new_e2ee_device(&unbound, &Ulid::new().to_string(), 0x42)
            .await;
        let mut hidden_channel = hidden.channel.clone();
        hidden_channel
            .update(
                db,
                PartialChannel {
                    default_permissions: Some(OverrideField {
                        a: 0,
                        d: ChannelPermission::ViewChannel as i64,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("deny view");
        let hidden_group = harness
            .new_text_group(&hidden.channel, &hidden.owner_device, 0, None)
            .await;
        let hidden_ad = current_ad(&harness, hidden.channel.id()).await;

        let (_, other_session, other_owner) = harness.new_user().await;
        let deleted = harness
            .new_protected_channel(&other_owner, &other_session, &[])
            .await;
        let deleted_group = harness
            .new_text_group(&deleted.channel, &deleted.owner_device, 0, None)
            .await;
        let deleted_ad = current_ad(&harness, deleted.channel.id()).await;
        db.delete_channel(&deleted.channel)
            .await
            .expect("delete the channel");
        assert!(db.fetch_channel(deleted.channel.id()).await.is_err());

        let unknown_group_id = format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0);
        let media = revolt_database::voice::media_e2ee_enabled().await;
        let e2ee = revolt_config::config().await.features.e2ee_enabled;

        // Both groups are stored Text groups, so the oracle compares a real
        // Text path with the unknown path
        for group_id in [&hidden_group.id, &deleted_group.id] {
            assert!(matches!(
                dispatch_group(db, group_id).await,
                Ok(GroupDispatch::Text(_))
            ));
        }
        let hidden_channel = db
            .fetch_channel(hidden.channel.id())
            .await
            .expect("the hidden channel");
        assert!(require_channel_access(db, &owner, &hidden_channel)
            .await
            .is_ok());

        // The owner (seated, a viewer, bound) is served
        let served = submit(
            &harness,
            &owner,
            &owner_session,
            &hidden_group.id,
            request(
                &hidden.owner_device.device_id,
                &hidden_group.id,
                1,
                &hidden_ad,
                vec![],
                vec![],
            ),
        )
        .await;
        if e2ee {
            assert_won(served, "the owner");
        } else {
            assert_disabled(&refusal(served, "the owner"), "e2ee", "the owner");
        }

        let callers = [
            (
                "member",
                &member,
                &member_session,
                member_device.device_id.clone(),
            ),
            ("bot", &bot, &bot_session, "ab".repeat(16)),
            (
                "unbound",
                &unbound,
                &unbound_session,
                unbound_device.device_id.clone(),
            ),
        ];
        for (class, user, session, device_id) in &callers {
            assert!(
                require_channel_access(db, user, &hidden_channel)
                    .await
                    .is_err(),
                "{} views the hidden channel",
                class
            );

            for malformed in [false, true] {
                let case = format!("{class}, malformed {malformed}");
                let body = |group_id: &str, ad: &[u8]| {
                    let mut data = request(device_id, group_id, 1, ad, vec![], vec![]);
                    if malformed {
                        data.device_id = "not a device".to_string();
                        data.epoch = 0;
                    }
                    data
                };

                let unknown = serde_json::to_string(&refusal(
                    submit(
                        &harness,
                        user,
                        session,
                        &unknown_group_id,
                        body(&unknown_group_id, &hidden_ad),
                    )
                    .await,
                    &format!("unknown, {case}"),
                ))
                .expect("an error body");

                // Each class gets its own answer, so the classes are real
                let value: serde_json::Value = serde_json::from_str(&unknown).expect("JSON");
                let expected = match (media, *class) {
                    (false, _) => "FeatureDisabled",
                    (true, "bot") => "IsBot",
                    (true, "unbound") => "NotAuthenticated",
                    (true, _) => "NotFound",
                };
                assert_eq!(value["type"], expected, "{case}: {unknown}");

                for (target, group_id, ad) in [
                    ("hidden", &hidden_group.id, &hidden_ad),
                    ("deleted", &deleted_group.id, &deleted_ad),
                ] {
                    let answer = serde_json::to_string(&refusal(
                        submit(&harness, user, session, group_id, body(group_id, ad)).await,
                        &format!("{target}, {case}"),
                    ))
                    .expect("an error body");
                    assert_eq!(answer, unknown, "{target}, {case}");
                }
            }
        }
    }

    #[test]
    fn hidden_and_deleted_text_groups_answer_as_unknown_with_every_flag_on() {
        crate::util::test::rt().block_on(hidden_and_deleted_text_groups_answer_as_unknown())
    }

    #[test]
    fn hidden_and_deleted_text_groups_answer_as_unknown_with_e2ee_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
            })
            .await;
            hidden_and_deleted_text_groups_answer_as_unknown().await
        })
    }

    #[test]
    fn hidden_and_deleted_text_groups_answer_as_unknown_with_growth_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            hidden_and_deleted_text_groups_answer_as_unknown().await
        })
    }

    #[test]
    fn hidden_and_deleted_text_groups_answer_as_unknown_with_media_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.media_e2ee_enabled = false;
            })
            .await;
            hidden_and_deleted_text_groups_answer_as_unknown().await
        })
    }

    #[test]
    fn hidden_and_deleted_text_groups_answer_as_unknown_with_growth_and_media_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
                settings.features.media_e2ee_enabled = false;
            })
            .await;
            hidden_and_deleted_text_groups_answer_as_unknown().await
        })
    }

    // ---------------------------------------------------------------------
    // Access, the existing row, the AD binding
    // ---------------------------------------------------------------------

    /// §11, W0-fix7/8: an Add that won is resubmitted with the growth flag
    /// OFF. The resubmit gets its own row back (`Lost { winning: self }`),
    /// before the growth gate and the AD check, and still does after the
    /// seat list moved on (its AD is then stale).
    #[test]
    fn an_identical_resubmit_with_growth_off_gets_its_own_row() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            an_identical_resubmit_with_growth_off_gets_its_own_row_case().await
        })
    }

    async fn an_identical_resubmit_with_growth_off_gets_its_own_row_case() {
        let setup = setup(1).await;
        let db = setup.db();
        let member = &setup.members[0];
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let add = || {
            request(
                &setup.owner.device_id,
                &setup.group_id,
                1,
                &ad,
                vec![member.device()],
                vec![],
            )
        };

        // The Add won while growth was on: stored through the commit
        // transaction, which reads no flag
        let won = add();
        let stored = db
            .fetch_seat_list(setup.channel_id())
            .await
            .expect("seat list read")
            .expect("a seat list");
        let outcome = db
            .insert_mls_text_commit(
                &MlsCommit {
                    id: MlsCommit::composite_id(&setup.group_id, 1),
                    group_id: setup.group_id.clone(),
                    epoch: 1,
                    committer: member_device(&setup.owner.user.id, &setup.owner.device_id),
                    commit: won.commit.clone(),
                    size: (won.commit.len() * 3 / 4) as i64,
                    added: vec![member_device(&member.user.id, &member.device_id)],
                    removed: vec![],
                    created_at: Timestamp::now_utc(),
                    rejoin_intents: vec![],
                    removed_reasons: vec![],
                    welcome: None,
                    history_visible: None,
                    added_protocols: vec![],
                },
                &stored.commit_ad_sha256().expect("hash"),
                FIXTURE_DEVICE_CAP,
            )
            .await
            .expect("the Add");
        assert!(matches!(outcome, MlsCommitOutcome::Won));

        let assert_own_row = |winning: v0::MlsCommitInfo, case: &str| {
            assert_eq!(winning.epoch, 1, "{case}");
            assert_eq!(winning.committer.user_id, setup.owner.user.id, "{case}");
            assert_eq!(winning.committer.device_id, setup.owner.device_id, "{case}");
            assert_eq!(winning.commit, won.commit, "{case}");
            assert_eq!(winning.added.len(), 1, "{case}");
        };

        let resubmit = submit(
            &setup.harness,
            &setup.owner.user,
            &setup.owner.session,
            &setup.group_id,
            add(),
        )
        .await;
        assert_own_row(
            assert_lost(resubmit, "identical resubmit"),
            "identical resubmit",
        );

        // The seat list moves on; the resubmit's AD is stale now
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[&setup.owner.user.id, &member.user.id],
                ),
            )
            .await;
        assert_ne!(current_ad(&setup.harness, setup.channel_id()).await, ad);
        let resubmit = submit(
            &setup.harness,
            &setup.owner.user,
            &setup.owner.session,
            &setup.group_id,
            add(),
        )
        .await;
        assert_own_row(
            assert_lost(resubmit, "resubmit after the seat list moved"),
            "resubmit after the seat list moved",
        );

        // Non-vacuity: growth is really off for a NEW Add, while an Update
        // goes through
        let second = setup
            .harness
            .new_e2ee_device(&member.user, &Ulid::new().to_string(), 0x60)
            .await;
        let error = refusal(
            commit_next(
                &setup,
                &setup.owner,
                vec![device_of(&member.user, &second.device_id)],
                vec![],
            )
            .await,
            "a new Add",
        );
        assert_disabled(&error, "protected_channels", "a new Add");
        assert_won(
            commit_next(&setup, &setup.owner, vec![], vec![]).await,
            "an Update with growth off",
        );
    }

    /// Store a Call-shaped row at `{group}:{epoch}` through the typed
    /// Call-plane write, as the non-transactional Call insert can leave one
    /// at a Text group's id after a squat eviction (R22): it carries no Text
    /// marker
    async fn insert_stray(db: &Database, row: &MlsCommit) {
        match db {
            Database::Reference(reference) => {
                reference
                    .mls_commits
                    .lock()
                    .await
                    .insert(row.id.clone(), row.clone());
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<MlsCommit>("mls_commits")
                    .insert_one(row)
                    .await
                    .expect("the stray row");
            }
        }
    }

    /// The Text group's commits as the commit fetch route serves them to
    /// the owner: `(epoch, ciphertext)`
    async fn served_commits(setup: &Setup) -> Vec<(i64, String)> {
        super::super::commits_fetch::fetch_commits(
            State::from(setup.db()),
            setup.owner.user.clone(),
            setup.owner.session.clone(),
            setup.group_id.clone(),
            0,
        )
        .await
        .expect("the owner is served")
        .into_inner()
        .commits
        .into_iter()
        .map(|commit| (commit.epoch, commit.commit))
        .collect()
    }

    /// R22 (W2 audit A1) through the routes: a Call-shaped row at the Text
    /// group's id never answers the existing-row check (the first Text
    /// commit wins, no 409 carrying the stray) and the commit fetch never
    /// serves it, at epoch 1 and at a later epoch; an identical resubmit
    /// still gets its own row (N3)
    #[test]
    fn a_call_shaped_stray_never_wins_or_is_served() {
        crate::util::test::rt().block_on(a_call_shaped_stray_never_wins_or_is_served_case())
    }

    async fn a_call_shaped_stray_never_wins_or_is_served_case() {
        let setup = setup(1).await;
        let db = setup.db();
        let squatter = &setup.members[0];
        let stray = |epoch: i64| MlsCommit {
            id: MlsCommit::composite_id(&setup.group_id, epoch),
            group_id: setup.group_id.clone(),
            epoch,
            committer: member_device(&squatter.user.id, &squatter.device_id),
            commit: STANDARD_NO_PAD.encode(b"stray"),
            size: 5,
            added: vec![],
            removed: vec![],
            created_at: Timestamp::now_utc(),
            rejoin_intents: vec![],
            removed_reasons: vec![],
            welcome: None,
            history_visible: None,
            added_protocols: vec![],
        };
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let at = |epoch: i64| {
            request(
                &setup.owner.device_id,
                &setup.group_id,
                epoch,
                &ad,
                vec![],
                vec![],
            )
        };
        let owner = &setup.owner;

        insert_stray(db, &stray(1)).await;
        assert_won(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                at(1),
            )
            .await,
            "the first Text commit over a stray",
        );
        assert_eq!(served_commits(&setup).await, vec![(1, at(1).commit)]);
        let winning = assert_lost(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                at(1),
            )
            .await,
            "an identical resubmit",
        );
        assert_eq!(winning.commit, at(1).commit);
        assert_eq!(winning.committer.user_id, owner.user.id);

        insert_stray(db, &stray(2)).await;
        assert_eq!(
            served_commits(&setup).await,
            vec![(1, at(1).commit)],
            "a stray is never served"
        );
        assert_won(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                at(2),
            )
            .await,
            "a later Text commit over a stray",
        );
        assert_eq!(
            served_commits(&setup).await,
            vec![(1, at(1).commit), (2, at(2).commit)]
        );
    }

    /// W0-fix8: every caller who fails an access check gets that refusal and
    /// never the `Lost { winning }` body of the existing row; a seated
    /// viewer with a bound device gets the row
    #[test]
    fn access_runs_before_the_existing_row() {
        crate::util::test::rt().block_on(access_runs_before_the_existing_row_case())
    }

    async fn access_runs_before_the_existing_row_case() {
        let setup = setup(5).await;
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let owner_commit = request(
            &setup.owner.device_id,
            &setup.group_id,
            1,
            &ad,
            vec![],
            vec![],
        );
        let winning_commit = owner_commit.commit.clone();
        assert_won(
            submit(
                &setup.harness,
                &setup.owner.user,
                &setup.owner.session,
                &setup.group_id,
                owner_commit,
            )
            .await,
            "the owner's epoch 1",
        );
        let at_epoch_one =
            |device_id: &str| request(device_id, &setup.group_id, 1, &ad, vec![], vec![]);

        // A seated viewer with a bound device is authorized: it gets the row
        let viewer = &setup.members[0];
        let winning = assert_lost(
            submit(
                &setup.harness,
                &viewer.user,
                &viewer.session,
                &setup.group_id,
                at_epoch_one(&viewer.device_id),
            )
            .await,
            "a seated viewer",
        );
        assert_eq!(winning.commit, winning_commit);

        // A bot
        let mut bot = setup.members[1].user.clone();
        bot.bot = Some(BotInformation {
            owner: setup.owner.user.id.clone(),
        });
        let error = refusal(
            submit(
                &setup.harness,
                &bot,
                &setup.members[1].session,
                &setup.group_id,
                at_epoch_one(&setup.members[1].device_id),
            )
            .await,
            "a bot",
        );
        assert!(matches!(error.error_type, ErrorType::IsBot), "{:?}", error);

        // A session bound to none of the caller's devices
        let unbound = &setup.members[2];
        let (_, other_session) = setup
            .harness
            .account_from_user(unbound.user.id.clone())
            .await;
        let error = refusal(
            submit(
                &setup.harness,
                &unbound.user,
                &other_session,
                &setup.group_id,
                at_epoch_one(&unbound.device_id),
            )
            .await,
            "an unbound session",
        );
        assert!(
            matches!(error.error_type, ErrorType::NotAuthenticated),
            "{:?}",
            error
        );

        // A session bound to one device, committing for another of the
        // caller's devices
        let switching = &setup.members[3];
        let other_device = setup
            .harness
            .new_e2ee_device(&switching.user, &Ulid::new().to_string(), 0x61)
            .await;
        let error = refusal(
            submit(
                &setup.harness,
                &switching.user,
                &switching.session,
                &setup.group_id,
                at_epoch_one(&other_device.device_id),
            )
            .await,
            "another device's commit",
        );
        assert!(
            matches!(error.error_type, ErrorType::NotAuthenticated),
            "{:?}",
            error
        );

        // A seated member who cannot view the channel answers as an unknown
        // group would
        let hidden = &setup.members[4];
        deny_view(&setup, &hidden.user).await;
        let error = refusal(
            submit(
                &setup.harness,
                &hidden.user,
                &hidden.session,
                &setup.group_id,
                at_epoch_one(&hidden.device_id),
            )
            .await,
            "a seated non-viewer",
        );
        assert!(
            matches!(error.error_type, ErrorType::NotFound),
            "{:?}",
            error
        );

        // A viewer who is not seated
        let (_, session, outsider) = setup.harness.new_user().await;
        setup
            .harness
            .join_server(&setup.protected.server, &outsider)
            .await;
        let outsider_device = setup
            .harness
            .new_e2ee_device(&outsider, &session.id, 0x62)
            .await;
        let error = refusal(
            submit(
                &setup.harness,
                &outsider,
                &session,
                &setup.group_id,
                at_epoch_one(&outsider_device.device_id),
            )
            .await,
            "an unseated viewer",
        );
        assert_not_seated(&error, "an unseated viewer");
    }

    /// Decision 2 (W2): a commit whose AD embeds an older list than the
    /// newest stored one is refused by the route's byte compare; the newest
    /// list's AD goes through. A prefix that does not frame this epoch is
    /// `FailedValidation`.
    #[test]
    fn a_stale_seat_list_is_refused() {
        crate::util::test::rt().block_on(a_stale_seat_list_is_refused_case())
    }

    async fn a_stale_seat_list_is_refused_case() {
        let setup = setup(1).await;
        let member = &setup.members[0];
        let old_ad = current_ad(&setup.harness, setup.channel_id()).await;
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[&setup.owner.user.id, &member.user.id],
                ),
            )
            .await;
        let new_ad = current_ad(&setup.harness, setup.channel_id()).await;
        assert_ne!(old_ad, new_ad);

        let error = refusal(
            submit(
                &setup.harness,
                &setup.owner.user,
                &setup.owner.session,
                &setup.group_id,
                request(
                    &setup.owner.device_id,
                    &setup.group_id,
                    1,
                    &old_ad,
                    vec![],
                    vec![],
                ),
            )
            .await,
            "the old list",
        );
        assert_resecuring(&error, "stale_seat_list", "the old list");
        assert_route_refusal(&error, "the old list");

        let mut misframed = request(
            &setup.owner.device_id,
            &setup.group_id,
            1,
            &new_ad,
            vec![],
            vec![],
        );
        misframed.commit = framed_commit(&setup.group_id, 2, &new_ad);
        let error = refusal(
            submit(
                &setup.harness,
                &setup.owner.user,
                &setup.owner.session,
                &setup.group_id,
                misframed,
            )
            .await,
            "framed for another epoch",
        );
        assert_failed_validation(&error, "framed for another epoch");
        assert_route_refusal(&error, "framed for another epoch");

        assert_won(
            submit(
                &setup.harness,
                &setup.owner.user,
                &setup.owner.session,
                &setup.group_id,
                request(
                    &setup.owner.device_id,
                    &setup.group_id,
                    1,
                    &new_ad,
                    vec![],
                    vec![],
                ),
            )
            .await,
            "the newest list",
        );
    }

    /// Decision 2 (W2): the hash the transaction filters on is that of the
    /// seat-list ROW the route compared, never the group's own
    /// `seat_list_ad_sha256`. Here the group already names a newer list (a
    /// seat PUT that landed after the route read the row): the commit
    /// embedding the compared, older list must be refused by the
    /// transaction. Passing the group's hash would accept it.
    #[test]
    fn the_transaction_filters_on_the_compared_rows_hash() {
        crate::util::test::rt().block_on(the_transaction_filters_on_the_compared_rows_hash_case())
    }

    async fn the_transaction_filters_on_the_compared_rows_hash_case() {
        let setup = setup(0).await;
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let next = setup.protected.owner_device.seat_list(
            setup.channel_id(),
            2,
            FIXTURE_DEVICE_CAP,
            &[&setup.owner.user.id],
        );
        let next_hash = SeatList {
            id: setup.channel_id().to_string(),
            version: 2,
            body: next.body,
            signer_user_id: setup.owner.user.id.clone(),
            signer_device_id: setup.owner.device_id.clone(),
            signature: next.signature,
            handovers: vec![],
            updated_at: Timestamp::now_utc(),
            authority: None,
            handover_floor: 0,
        }
        .commit_ad_sha256()
        .expect("hash");
        set_group_ad_hash(setup.db(), &setup.group_id, &next_hash).await;

        let error = refusal(
            submit(
                &setup.harness,
                &setup.owner.user,
                &setup.owner.session,
                &setup.group_id,
                request(
                    &setup.owner.device_id,
                    &setup.group_id,
                    1,
                    &ad,
                    vec![],
                    vec![],
                ),
            )
            .await,
            "the compared list after a racing PUT",
        );
        assert_resecuring(&error, "stale_seat_list", "the racing PUT");
        // The route's byte compare passed (the AD IS the stored row's); the
        // transaction refused
        assert!(
            error.location.contains("database"),
            "raised at {}",
            error.location
        );
    }

    // ---------------------------------------------------------------------
    // Add targets (decision 7 (W2))
    // ---------------------------------------------------------------------

    /// A friend of the committer who is not a member and not seated: the
    /// Call path's friend/DM eligibility does not apply to Text
    #[test]
    fn a_friend_only_add_target_is_not_seated() {
        crate::util::test::rt().block_on(a_friend_only_add_target_is_not_seated_case())
    }

    async fn a_friend_only_add_target_is_not_seated_case() {
        let setup = setup(1).await;
        let db = setup.db();
        let (_, session, friend) = setup.harness.new_user().await;
        let device = setup
            .harness
            .new_e2ee_device(&friend, &session.id, 0x63)
            .await;
        for (user, other) in [(&setup.owner.user, &friend), (&friend, &setup.owner.user)] {
            db.set_relationship(&user.id, &other.id, &RelationshipStatus::Friend, None)
                .await
                .expect("friends");
        }

        let error = refusal(
            commit_next(
                &setup,
                &setup.owner,
                vec![device_of(&friend, &device.device_id)],
                vec![],
            )
            .await,
            "a friend",
        );
        assert_not_seated(&error, "a friend");
        assert_route_refusal(&error, "a friend");

        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[0].device()],
                vec![],
            )
            .await,
            "a seated member",
        );
    }

    /// A server member who can view the channel but holds no seat
    #[test]
    fn an_unseated_add_target_is_not_seated() {
        crate::util::test::rt().block_on(an_unseated_add_target_is_not_seated_case())
    }

    async fn an_unseated_add_target_is_not_seated_case() {
        let setup = setup(1).await;
        let (_, session, viewer) = setup.harness.new_user().await;
        setup
            .harness
            .join_server(&setup.protected.server, &viewer)
            .await;
        let device = setup
            .harness
            .new_e2ee_device(&viewer, &session.id, 0x63)
            .await;
        let channel = setup
            .db()
            .fetch_channel(setup.channel_id())
            .await
            .expect("the channel");
        assert!(require_channel_access(setup.db(), &viewer, &channel)
            .await
            .is_ok());

        let error = refusal(
            commit_next(
                &setup,
                &setup.owner,
                vec![device_of(&viewer, &device.device_id)],
                vec![],
            )
            .await,
            "an unseated viewer",
        );
        assert_not_seated(&error, "an unseated viewer");
        assert_route_refusal(&error, "an unseated viewer");

        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[0].device()],
                vec![],
            )
            .await,
            "a seated member",
        );
    }

    /// A seated member flagged `privileged` (staff)
    #[test]
    fn a_privileged_add_target_is_not_seated() {
        crate::util::test::rt().block_on(a_privileged_add_target_is_not_seated_case())
    }

    async fn a_privileged_add_target_is_not_seated_case() {
        let setup = setup(2).await;
        let staff = &setup.members[0];
        setup
            .db()
            .update_user(
                &staff.user.id,
                &PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("make staff");

        let error = refusal(
            commit_next(&setup, &setup.owner, vec![staff.device()], vec![]).await,
            "staff",
        );
        assert_not_seated(&error, "staff");
        assert_route_refusal(&error, "staff");

        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[1].device()],
                vec![],
            )
            .await,
            "a seated member",
        );
    }

    /// Staff owner (S1 amendment 2026-11): the privileged owner's second
    /// device is Added in a server it created, and is `NotSeated` while the
    /// creator flag is cleared (an owner change). Controls: the old
    /// `privileged` rule (the creator Add is refused); the flag read as
    /// `!= Some(false)` (the cleared Add wins).
    #[test]
    fn a_privileged_owners_device_is_added_only_in_a_server_it_created() {
        crate::util::test::rt()
            .block_on(a_privileged_owners_device_is_added_only_in_a_server_it_created_case())
    }

    async fn a_privileged_owners_device_is_added_only_in_a_server_it_created_case() {
        let setup = setup(0).await;
        let db = setup.db();
        let server_id = setup.protected.server.id.clone();
        assert_eq!(
            db.fetch_server(&server_id)
                .await
                .expect("the server")
                .owner_is_creator,
            Some(true),
            "harness servers come from Server::create"
        );
        db.update_user(
            &setup.owner.user.id,
            &PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("make the owner staff");

        let second_session = setup
            .owner_account
            .create_session(db, String::new())
            .await
            .expect("a second session");
        let second = setup
            .harness
            .new_e2ee_device(&setup.owner.user, &second_session.id, 0x50)
            .await;
        let second = device_of(&setup.owner.user, &second.device_id);

        async fn set_flag(db: &Database, server_id: &str, flag: bool) {
            db.update_server(
                server_id,
                &revolt_database::PartialServer {
                    owner_is_creator: Some(flag),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the creator flag");
        }
        set_flag(db, &server_id, false).await;
        let error = refusal(
            commit_next(&setup, &setup.owner, vec![second.clone()], vec![]).await,
            "staff owner, flag cleared",
        );
        assert_not_seated(&error, "staff owner, flag cleared");
        assert_route_refusal(&error, "staff owner, flag cleared");

        // No route sets it back; the test does, to show the creator case
        set_flag(db, &server_id, true).await;
        assert_won(
            commit_next(&setup, &setup.owner, vec![second], vec![]).await,
            "a staff creator owner's second device",
        );
    }

    /// A seated member that is a bot
    #[test]
    fn a_bot_add_target_is_not_seated() {
        crate::util::test::rt().block_on(a_bot_add_target_is_not_seated_case())
    }

    async fn a_bot_add_target_is_not_seated_case() {
        let setup = setup(2).await;
        let bot = &setup.members[0];
        setup
            .db()
            .update_user(
                &bot.user.id,
                &PartialUser {
                    bot: Some(BotInformation {
                        owner: setup.owner.user.id.clone(),
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("make a bot");

        let error = refusal(
            commit_next(&setup, &setup.owner, vec![bot.device()], vec![]).await,
            "a bot",
        );
        assert_not_seated(&error, "a bot");
        assert_route_refusal(&error, "a bot");

        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[1].device()],
                vec![],
            )
            .await,
            "a seated member",
        );
    }

    /// A seated user whose membership is gone while the seat stayed (a
    /// failed second release, decision 11)
    #[test]
    fn a_non_member_add_target_is_not_seated() {
        crate::util::test::rt().block_on(a_non_member_add_target_is_not_seated_case())
    }

    async fn a_non_member_add_target_is_not_seated_case() {
        let setup = setup(2).await;
        let db = setup.db();
        let gone = &setup.members[0];
        db.soft_delete_member(&MemberCompositeKey {
            server: setup.protected.server.id.clone(),
            user: gone.user.id.clone(),
        })
        .await
        .expect("drop the membership");
        assert!(db
            .fetch_channel_seats_for_user(&gone.user.id)
            .await
            .expect("seats")
            .iter()
            .any(|seat| seat.channel_id == setup.channel_id() && seat.is_active()));

        let error = refusal(
            commit_next(&setup, &setup.owner, vec![gone.device()], vec![]).await,
            "a non-member",
        );
        assert_not_seated(&error, "a non-member");
        assert_route_refusal(&error, "a non-member");

        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[1].device()],
                vec![],
            )
            .await,
            "a seated member",
        );
    }

    /// A seated member who cannot view the channel
    #[test]
    fn an_add_target_without_view_is_not_seated() {
        crate::util::test::rt().block_on(an_add_target_without_view_is_not_seated_case())
    }

    async fn an_add_target_without_view_is_not_seated_case() {
        let setup = setup(2).await;
        let hidden = &setup.members[0];
        deny_view(&setup, &hidden.user).await;

        let error = refusal(
            commit_next(&setup, &setup.owner, vec![hidden.device()], vec![]).await,
            "a non-viewer",
        );
        assert_not_seated(&error, "a non-viewer");
        assert_route_refusal(&error, "a non-viewer");

        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[1].device()],
                vec![],
            )
            .await,
            "a seated member",
        );
    }

    /// An added device with no E2EE identity is `FailedValidation`
    #[test]
    fn an_unregistered_add_target_fails_validation() {
        crate::util::test::rt().block_on(an_unregistered_add_target_fails_validation_case())
    }

    async fn an_unregistered_add_target_fails_validation_case() {
        let setup = setup(1).await;
        let member = &setup.members[0];

        let error = refusal(
            commit_next(
                &setup,
                &setup.owner,
                vec![device_of(&member.user, &"cd".repeat(16))],
                vec![],
            )
            .await,
            "an unregistered device",
        );
        assert_failed_validation(&error, "an unregistered device");
        assert_route_refusal(&error, "an unregistered device");

        assert_won(
            commit_next(&setup, &setup.owner, vec![member.device()], vec![]).await,
            "the registered device",
        );
    }

    /// The enforced cap is `min(signed, effective entitlement cap)`: with the
    /// signed list unlimited (0) and the entitlement on the configured
    /// default (5), a user's sixth device is `DeviceCapReached { max: 5 }`
    #[test]
    fn the_sixth_device_is_refused_at_the_default_cap() {
        crate::util::test::rt().block_on(the_sixth_device_is_refused_at_the_default_cap_case())
    }

    async fn the_sixth_device_is_refused_at_the_default_cap_case() {
        let setup = setup(1).await;
        let member = &setup.members[0];
        assert_eq!(setup.protected.entitlement.device_cap, None);
        assert_eq!(
            revolt_config::config()
                .await
                .features
                .protected_channels
                .default_device_cap,
            5
        );
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    0,
                    &[&setup.owner.user.id, &member.user.id],
                ),
            )
            .await;

        let mut devices = vec![member.device()];
        for seed in 0x60..0x65u8 {
            let device = setup
                .harness
                .new_e2ee_device(&member.user, &Ulid::new().to_string(), seed)
                .await;
            devices.push(device_of(&member.user, &device.device_id));
        }
        assert_eq!(devices.len(), 6);
        let sixth = devices.pop().expect("six devices");

        assert_won(
            commit_next(&setup, &setup.owner, devices, vec![]).await,
            "five devices",
        );
        let error = refusal(
            commit_next(&setup, &setup.owner, vec![sixth], vec![]).await,
            "the sixth device",
        );
        assert!(
            matches!(error.error_type, ErrorType::DeviceCapReached { max: 5 }),
            "{:?}",
            error
        );
        assert_route_refusal(&error, "the sixth device");
    }

    /// A Text group holds at most 100 leaves: the 101st is
    /// `MlsCallFull { max: 100 }` (both device caps unlimited here)
    #[test]
    fn the_hundred_and_first_leaf_is_refused() {
        crate::util::test::rt().block_on(the_hundred_and_first_leaf_is_refused_case())
    }

    async fn the_hundred_and_first_leaf_is_refused_case() {
        let setup = setup(1).await;
        let member = &setup.members[0];
        setup
            .harness
            .grant_entitlement(&setup.protected.channel, 10, Some(0))
            .await;
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    0,
                    &[&setup.owner.user.id, &member.user.id],
                ),
            )
            .await;

        let mut devices = Vec::new();
        for seed in 0x80..0xE3u8 {
            let device = setup
                .harness
                .new_e2ee_device(&member.user, &Ulid::new().to_string(), seed)
                .await;
            devices.push(device_of(&member.user, &device.device_id));
        }
        assert_eq!(devices.len(), 99);
        assert_won(
            commit_next(&setup, &setup.owner, devices, vec![]).await,
            "the 100th leaf",
        );
        assert_eq!(
            setup
                .db()
                .fetch_mls_group(&setup.group_id)
                .await
                .expect("the group")
                .members
                .len(),
            100
        );

        let error = refusal(
            commit_next(&setup, &setup.owner, vec![member.device()], vec![]).await,
            "the 101st leaf",
        );
        assert!(
            matches!(error.error_type, ErrorType::MlsCallFull { max: 100 }),
            "{:?}",
            error
        );
        assert_route_refusal(&error, "the 101st leaf");
    }

    /// Decision 7 (W2): without an Active entitlement Adds are
    /// `InvalidOperation`; Remove and Update commits still go through
    #[test]
    fn adds_need_an_active_entitlement() {
        crate::util::test::rt().block_on(adds_need_an_active_entitlement_case())
    }

    async fn adds_need_an_active_entitlement_case() {
        let setup = setup(3).await;
        let db = setup.db();
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[0].device(), setup.members[1].device()],
                vec![],
            )
            .await,
            "two Adds",
        );

        for (case, state) in [
            (
                "a frozen entitlement",
                Some(ChannelEntitlementState::Frozen),
            ),
            ("no entitlement", None),
        ] {
            set_entitlement(db, setup.channel_id(), state).await;

            let error = refusal(
                commit_next(
                    &setup,
                    &setup.owner,
                    vec![setup.members[2].device()],
                    vec![],
                )
                .await,
                case,
            );
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{}: {:?}",
                case,
                error
            );
            assert_route_refusal(&error, case);
            assert_won(
                commit_next(&setup, &setup.owner, vec![], vec![]).await,
                &format!("an Update, {case}"),
            );
        }

        // A Remove (a revoked device, rule 4) without an entitlement
        let revoked = &setup.members[1];
        assert!(db
            .delete_e2ee_device(&revoked.user.id, &revoked.device_id)
            .await
            .expect("revoke"));
        assert_won(
            commit_next(&setup, &setup.owner, vec![], vec![revoked.device()]).await,
            "a Remove without an entitlement",
        );
    }

    /// S5b D14: in Grace a seated member's new device is still added
    #[test]
    fn grace_allows_adds_of_seated_devices() {
        crate::util::test::rt().block_on(grace_allows_adds_of_seated_devices_case())
    }

    async fn grace_allows_adds_of_seated_devices_case() {
        let setup = setup(1).await;
        let db = setup.db();
        set_entitlement(db, setup.channel_id(), Some(ChannelEntitlementState::Grace)).await;

        let member = &setup.members[0];
        assert_won(
            commit_next(&setup, &setup.owner, vec![member.device()], vec![]).await,
            "an Add in Grace",
        );
        assert!(db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .has_member(&member.user.id, &member.device_id));
    }

    /// Never-plaintext and removal safety (S5b): Remove and Update commits
    /// are never gated on the entitlement, in Frozen and Deleted too, while
    /// an Add in the same state is refused
    #[test]
    fn remove_and_update_commits_pass_in_frozen_and_deleted() {
        crate::util::test::rt()
            .block_on(remove_and_update_commits_pass_in_frozen_and_deleted_case())
    }

    async fn remove_and_update_commits_pass_in_frozen_and_deleted_case() {
        let setup = setup(3).await;
        let db = setup.db();
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![setup.members[0].device(), setup.members[1].device()],
                vec![],
            )
            .await,
            "two Adds while Active",
        );

        for (state, revoked) in [
            (ChannelEntitlementState::Frozen, &setup.members[0]),
            (ChannelEntitlementState::Deleted, &setup.members[1]),
        ] {
            let case = format!("{state:?}");
            set_entitlement(db, setup.channel_id(), Some(state)).await;

            let error = refusal(
                commit_next(
                    &setup,
                    &setup.owner,
                    vec![setup.members[2].device()],
                    vec![],
                )
                .await,
                &case,
            );
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{}: {:?}",
                case,
                error
            );
            assert_route_refusal(&error, &case);

            assert_won(
                commit_next(&setup, &setup.owner, vec![], vec![]).await,
                &format!("an Update, {case}"),
            );

            // A Remove (a revoked device, rule 4)
            assert!(db
                .delete_e2ee_device(&revoked.user.id, &revoked.device_id)
                .await
                .expect("revoke"));
            assert_won(
                commit_next(&setup, &setup.owner, vec![], vec![revoked.device()]).await,
                &format!("a Remove, {case}"),
            );
            assert!(!db
                .fetch_mls_group(&setup.group_id)
                .await
                .expect("the group")
                .has_member(&revoked.user.id, &revoked.device_id));
        }
    }

    // ---------------------------------------------------------------------
    // Recovery Adds (S2-D32): the available gate and the entitlement, no
    // growth flag
    // ---------------------------------------------------------------------

    /// The owner's device Adds `devices` at the group's next epoch through
    /// the commit transaction, which reads no flag: the state an Add made
    /// with growth on leaves, for a test that runs with growth off
    async fn add_through_the_transaction(setup: &Setup, devices: &[&Party]) {
        let db = setup.db();
        let epoch = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .current_epoch
            + 1;
        let stored = db
            .fetch_seat_list(setup.channel_id())
            .await
            .expect("seat list read")
            .expect("a seat list");
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let commit = framed_commit(&setup.group_id, epoch, &ad);
        let outcome = db
            .insert_mls_text_commit(
                &MlsCommit {
                    id: MlsCommit::composite_id(&setup.group_id, epoch),
                    group_id: setup.group_id.clone(),
                    epoch,
                    committer: member_device(&setup.owner.user.id, &setup.owner.device_id),
                    size: (commit.len() * 3 / 4) as i64,
                    commit,
                    added: devices
                        .iter()
                        .map(|party| member_device(&party.user.id, &party.device_id))
                        .collect(),
                    removed: vec![],
                    created_at: Timestamp::now_utc(),
                    rejoin_intents: vec![],
                    removed_reasons: vec![],
                    welcome: Some(STANDARD_NO_PAD.encode(b"opaque welcome")),
                    history_visible: None,
                    added_protocols: vec![],
                },
                &stored.commit_ad_sha256().expect("hash"),
                FIXTURE_DEVICE_CAP,
            )
            .await
            .expect("the Adds");
        assert!(matches!(outcome, MlsCommitOutcome::Won));
    }

    /// S2-D32: the re-Add of a device whose rule-6 eviction `rejoin_readd`
    /// records is a recovery Add. With growth off it passes and consumes the
    /// entry; it still needs an entitlement that allows text traffic; a new
    /// device, alone or beside the re-Add, still needs growth
    #[test]
    fn a_rejoin_readd_re_add_passes_with_growth_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            a_rejoin_readd_re_add_passes_with_growth_off_case().await
        })
    }

    async fn a_rejoin_readd_re_add_passes_with_growth_off_case() {
        let setup = setup(2).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let rejoining = &setup.members[1];
        add_through_the_transaction(&setup, &[committer, rejoining]).await;

        // The rule-6 eviction is a Remove: it goes on with growth off
        db.upsert_mls_join_intent(&rejoin_intent(&setup, rejoining, Timestamp::now_utc()))
            .await
            .expect("the rejoin intent");
        assert_won(
            commit_next(&setup, committer, vec![], vec![rejoining.device()]).await,
            "the rule-6 eviction",
        );
        let readd = |group: &MlsGroup| {
            group.rejoin_readd.iter().any(|entry| {
                entry.user_id == rejoining.user.id && entry.device_id == rejoining.device_id
            })
        };
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert!(readd(&group), "the eviction records the re-Add");
        assert!(!group.has_member(&rejoining.user.id, &rejoining.device_id));

        let new_device = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x64)
            .await;
        let new_device = device_of(&committer.user, &new_device.device_id);
        for (case, added) in [
            ("a new device", vec![new_device.clone()]),
            (
                "the re-Add beside a new device",
                vec![rejoining.device(), new_device.clone()],
            ),
        ] {
            let error = refusal(commit_next(&setup, committer, added, vec![]).await, case);
            assert_disabled(&error, "protected_channels", case);
            assert_route_refusal(&error, case);
        }

        // Recovery still needs an entitlement that allows text traffic
        set_entitlement(
            db,
            setup.channel_id(),
            Some(ChannelEntitlementState::Frozen),
        )
        .await;
        let error = refusal(
            commit_next(&setup, committer, vec![rejoining.device()], vec![]).await,
            "the re-Add, frozen",
        );
        assert!(
            matches!(error.error_type, ErrorType::InvalidOperation),
            "{:?}",
            error
        );
        assert_route_refusal(&error, "the re-Add, frozen");
        set_entitlement(
            db,
            setup.channel_id(),
            Some(ChannelEntitlementState::Active),
        )
        .await;

        assert_won(
            commit_next(&setup, committer, vec![rejoining.device()], vec![]).await,
            "the re-Add with growth off",
        );
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert!(group.has_member(&rejoining.user.id, &rejoining.device_id));
        assert!(!readd(&group), "the re-Add consumes the entry");
    }

    /// How a test loses the list signer's (the owner's) device
    #[derive(Debug, Clone, Copy)]
    enum SignerLoss {
        /// The revocation's pending pass set `signer_lost`; the identity
        /// is still there
        Flagged,
        /// The identity is gone and nothing set `signer_lost` (#213)
        IdentityGone,
    }

    async fn lose_the_signer_device(setup: &Setup, loss: SignerLoss) {
        let db = setup.db();
        let owner = &setup.owner;
        match loss {
            SignerLoss::Flagged => {
                // `signer_lost`, never a pending entry (S2-D15)
                let touched = db
                    .add_pending_device_removal(
                        &owner.user.id,
                        &owner.device_id,
                        Timestamp::now_utc(),
                    )
                    .await
                    .expect("the pending pass");
                assert_eq!(touched, vec![setup.channel_id().to_string()]);
                let group = db
                    .fetch_mls_group(&setup.group_id)
                    .await
                    .expect("the group");
                assert_eq!(
                    group.signer_lost.as_ref().map(|lost| lost.user_id.as_str()),
                    Some(owner.user.id.as_str())
                );
                assert!(!group
                    .pending_device_removals
                    .iter()
                    .any(|pending| pending.device_id == owner.device_id));
            }
            SignerLoss::IdentityGone => {
                assert!(db
                    .delete_e2ee_device(&owner.user.id, &owner.device_id)
                    .await
                    .expect("revoke"));
                assert!(db
                    .fetch_mls_group(&setup.group_id)
                    .await
                    .expect("the group")
                    .signer_lost
                    .is_none());
            }
        }
    }

    /// S2-D17d, S2-D32, #213, growth off: the signer user's replacement (a
    /// device of the stored list's signer user that is not in the group) is
    /// growth until the signer device is lost, then recovery, whether the
    /// loss is flagged or only the identity is gone. A device of the signer
    /// user that is already a member is never a replacement, and another
    /// user's Add stays growth
    async fn the_signer_users_replacement_is_recovery(loss: SignerLoss) {
        let setup = setup(2).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let other = &setup.members[1];
        add_through_the_transaction(&setup, &[committer]).await;
        let replacement = setup
            .harness
            .new_e2ee_device(&setup.owner.user, &Ulid::new().to_string(), 0x51)
            .await;
        let replacement = device_of(&setup.owner.user, &replacement.device_id);
        let growth = |error: Error, case: &str| {
            assert_disabled(&error, "protected_channels", case);
            assert_route_refusal(&error, case);
        };

        growth(
            refusal(
                commit_next(&setup, committer, vec![replacement.clone()], vec![]).await,
                "the replacement before the loss",
            ),
            "the replacement before the loss",
        );

        lose_the_signer_device(&setup, loss).await;

        growth(
            refusal(
                commit_next(&setup, committer, vec![setup.owner.device()], vec![]).await,
                "a member device of the signer user",
            ),
            "a member device of the signer user",
        );
        growth(
            refusal(
                commit_next(&setup, committer, vec![other.device()], vec![]).await,
                "another user's Add",
            ),
            "another user's Add",
        );

        assert_won(
            commit_next(&setup, committer, vec![replacement.clone()], vec![]).await,
            "the replacement after the loss",
        );
        assert!(db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .has_member(&setup.owner.user.id, &replacement.device_id));
    }

    #[test]
    fn growth_off_admits_the_signer_users_replacement_while_signer_lost() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            the_signer_users_replacement_is_recovery(SignerLoss::Flagged).await
        })
    }

    #[test]
    fn growth_off_admits_the_signer_users_replacement_when_its_identity_is_gone() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.enabled = false;
            })
            .await;
            the_signer_users_replacement_is_recovery(SignerLoss::IdentityGone).await
        })
    }

    /// S2-D17d with growth on: while `signer_lost` is set the route itself
    /// refuses another user's Add with `owner_device_lost` (planner fix
    /// round: the route answers it before `pending_removal`, so it no
    /// longer leaves it to the transaction), and the signer user's
    /// replacement goes through
    #[test]
    fn other_users_adds_are_refused_while_signer_lost() {
        crate::util::test::rt().block_on(other_users_adds_are_refused_while_signer_lost_case())
    }

    async fn other_users_adds_are_refused_while_signer_lost_case() {
        let setup = setup(2).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let other = &setup.members[1];
        assert_won(
            commit_next(&setup, &setup.owner, vec![committer.device()], vec![]).await,
            "an Add",
        );
        lose_the_signer_device(&setup, SignerLoss::Flagged).await;

        let error = refusal(
            commit_next(&setup, committer, vec![other.device()], vec![]).await,
            "another user's Add",
        );
        assert_resecuring(&error, "owner_device_lost", "another user's Add");
        assert_route_refusal(&error, "another user's Add");

        let replacement = setup
            .harness
            .new_e2ee_device(&setup.owner.user, &Ulid::new().to_string(), 0x51)
            .await;
        assert_won(
            commit_next(
                &setup,
                committer,
                vec![device_of(&setup.owner.user, &replacement.device_id)],
                vec![],
            )
            .await,
            "the signer user's replacement device",
        );
        assert!(db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .has_member(&setup.owner.user.id, &replacement.device_id));
    }

    /// Refusal order (W1 note (t), as the commit transaction and the
    /// encrypted send): with `signer_lost` and a pending entry both
    /// standing, another user's Add answers `owner_device_lost`, never
    /// `pending_removal`. The signer user's replacement then meets
    /// Add-clears-pending, and goes through once it removes the pending
    /// device
    #[test]
    fn owner_device_lost_answers_before_pending_removal() {
        crate::util::test::rt().block_on(owner_device_lost_answers_before_pending_removal_case())
    }

    async fn owner_device_lost_answers_before_pending_removal_case() {
        let setup = setup(3).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let pending = &setup.members[1];
        let other = &setup.members[2];
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![committer.device(), pending.device()],
                vec![],
            )
            .await,
            "two Adds",
        );
        db.add_pending_device_removal(&pending.user.id, &pending.device_id, Timestamp::now_utc())
            .await
            .expect("the pending pass");
        lose_the_signer_device(&setup, SignerLoss::Flagged).await;
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert!(group.signer_lost.is_some());
        assert!(group.has_member(&pending.user.id, &pending.device_id));
        assert_eq!(group.pending_device_removals.len(), 1);

        let error = refusal(
            commit_next(&setup, committer, vec![other.device()], vec![]).await,
            "another user's Add, both standing",
        );
        assert_resecuring(
            &error,
            "owner_device_lost",
            "another user's Add, both standing",
        );
        assert_route_refusal(&error, "another user's Add, both standing");

        let replacement = setup
            .harness
            .new_e2ee_device(&setup.owner.user, &Ulid::new().to_string(), 0x52)
            .await;
        let replacement = device_of(&setup.owner.user, &replacement.device_id);
        let error = refusal(
            commit_next(&setup, committer, vec![replacement.clone()], vec![]).await,
            "the replacement beside the pending device",
        );
        assert_resecuring(
            &error,
            "pending_removal",
            "the replacement beside the pending device",
        );
        assert_route_refusal(&error, "the replacement beside the pending device");

        assert_won(
            commit_next(&setup, committer, vec![replacement], vec![pending.device()]).await,
            "the replacement removing the pending device",
        );
    }

    // ---------------------------------------------------------------------
    // The Remove rule (design §3.12.2), route side
    // ---------------------------------------------------------------------

    /// The current list signer's device goes only in the rejoin case, even
    /// by another device of the owner (which rule 2 would otherwise allow);
    /// the intent then rides on the commit envelope and is consumed
    #[test]
    fn the_signer_device_goes_only_on_its_rejoin_intent() {
        crate::util::test::rt().block_on(the_signer_device_goes_only_on_its_rejoin_intent_case())
    }

    async fn the_signer_device_goes_only_on_its_rejoin_intent_case() {
        let setup = setup(0).await;
        let db = setup.db();
        let second_session = setup
            .owner_account
            .create_session(db, String::new())
            .await
            .expect("a second session");
        let second = setup
            .harness
            .new_e2ee_device(&setup.owner.user, &second_session.id, 0x50)
            .await;
        let second = Party {
            user: setup.owner.user.clone(),
            session: second_session,
            device_id: second.device_id,
        };
        assert_won(
            commit_next(&setup, &setup.owner, vec![second.device()], vec![]).await,
            "the owner's second device",
        );

        let error = refusal(
            commit_next(&setup, &second, vec![], vec![setup.owner.device()]).await,
            "the signer device without an intent",
        );
        assert_failed_validation(&error, "the signer device without an intent");
        assert_route_refusal(&error, "the signer device without an intent");

        let intent = MlsJoinIntent {
            id: MlsJoinIntent::composite_id(
                &setup.group_id,
                &setup.owner.user.id,
                &setup.owner.device_id,
            ),
            group_id: setup.group_id.clone(),
            user_id: setup.owner.user.id.clone(),
            device_id: setup.owner.device_id.clone(),
            key_package_ref: "rejoin-key-package".to_string(),
            signature: "rejoin-signature".to_string(),
            created_at: Timestamp::now_utc(),
            generation: None,
            issued_at: None,
            protocol: None,
        };
        db.upsert_mls_join_intent(&intent)
            .await
            .expect("the rejoin intent");
        assert_won(
            commit_next(&setup, &second, vec![], vec![setup.owner.device()]).await,
            "the signer device on its rejoin intent",
        );
        assert!(db
            .fetch_mls_join_intents_for_group(&setup.group_id)
            .await
            .expect("intents")
            .is_empty());

        // The removed device gets the commit that removes it, with the
        // declarations and the consumed intent
        let envelopes =
            envelopes_of(&setup.harness, &setup.owner.user.id, &setup.owner.device_id).await;
        let commit = envelopes
            .iter()
            .find(|envelope| {
                envelope.content_type == E2EEContentType::MlsCommit && envelope.epoch == Some(2)
            })
            .expect("the commit envelope");
        assert_eq!(
            commit.committer,
            Some(member_device(&setup.owner.user.id, &second.device_id))
        );
        assert!(commit.added.is_empty());
        assert_eq!(
            commit.removed,
            vec![member_device(&setup.owner.user.id, &setup.owner.device_id)]
        );
        assert_eq!(
            commit.rejoin_intents,
            vec![MlsEnvelopeRejoinIntent {
                group_id: setup.group_id.clone(),
                channel_id: setup.channel_id().to_string(),
                user_id: setup.owner.user.id.clone(),
                device_id: setup.owner.device_id.clone(),
                key_package_ref: intent.key_package_ref.clone(),
                signature: intent.signature.clone(),
                generation: None,
                issued_at: None,
            }]
        );
    }

    /// Rules 2 (the committer's own other device), 3 (a pending-removal
    /// user, by a non-signer) and 4 (a revoked device)
    #[test]
    fn permitted_removals_go_through() {
        crate::util::test::rt().block_on(permitted_removals_go_through_case())
    }

    async fn permitted_removals_go_through_case() {
        let setup = setup(3).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let own_other = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x60)
            .await;
        let pending = &setup.members[1];
        let revoked = &setup.members[2];
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![
                    committer.device(),
                    device_of(&committer.user, &own_other.device_id),
                    pending.device(),
                    revoked.device(),
                ],
                vec![],
            )
            .await,
            "four Adds",
        );

        // Rule 2
        assert_won(
            commit_next(
                &setup,
                committer,
                vec![],
                vec![device_of(&committer.user, &own_other.device_id)],
            )
            .await,
            "the committer's own other device",
        );

        // Rule 3: the owner unseats a user who still has a device
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[&setup.owner.user.id, &committer.user.id, &revoked.user.id],
                ),
            )
            .await;
        assert!(db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .has_pending_removal(&pending.user.id));
        assert_won(
            commit_next(&setup, committer, vec![], vec![pending.device()]).await,
            "a pending-removal user, by a non-signer",
        );

        // Rule 4
        assert!(db
            .delete_e2ee_device(&revoked.user.id, &revoked.device_id)
            .await
            .expect("revoke"));
        assert_won(
            commit_next(&setup, committer, vec![], vec![revoked.device()]).await,
            "a revoked device",
        );
    }

    /// Removals no rule allows are refused by the route: a seated member's
    /// live device by another member or by the signer, a rejoin intent older
    /// than the device's latest Add, the committer itself, a non-member
    /// device. A fresh intent then allows the removal.
    #[test]
    fn forbidden_removals_are_refused_by_the_route() {
        crate::util::test::rt().block_on(forbidden_removals_are_refused_by_the_route_case())
    }

    async fn forbidden_removals_are_refused_by_the_route_case() {
        let setup = setup(2).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let target = &setup.members[1];
        let before_add = Timestamp::now_utc()
            .checked_sub(Duration::seconds(5))
            .expect("a time");
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![committer.device(), target.device()],
                vec![],
            )
            .await,
            "two Adds",
        );

        let refused = |error: Error, case: &str| {
            assert_failed_validation(&error, case);
            assert_route_refusal(&error, case);
        };

        refused(
            refusal(
                commit_next(&setup, committer, vec![], vec![target.device()]).await,
                "a member's device by another member",
            ),
            "a member's device by another member",
        );
        refused(
            refusal(
                commit_next(&setup, &setup.owner, vec![], vec![target.device()]).await,
                "a seated member's device by the signer",
            ),
            "a seated member's device by the signer",
        );

        let intent = |created_at: Timestamp| MlsJoinIntent {
            id: MlsJoinIntent::composite_id(&setup.group_id, &target.user.id, &target.device_id),
            group_id: setup.group_id.clone(),
            user_id: target.user.id.clone(),
            device_id: target.device_id.clone(),
            key_package_ref: "rejoin-key-package".to_string(),
            signature: "rejoin-signature".to_string(),
            created_at,
            generation: None,
            issued_at: None,
            protocol: None,
        };
        db.upsert_mls_join_intent(&intent(before_add))
            .await
            .expect("an intent from before the Add");
        refused(
            refusal(
                commit_next(&setup, committer, vec![], vec![target.device()]).await,
                "an intent older than the Add",
            ),
            "an intent older than the Add",
        );

        refused(
            refusal(
                commit_next(&setup, committer, vec![], vec![committer.device()]).await,
                "the committer itself",
            ),
            "the committer itself",
        );
        refused(
            refusal(
                commit_next(
                    &setup,
                    committer,
                    vec![],
                    vec![device_of(&target.user, &"ef".repeat(16))],
                )
                .await,
                "a device that is not a member",
            ),
            "a device that is not a member",
        );

        db.upsert_mls_join_intent(&intent(Timestamp::now_utc()))
            .await
            .expect("a fresh intent");
        assert_won(
            commit_next(&setup, committer, vec![], vec![target.device()]).await,
            "a fresh rejoin intent",
        );
    }

    /// Rule 3a (design §6.1 "S2 additions"): any member may remove a device
    /// in `pending_device_removals`, a seated user's live device included.
    /// Without the entry the route refuses that very removal; with it the
    /// transaction stamps `pending_device` and the clearing drops the entry
    #[test]
    fn a_pending_device_is_removed_by_any_member() {
        crate::util::test::rt().block_on(a_pending_device_is_removed_by_any_member_case())
    }

    async fn a_pending_device_is_removed_by_any_member_case() {
        let setup = setup(2).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let target = &setup.members[1];
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![committer.device(), target.device()],
                vec![],
            )
            .await,
            "two Adds",
        );

        let error = refusal(
            commit_next(&setup, committer, vec![], vec![target.device()]).await,
            "without a pending entry",
        );
        assert_failed_validation(&error, "without a pending entry");
        assert_route_refusal(&error, "without a pending entry");

        let touched = db
            .add_pending_device_removal(&target.user.id, &target.device_id, Timestamp::now_utc())
            .await
            .expect("the pending pass");
        assert_eq!(touched, vec![setup.channel_id().to_string()]);
        assert_removal_stamped(
            &setup,
            committer,
            &setup.owner,
            target,
            MlsRemovalReason::PendingDevice,
            "pending_device",
        )
        .await;
        assert!(db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .pending_device_removals
            .is_empty());
    }

    /// Add-clears-pending (S2-D17b): while a pending list names a member
    /// device, an Add that leaves it in the group is refused by the route
    /// (`pending_removal`), a partial clear too; the same Add removing every
    /// such device in the same commit goes through, for a pending device and
    /// for a pending-removal user alike
    #[test]
    fn an_add_that_clears_every_pending_entry_goes_through() {
        crate::util::test::rt().block_on(an_add_that_clears_every_pending_entry_goes_through_case())
    }

    async fn an_add_that_clears_every_pending_entry_goes_through_case() {
        let setup = setup(4).await;
        let db = setup.db();
        let owner = &setup.owner;
        let pending_device = &setup.members[0];
        let pending_user = &setup.members[1];
        let pending_user_other = setup
            .harness
            .new_e2ee_device(&pending_user.user, &Ulid::new().to_string(), 0x66)
            .await;
        let pending_user_other = Party {
            user: pending_user.user.clone(),
            session: pending_user.session.clone(),
            device_id: pending_user_other.device_id,
        };
        let first_joiner = &setup.members[2];
        let second_joiner = &setup.members[3];
        assert_won(
            commit_next(
                &setup,
                owner,
                vec![
                    pending_device.device(),
                    pending_user.device(),
                    pending_user_other.device(),
                ],
                vec![],
            )
            .await,
            "three Adds",
        );

        let refused = |error: Error, case: &str| {
            assert_resecuring(&error, "pending_removal", case);
            assert_route_refusal(&error, case);
        };

        // A pending device
        db.add_pending_device_removal(
            &pending_device.user.id,
            &pending_device.device_id,
            Timestamp::now_utc(),
        )
        .await
        .expect("the pending pass");
        refused(
            refusal(
                commit_next(&setup, owner, vec![first_joiner.device()], vec![]).await,
                "an Add beside a pending device",
            ),
            "an Add beside a pending device",
        );
        assert_won(
            commit_next(
                &setup,
                owner,
                vec![first_joiner.device()],
                vec![pending_device.device()],
            )
            .await,
            "an Add removing the pending device",
        );
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert!(group.has_member(&first_joiner.user.id, &first_joiner.device_id));
        assert!(group.pending_device_removals.is_empty());

        // A pending-removal user with two devices
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[
                        &owner.user.id,
                        &pending_device.user.id,
                        &first_joiner.user.id,
                        &second_joiner.user.id,
                    ],
                ),
            )
            .await;
        assert!(db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .has_pending_removal(&pending_user.user.id));
        refused(
            refusal(
                commit_next(
                    &setup,
                    owner,
                    vec![second_joiner.device()],
                    vec![pending_user.device()],
                )
                .await,
                "an Add with a partial clear",
            ),
            "an Add with a partial clear",
        );
        assert_won(
            commit_next(
                &setup,
                owner,
                vec![second_joiner.device()],
                vec![pending_user.device(), pending_user_other.device()],
            )
            .await,
            "an Add removing every device of the pending user",
        );
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert!(group.has_member(&second_joiner.user.id, &second_joiner.device_id));
        assert!(group.pending_removals.is_empty());
    }

    /// The 7.5 event a won commit that cleared a pending entry publishes
    fn text_group_changed(channel_id: &str) -> impl Fn(&EventV1) -> bool + '_ {
        move |event| {
            matches!(event, EventV1::ProtectedChannelChanged { id, scope }
                if id == channel_id
                    && *scope == vec![PROTECTED_SCOPE_TEXT_GROUP.to_string()])
        }
    }

    /// Buffer every event published so far: a marker on `user_id`'s private
    /// topic is published and awaited. The harness reads every topic through
    /// ONE subscription, FIFO, and the route (called directly) awaited its
    /// publishes before it returned.
    async fn flush_events(harness: &mut TestHarness, user_id: &str) {
        let marker = Ulid::new().to_string();
        EventV1::ChannelAck {
            id: marker.clone(),
            user: user_id.to_string(),
            message_id: marker.clone(),
        }
        .private(user_id.to_string())
        .await;
        harness
            .wait_for_event(&format!("{user_id}!"), |event| match event {
                EventV1::ChannelAck { message_id, .. } => message_id == &marker,
                _ => false,
            })
            .await;
    }

    /// Which pending list the announcement test fills
    #[derive(Clone, Copy)]
    enum Pending {
        /// `pending_device_removals` (rule 3a)
        Device,
        /// `pending_removals`, the owner unseating the user (rule 3)
        User,
    }

    #[test]
    fn a_remove_clearing_a_pending_device_announces_the_text_group() {
        crate::util::test::rt().block_on(a_remove_clearing_pending_announces_case(Pending::Device))
    }

    #[test]
    fn a_remove_clearing_a_pending_user_announces_the_text_group() {
        crate::util::test::rt().block_on(a_remove_clearing_pending_announces_case(Pending::User))
    }

    /// 7.5 (S2-D18, W2 audit MAJOR-1): a won Remove commit that clears a
    /// pending entry publishes `ProtectedChannelChanged { scope:
    /// ["text_group"] }` on the channel topic. The entry is written through
    /// the database, which announces nothing, and nothing is announced
    /// before the Remove. Control: the won commit's publish dropped.
    async fn a_remove_clearing_pending_announces_case(pending: Pending) {
        let mut setup = setup(2).await;
        let channel_id = setup.channel_id().to_string();
        let owner_id = setup.owner.user.id.clone();
        let committer = &setup.members[0];
        let target = &setup.members[1];
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![committer.device(), target.device()],
                vec![],
            )
            .await,
            "two Adds",
        );

        match pending {
            Pending::Device => {
                let touched = setup
                    .harness
                    .db
                    .add_pending_device_removal(
                        &target.user.id,
                        &target.device_id,
                        Timestamp::now_utc(),
                    )
                    .await
                    .expect("the pending pass");
                assert_eq!(touched, vec![channel_id.clone()]);
            }
            Pending::User => {
                setup
                    .harness
                    .put_seats_with_db(
                        &setup.protected.channel,
                        &setup.protected.owner_device.seat_list(
                            &channel_id,
                            2,
                            FIXTURE_DEVICE_CAP,
                            &[&setup.owner.user.id, &committer.user.id],
                        ),
                    )
                    .await;
                assert!(setup
                    .harness
                    .db
                    .fetch_mls_group(&setup.group_id)
                    .await
                    .expect("the group")
                    .has_pending_removal(&target.user.id));
            }
        }

        flush_events(&mut setup.harness, &owner_id).await;
        setup
            .harness
            .assert_no_buffered_event(&channel_id, text_group_changed(&channel_id));

        assert_won(
            commit_next(&setup, committer, vec![], vec![target.device()]).await,
            "a Remove clearing the pending entry",
        );
        let group = setup
            .harness
            .db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert!(group.pending_removals.is_empty(), "{group:?}");
        assert!(group.pending_device_removals.is_empty(), "{group:?}");
        setup
            .harness
            .wait_for_event(&channel_id, text_group_changed(&channel_id))
            .await;
    }

    #[test]
    fn commits_that_clear_nothing_announce_nothing() {
        crate::util::test::rt().block_on(commits_that_clear_nothing_announce_nothing_case())
    }

    /// 7.5: a won commit that clears no pending entry announces nothing: the
    /// Adds (no entry yet), then, with a pending device entry the commits
    /// leave in place, an Update and a Remove of the committer's own other
    /// device (rule 2). Control: the publish made unconditional on every won
    /// commit.
    async fn commits_that_clear_nothing_announce_nothing_case() {
        let mut setup = setup(2).await;
        let channel_id = setup.channel_id().to_string();
        let owner_id = setup.owner.user.id.clone();
        let committer = &setup.members[0];
        let target = &setup.members[1];
        let own_other = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x60)
            .await;
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![
                    committer.device(),
                    device_of(&committer.user, &own_other.device_id),
                    target.device(),
                ],
                vec![],
            )
            .await,
            "three Adds",
        );
        setup
            .harness
            .db
            .add_pending_device_removal(&target.user.id, &target.device_id, Timestamp::now_utc())
            .await
            .expect("the pending pass");

        assert_won(
            commit_next(&setup, committer, vec![], vec![]).await,
            "an Update",
        );
        assert_won(
            commit_next(
                &setup,
                committer,
                vec![],
                vec![device_of(&committer.user, &own_other.device_id)],
            )
            .await,
            "a Remove clearing nothing",
        );
        let group = setup
            .harness
            .db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert_eq!(
            group.pending_device_removals.len(),
            1,
            "the pending entry stays: {group:?}"
        );

        flush_events(&mut setup.harness, &owner_id).await;
        setup
            .harness
            .assert_no_buffered_event(&channel_id, |event| {
                matches!(event, EventV1::ProtectedChannelChanged { .. })
            });
    }

    /// `seconds` before now
    fn seconds_ago(seconds: i64) -> Timestamp {
        Timestamp::now_utc()
            .checked_sub(Duration::seconds(seconds))
            .expect("a time")
    }

    /// `party`'s rejoin intent for the group, created at `created_at`
    fn rejoin_intent(setup: &Setup, party: &Party, created_at: Timestamp) -> MlsJoinIntent {
        MlsJoinIntent {
            id: MlsJoinIntent::composite_id(&setup.group_id, &party.user.id, &party.device_id),
            group_id: setup.group_id.clone(),
            user_id: party.user.id.clone(),
            device_id: party.device_id.clone(),
            key_package_ref: "rejoin-key-package".to_string(),
            signature: "rejoin-signature".to_string(),
            created_at,
            generation: None,
            issued_at: None,
            protocol: None,
        }
    }

    /// Move a member device's latest Add (`member_added.at`) back to `at`,
    /// so an intent can be older than the window and still newer than the
    /// Add. No route reaches that state inside a test's runtime; written
    /// directly
    async fn backdate_member_added(db: &Database, group_id: &str, party: &Party, at: Timestamp) {
        let mut member_added = db
            .fetch_mls_group(group_id)
            .await
            .expect("the group")
            .member_added;
        member_added
            .iter_mut()
            .find(|entry| entry.user_id == party.user.id && entry.device_id == party.device_id)
            .expect("the Add entry")
            .at = at;
        match db {
            Database::Reference(reference) => {
                reference
                    .mls_groups
                    .lock()
                    .await
                    .get_mut(group_id)
                    .expect("the group")
                    .member_added = member_added;
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, to_bson, Document};
                let result = mongo
                    .col::<Document>("mls_groups")
                    .update_one(
                        doc! { "_id": group_id },
                        doc! { "$set": {
                            "member_added": to_bson(&member_added).expect("bson")
                        } },
                    )
                    .await
                    .expect("write member_added");
                assert_eq!(result.matched_count, 1);
            }
        }
        let stored = db
            .fetch_mls_group(group_id)
            .await
            .expect("the group")
            .member_added
            .into_iter()
            .find(|entry| entry.user_id == party.user.id && entry.device_id == party.device_id)
            .expect("the Add entry")
            .at;
        assert!(stored < seconds_ago(86400), "backdated to {:?}", stored);
    }

    /// Text rule 6 (S2-D28): `committer` evicts a device whose Add lies two
    /// days back. An intent `stale` seconds old is refused by the route; one
    /// `fresh` seconds old evicts, and the transaction stamps `rejoin`
    async fn rejoin_window_case(stale: i64, fresh: i64) {
        let setup = setup(2).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let rejoining = &setup.members[1];
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![committer.device(), rejoining.device()],
                vec![],
            )
            .await,
            "two Adds",
        );
        backdate_member_added(db, &setup.group_id, rejoining, seconds_ago(2 * 86400)).await;

        db.upsert_mls_join_intent(&rejoin_intent(&setup, rejoining, seconds_ago(stale)))
            .await
            .expect("a stale intent");
        let error = refusal(
            commit_next(&setup, committer, vec![], vec![rejoining.device()]).await,
            "an intent past the window",
        );
        assert_failed_validation(&error, "an intent past the window");
        assert_route_refusal(&error, "an intent past the window");

        db.upsert_mls_join_intent(&rejoin_intent(&setup, rejoining, seconds_ago(fresh)))
            .await
            .expect("a fresh intent");
        assert_removal_stamped(
            &setup,
            committer,
            &setup.owner,
            rejoining,
            MlsRemovalReason::Rejoin,
            "an intent inside the window",
        )
        .await;
    }

    /// S2-D28: by default the Text window is a day, route and transaction
    /// alike: a 25 h intent is refused, a 23 h one evicts (the 30 s Call
    /// window would refuse both)
    #[test]
    fn the_text_rejoin_window_is_a_day() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                revolt_config::config()
                    .await
                    .features
                    .protected_channels
                    .text_rejoin_window_secs,
                86400
            );
            rejoin_window_case(25 * 3600, 23 * 3600).await
        })
    }

    /// The route's window is the configured `text_rejoin_window_secs`, not a
    /// constant: with 1 h a 2 h intent is refused by the route itself
    #[test]
    fn the_text_rejoin_window_follows_the_config() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.text_rejoin_window_secs = 3600;
            })
            .await;
            rejoin_window_case(2 * 3600, 1800).await
        })
    }

    /// The Call window stays 30 s (S2-D28). The Call commit path has no
    /// Remove rule; the constant is the join-intent and close window
    #[test]
    fn the_call_rejoin_window_stays_thirty_seconds() {
        assert_eq!(super::super::REJOIN_OUTSTANDING_WINDOW_SECONDS, 30);
        assert_eq!(revolt_database::mls_text_rejoin_window_seconds(0), 30);
    }

    // ---------------------------------------------------------------------
    // Advisory `removed_reasons` (B48)
    // ---------------------------------------------------------------------

    fn removed_reason(party: &Party, reason: MlsRemovalReason) -> MlsRemovedReason {
        MlsRemovedReason {
            user_id: party.user.id.clone(),
            device_id: party.device_id.clone(),
            reason,
        }
    }

    /// The stored commit row at `epoch`
    async fn stored_commit(setup: &Setup, epoch: i64) -> MlsCommit {
        setup
            .db()
            .fetch_mls_commits_from(&setup.group_id, epoch, 1)
            .await
            .expect("commit read")
            .into_iter()
            .find(|row| row.epoch == epoch)
            .expect("the stored commit")
    }

    /// The commit envelope at `epoch` queued for `recipient`
    async fn commit_envelope(setup: &Setup, recipient: &Party, epoch: i64) -> E2EEEnvelope {
        envelopes_of(&setup.harness, &recipient.user.id, &recipient.device_id)
            .await
            .into_iter()
            .find(|envelope| {
                envelope.content_type == E2EEContentType::MlsCommit && envelope.epoch == Some(epoch)
            })
            .expect("the commit envelope")
    }

    /// `committer` removes `removed`; the stored row and the commit envelope
    /// to `witness` carry exactly `expected`
    async fn assert_removal_stamped(
        setup: &Setup,
        committer: &Party,
        witness: &Party,
        removed: &Party,
        expected: MlsRemovalReason,
        case: &str,
    ) {
        let epoch = setup
            .db()
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .current_epoch
            + 1;
        assert_won(
            commit_next(setup, committer, vec![], vec![removed.device()]).await,
            case,
        );
        let want = vec![removed_reason(removed, expected)];
        assert_eq!(
            stored_commit(setup, epoch).await.removed_reasons,
            want,
            "{}: row",
            case
        );
        assert_eq!(
            commit_envelope(setup, witness, epoch).await.removed_reasons,
            want,
            "{}: envelope",
            case
        );
    }

    /// Drop every pending removal of the group, leaving a user off the
    /// newest list without one (only rule 5 then applies to them). No route
    /// reaches that state; written directly
    async fn clear_pending_removals(db: &Database, group_id: &str) {
        match db {
            Database::Reference(reference) => {
                reference
                    .mls_groups
                    .lock()
                    .await
                    .get_mut(group_id)
                    .expect("the group")
                    .pending_removals
                    .clear();
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};
                let result = mongo
                    .col::<Document>("mls_groups")
                    .update_one(
                        doc! { "_id": group_id },
                        doc! { "$set": { "pending_removals": [] } },
                    )
                    .await
                    .expect("clear the pending removals");
                assert_eq!(result.matched_count, 1);
            }
        }
        assert!(db
            .fetch_mls_group(group_id)
            .await
            .expect("the group")
            .pending_removals
            .is_empty());
    }

    /// B48: each Remove rule, alone, stamps its own reason on the stored row
    /// and on the commit envelope; the 409 body serves it snake_case
    #[test]
    fn every_removal_reason_is_stamped() {
        crate::util::test::rt().block_on(every_removal_reason_is_stamped_case())
    }

    async fn every_removal_reason_is_stamped_case() {
        let setup = setup(5).await;
        let db = setup.db();
        let owner = &setup.owner;
        let committer = &setup.members[0];
        let own_other = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x61)
            .await;
        let own_other = Party {
            user: committer.user.clone(),
            session: committer.session.clone(),
            device_id: own_other.device_id,
        };
        let pending = &setup.members[1];
        let revoked = &setup.members[2];
        let rejoining = &setup.members[3];
        let off_list = &setup.members[4];
        assert_won(
            commit_next(
                &setup,
                owner,
                vec![
                    committer.device(),
                    own_other.device(),
                    pending.device(),
                    revoked.device(),
                    rejoining.device(),
                    off_list.device(),
                ],
                vec![],
            )
            .await,
            "six Adds",
        );

        // Rule 2 alone: the identity is live, the user seated
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            &own_other,
            MlsRemovalReason::OwnUser,
            "own_user",
        )
        .await;

        // Rule 3 alone: unseated by the owner, removed by a non-signer. The
        // same list also takes `off_list` off it (its pending entry is
        // cleared below)
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[
                        &owner.user.id,
                        &committer.user.id,
                        &revoked.user.id,
                        &rejoining.user.id,
                    ],
                ),
            )
            .await;
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            pending,
            MlsRemovalReason::PendingRemoval,
            "pending_removal",
        )
        .await;

        // Rule 4 alone: a seated user's revoked device, by a non-signer
        assert!(db
            .delete_e2ee_device(&revoked.user.id, &revoked.device_id)
            .await
            .expect("revoke"));
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            revoked,
            MlsRemovalReason::Revoked,
            "revoked",
        )
        .await;

        // Rule 6 alone: a seated user's live device on its fresh intent
        db.upsert_mls_join_intent(&MlsJoinIntent {
            id: MlsJoinIntent::composite_id(
                &setup.group_id,
                &rejoining.user.id,
                &rejoining.device_id,
            ),
            group_id: setup.group_id.clone(),
            user_id: rejoining.user.id.clone(),
            device_id: rejoining.device_id.clone(),
            key_package_ref: "rejoin-key-package".to_string(),
            signature: "rejoin-signature".to_string(),
            created_at: Timestamp::now_utc(),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .await
        .expect("the rejoin intent");
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            rejoining,
            MlsRemovalReason::Rejoin,
            "rejoin",
        )
        .await;

        // Rule 5 alone: off the list with no pending entry, removed by the
        // signer's device
        clear_pending_removals(db, &setup.group_id).await;
        assert_removal_stamped(
            &setup,
            owner,
            committer,
            off_list,
            MlsRemovalReason::OffList,
            "off_list",
        )
        .await;

        // The 409 body carries the winner's reasons, snake_case
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let winning = assert_lost(
            submit(
                &setup.harness,
                &committer.user,
                &committer.session,
                &setup.group_id,
                request(
                    &committer.device_id,
                    &setup.group_id,
                    group.current_epoch,
                    &ad,
                    vec![],
                    vec![],
                ),
            )
            .await,
            "a commit at the off_list epoch",
        );
        let wire = serde_json::to_value(&winning).expect("JSON");
        assert_eq!(
            wire["removed_reasons"],
            serde_json::json!([{
                "user_id": off_list.user.id,
                "device_id": off_list.device_id,
                "reason": "off_list"
            }])
        );
    }

    /// B48: when several rules admit one device the strongest is stamped,
    /// in the design §6.1 S2 order `pending_removal` > `rejoin` >
    /// `own_user` > `pending_device` > `revoked` > `idle` > `off_list`
    /// (stamped by the driver inside the commit transaction). Admission is
    /// unchanged: every one of these commits wins
    #[test]
    fn the_strongest_admitting_rule_is_stamped() {
        crate::util::test::rt().block_on(the_strongest_admitting_rule_is_stamped_case())
    }

    async fn the_strongest_admitting_rule_is_stamped_case() {
        let setup = setup(4).await;
        let db = setup.db();
        let owner = &setup.owner;
        let committer = &setup.members[0];
        let own_other = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x62)
            .await;
        let own_other = Party {
            user: committer.user.clone(),
            session: committer.session.clone(),
            device_id: own_other.device_id,
        };
        let own_rejoining = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x63)
            .await;
        let own_rejoining = Party {
            user: committer.user.clone(),
            session: committer.session.clone(),
            device_id: own_rejoining.device_id,
        };
        let pending_revoked = &setup.members[1];
        let pending_off_list = &setup.members[2];
        let off_list_revoked = &setup.members[3];
        assert_won(
            commit_next(
                &setup,
                owner,
                vec![
                    committer.device(),
                    own_other.device(),
                    own_rejoining.device(),
                    pending_revoked.device(),
                    pending_off_list.device(),
                    off_list_revoked.device(),
                ],
                vec![],
            )
            .await,
            "six Adds",
        );

        // own_user + revoked: the committer's own revoked device
        assert!(db
            .delete_e2ee_device(&committer.user.id, &own_other.device_id)
            .await
            .expect("revoke"));
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            &own_other,
            MlsRemovalReason::OwnUser,
            "own_user over revoked",
        )
        .await;

        // rejoin + own_user: the committer's own live device on its fresh
        // intent (the S2 order puts rejoin above own_user)
        db.upsert_mls_join_intent(&MlsJoinIntent {
            id: MlsJoinIntent::composite_id(
                &setup.group_id,
                &own_rejoining.user.id,
                &own_rejoining.device_id,
            ),
            group_id: setup.group_id.clone(),
            user_id: own_rejoining.user.id.clone(),
            device_id: own_rejoining.device_id.clone(),
            key_package_ref: "own-rejoin-key-package".to_string(),
            signature: "own-rejoin-signature".to_string(),
            created_at: Timestamp::now_utc(),
            generation: None,
            issued_at: None,
            protocol: None,
        })
        .await
        .expect("the rejoin intent");
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            &own_rejoining,
            MlsRemovalReason::Rejoin,
            "rejoin over own_user",
        )
        .await;

        // Two users unseated: both pending removal
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[
                        &owner.user.id,
                        &committer.user.id,
                        &off_list_revoked.user.id,
                    ],
                ),
            )
            .await;

        // pending_removal + revoked, by a non-signer
        assert!(db
            .delete_e2ee_device(&pending_revoked.user.id, &pending_revoked.device_id)
            .await
            .expect("revoke"));
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            pending_revoked,
            MlsRemovalReason::PendingRemoval,
            "pending_removal over revoked",
        )
        .await;

        // pending_removal + off_list, by the signer's device
        assert_removal_stamped(
            &setup,
            owner,
            committer,
            pending_off_list,
            MlsRemovalReason::PendingRemoval,
            "pending_removal over off_list",
        )
        .await;

        // revoked + off_list, by the signer's device, no pending entry
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    3,
                    FIXTURE_DEVICE_CAP,
                    &[&owner.user.id, &committer.user.id],
                ),
            )
            .await;
        clear_pending_removals(db, &setup.group_id).await;
        assert!(db
            .delete_e2ee_device(&off_list_revoked.user.id, &off_list_revoked.device_id)
            .await
            .expect("revoke"));
        assert_removal_stamped(
            &setup,
            owner,
            committer,
            off_list_revoked,
            MlsRemovalReason::Revoked,
            "revoked over off_list",
        )
        .await;
    }

    /// B48 with rule 3a: the §6.1 S2 order around `pending_device`, stamped
    /// by the transaction: `own_user` > `pending_device` > `revoked`, and
    /// `pending_removal` > `pending_device`. The route sends no reasons
    #[test]
    fn pending_device_is_stamped_in_the_s2_order() {
        crate::util::test::rt().block_on(pending_device_is_stamped_in_the_s2_order_case())
    }

    async fn pending_device_is_stamped_in_the_s2_order_case() {
        let setup = setup(3).await;
        let db = setup.db();
        let owner = &setup.owner;
        let committer = &setup.members[0];
        let own_other = setup
            .harness
            .new_e2ee_device(&committer.user, &Ulid::new().to_string(), 0x65)
            .await;
        let own_other = Party {
            user: committer.user.clone(),
            session: committer.session.clone(),
            device_id: own_other.device_id,
        };
        let pending_revoked = &setup.members[1];
        let pending_user = &setup.members[2];
        assert_won(
            commit_next(
                &setup,
                owner,
                vec![
                    committer.device(),
                    own_other.device(),
                    pending_revoked.device(),
                    pending_user.device(),
                ],
                vec![],
            )
            .await,
            "four Adds",
        );
        for party in [&own_other, pending_revoked, pending_user] {
            db.add_pending_device_removal(&party.user.id, &party.device_id, Timestamp::now_utc())
                .await
                .expect("the pending pass");
        }
        assert_eq!(
            db.fetch_mls_group(&setup.group_id)
                .await
                .expect("the group")
                .pending_device_removals
                .len(),
            3
        );

        // own_user + pending_device
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            &own_other,
            MlsRemovalReason::OwnUser,
            "own_user over pending_device",
        )
        .await;

        // pending_device + revoked, by a non-signer
        assert!(db
            .delete_e2ee_device(&pending_revoked.user.id, &pending_revoked.device_id)
            .await
            .expect("revoke"));
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            pending_revoked,
            MlsRemovalReason::PendingDevice,
            "pending_device over revoked",
        )
        .await;

        // pending_removal + pending_device: unseated by the owner
        setup
            .harness
            .put_seats_with_db(
                &setup.protected.channel,
                &setup.protected.owner_device.seat_list(
                    setup.channel_id(),
                    2,
                    FIXTURE_DEVICE_CAP,
                    &[&owner.user.id, &committer.user.id, &pending_revoked.user.id],
                ),
            )
            .await;
        assert_removal_stamped(
            &setup,
            committer,
            owner,
            pending_user,
            MlsRemovalReason::PendingRemoval,
            "pending_removal over pending_device",
        )
        .await;
    }

    /// B48: a Call commit never carries `removed_reasons`, even with a
    /// Remove: not on the stored row, not on its envelopes, not on the wire
    /// of the 409 body
    #[test]
    fn call_commits_carry_no_removed_reasons() {
        crate::util::test::rt().block_on(call_commits_carry_no_removed_reasons_case())
    }

    async fn call_commits_carry_no_removed_reasons_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session_a, user_a) = harness.new_user().await;
        let (_, session_b, user_b) = harness.new_user().await;
        let (_, session_c, user_c) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&user_a).await;
        harness.join_server(&server, &user_b).await;
        harness.join_server(&server, &user_c).await;
        let device_a = harness.new_e2ee_device(&user_a, &session_a.id, 0x72).await;
        let device_b = harness.new_e2ee_device(&user_b, &session_b.id, 0x73).await;
        let device_c = harness.new_e2ee_device(&user_c, &session_c.id, 0x74).await;
        let leaf_b = member_device(&user_b.id, &device_b.device_id);
        let members = vec![
            member_device(&user_a.id, &device_a.device_id),
            leaf_b.clone(),
            member_device(&user_c.id, &device_c.device_id),
        ];
        let group = MlsGroup {
            id: format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0),
            channel_id: channel.id().to_string(),
            open: true,
            created_by: members[0].clone(),
            created_at: Timestamp::now_utc(),
            current_epoch: 0,
            members,
            closed_at: None,
            superseded_by: None,
            kind: MlsGroupKind::Call,
            generation: None,
            seat_list_ad_sha256: None,
            pending_removals: vec![],
            member_added: vec![],
            pending_device_removals: vec![],
            signer_lost: None,
            rejoin_readd: vec![],
            history_visible_at_create: None,
        };
        assert!(matches!(
            db.create_mls_group(&group, None).await.expect("call group"),
            MlsGroupCreateOutcome::Created
        ));

        let call_commit =
            |device_id: &str, removed: Vec<v0::MlsMemberDevice>| v0::DataSubmitMlsCommit {
                device_id: device_id.to_string(),
                epoch: 1,
                commit: STANDARD_NO_PAD.encode(format!("opaque call commit {device_id}")),
                welcome: None,
                added: vec![],
                removed,
            };
        assert_won(
            submit(
                &harness,
                &user_a,
                &session_a,
                &group.id,
                call_commit(
                    &device_a.device_id,
                    vec![device_of(&user_b, &device_b.device_id)],
                ),
            )
            .await,
            "a Call commit removing B",
        );

        let stored = db
            .fetch_mls_commits_from(&group.id, 1, 1)
            .await
            .expect("commit read");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].removed, vec![leaf_b]);
        assert!(stored[0].removed_reasons.is_empty(), "{:?}", stored[0]);

        for (user, device) in [(&user_b, &device_b), (&user_c, &device_c)] {
            let envelopes = envelopes_of(&harness, &user.id, &device.device_id).await;
            assert_eq!(envelopes.len(), 1);
            assert!(
                envelopes[0].removed_reasons.is_empty(),
                "{:?}",
                envelopes[0]
            );
        }

        let winning = assert_lost(
            submit(
                &harness,
                &user_c,
                &session_c,
                &group.id,
                call_commit(&device_c.device_id, vec![]),
            )
            .await,
            "a racing Call commit",
        );
        assert_eq!(winning.removed.len(), 1);
        assert!(winning.removed_reasons.is_empty());
        let wire = serde_json::to_value(&winning).expect("JSON");
        assert!(wire.get("removed_reasons").is_none(), "{}", wire);
    }

    // ---------------------------------------------------------------------
    // Envelopes
    // ---------------------------------------------------------------------

    /// Text commit envelopes carry the declarations from the stored row;
    /// Welcomes carry none; the committer gets nothing
    #[test]
    fn text_commit_envelopes_carry_the_declarations() {
        crate::util::test::rt().block_on(text_commit_envelopes_carry_the_declarations_case())
    }

    async fn text_commit_envelopes_carry_the_declarations_case() {
        let setup = setup(2).await;
        let first = &setup.members[0];
        let second = &setup.members[1];
        let no_declarations = |envelope: &E2EEEnvelope| {
            envelope.committer.is_none()
                && envelope.added.is_empty()
                && envelope.removed.is_empty()
                && envelope.rejoin_intents.is_empty()
        };

        assert_won(
            commit_next(&setup, &setup.owner, vec![first.device()], vec![]).await,
            "the first Add",
        );
        let envelopes = envelopes_of(&setup.harness, &first.user.id, &first.device_id).await;
        assert_eq!(envelopes.len(), 1);
        assert_eq!(envelopes[0].content_type, E2EEContentType::MlsWelcome);
        assert!(no_declarations(&envelopes[0]), "{:?}", envelopes[0]);

        assert_won(
            commit_next(&setup, &setup.owner, vec![second.device()], vec![]).await,
            "the second Add",
        );
        let envelopes = envelopes_of(&setup.harness, &first.user.id, &first.device_id).await;
        let commit = envelopes
            .iter()
            .find(|envelope| envelope.content_type == E2EEContentType::MlsCommit)
            .expect("the commit envelope");
        assert_eq!(commit.epoch, Some(2));
        assert_eq!(commit.group_id.as_deref(), Some(setup.group_id.as_str()));
        assert_eq!(commit.sender_user_id, setup.owner.user.id);
        assert_eq!(commit.sender_device_id, setup.owner.device_id);
        assert_eq!(
            commit.committer,
            Some(member_device(&setup.owner.user.id, &setup.owner.device_id))
        );
        assert_eq!(
            commit.added,
            vec![member_device(&second.user.id, &second.device_id)]
        );
        assert!(commit.removed.is_empty());
        assert!(commit.rejoin_intents.is_empty());

        let envelopes = envelopes_of(&setup.harness, &second.user.id, &second.device_id).await;
        assert_eq!(envelopes.len(), 1);
        assert_eq!(envelopes[0].content_type, E2EEContentType::MlsWelcome);
        assert!(no_declarations(&envelopes[0]), "{:?}", envelopes[0]);

        assert!(
            envelopes_of(&setup.harness, &setup.owner.user.id, &setup.owner.device_id)
                .await
                .is_empty()
        );
    }

    /// The Call path keeps its envelopes: no declarations on a Call commit
    #[test]
    fn call_commit_envelopes_carry_no_declarations() {
        crate::util::test::rt().block_on(call_commit_envelopes_carry_no_declarations_case())
    }

    async fn call_commit_envelopes_carry_no_declarations_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session_a, user_a) = harness.new_user().await;
        let (_, session_b, user_b) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&user_a).await;
        harness.join_server(&server, &user_b).await;
        let device_a = harness.new_e2ee_device(&user_a, &session_a.id, 0x70).await;
        let device_b = harness.new_e2ee_device(&user_b, &session_b.id, 0x71).await;
        let members = vec![
            member_device(&user_a.id, &device_a.device_id),
            member_device(&user_b.id, &device_b.device_id),
        ];
        let group = MlsGroup {
            id: format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0),
            channel_id: channel.id().to_string(),
            open: true,
            created_by: members[0].clone(),
            created_at: Timestamp::now_utc(),
            current_epoch: 0,
            members,
            closed_at: None,
            superseded_by: None,
            kind: MlsGroupKind::Call,
            generation: None,
            seat_list_ad_sha256: None,
            pending_removals: vec![],
            member_added: vec![],
            pending_device_removals: vec![],
            signer_lost: None,
            rejoin_readd: vec![],
            history_visible_at_create: None,
        };
        assert!(matches!(
            db.create_mls_group(&group, None).await.expect("call group"),
            MlsGroupCreateOutcome::Created
        ));
        assert!(matches!(
            dispatch_group(db, &group.id).await,
            Ok(GroupDispatch::CallOrUnknown(Some(_)))
        ));

        assert_won(
            submit(
                &harness,
                &user_a,
                &session_a,
                &group.id,
                v0::DataSubmitMlsCommit {
                    device_id: device_a.device_id.clone(),
                    epoch: 1,
                    commit: STANDARD_NO_PAD.encode(b"opaque call commit"),
                    welcome: None,
                    added: vec![],
                    removed: vec![],
                },
            )
            .await,
            "a Call commit",
        );

        let envelopes = envelopes_of(&harness, &user_b.id, &device_b.device_id).await;
        assert_eq!(envelopes.len(), 1);
        assert_eq!(envelopes[0].content_type, E2EEContentType::MlsCommit);
        assert!(envelopes[0].committer.is_none());
        assert!(envelopes[0].added.is_empty());
        assert!(envelopes[0].removed.is_empty());
        assert!(envelopes[0].rejoin_intents.is_empty());

        // Nor a history visibility on its row (design 2.5 "S4": Text-only)
        let row = db
            .fetch_mls_commits_from(&group.id, 1, 1)
            .await
            .expect("commit read")
            .into_iter()
            .find(|row| row.epoch == 1)
            .expect("the Call row");
        assert_eq!(row.history_visible, None);

        // Nor added protocols, a Call Add included (R-WELCOME: Text-only)
        let (_, session_c, user_c) = harness.new_user().await;
        harness.join_server(&server, &user_c).await;
        let device_c = harness.new_e2ee_device(&user_c, &session_c.id, 0x72).await;
        assert_won(
            submit(
                &harness,
                &user_a,
                &session_a,
                &group.id,
                v0::DataSubmitMlsCommit {
                    device_id: device_a.device_id.clone(),
                    epoch: 2,
                    commit: STANDARD_NO_PAD.encode(b"opaque call add"),
                    welcome: Some(STANDARD_NO_PAD.encode(b"opaque call welcome")),
                    added: vec![device_of(&user_c, &device_c.device_id)],
                    removed: vec![],
                },
            )
            .await,
            "a Call Add",
        );
        let rows = db
            .fetch_mls_commits_from(&group.id, 1, 10)
            .await
            .expect("commit read");
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert!(row.added_protocols.is_empty(), "epoch {}", row.epoch);
        }
    }

    // ---------------------------------------------------------------------
    // The stored Welcome (S2-D29)
    // ---------------------------------------------------------------------

    /// A Text commit with Adds stores the request's Welcome on its row, and
    /// the Welcome route's read finds it; an Update stores none. The commit
    /// fetch and the 409 body of an identical resubmit never carry it
    #[test]
    fn the_welcome_is_stored_on_the_row_and_never_served() {
        crate::util::test::rt().block_on(the_welcome_is_stored_on_the_row_and_never_served_case())
    }

    async fn the_welcome_is_stored_on_the_row_and_never_served_case() {
        let setup = setup(1).await;
        let db = setup.db();
        let owner = &setup.owner;
        let member = &setup.members[0];
        let welcome = STANDARD_NO_PAD.encode(b"the one stored welcome of this test");
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let add = || v0::DataSubmitMlsCommit {
            welcome: Some(welcome.clone()),
            ..request(
                &owner.device_id,
                &setup.group_id,
                1,
                &ad,
                vec![member.device()],
                vec![],
            )
        };

        assert_won(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                add(),
            )
            .await,
            "an Add",
        );
        assert_eq!(
            stored_commit(&setup, 1).await.welcome.as_deref(),
            Some(welcome.as_str())
        );
        let found = db
            .fetch_mls_text_welcome(&setup.group_id, &member.user.id, &member.device_id)
            .await
            .expect("the Welcome read")
            .expect("the Welcome row");
        assert_eq!(found.epoch, 1);
        assert_eq!(found.welcome.as_deref(), Some(welcome.as_str()));

        assert_won(
            commit_next(&setup, owner, vec![], vec![]).await,
            "an Update",
        );
        assert_eq!(stored_commit(&setup, 2).await.welcome, None);

        let fetched = super::super::commits_fetch::fetch_commits(
            State::from(db),
            owner.user.clone(),
            owner.session.clone(),
            setup.group_id.clone(),
            0,
        )
        .await
        .expect("the owner is served")
        .into_inner();
        let wire = serde_json::to_value(&fetched).expect("JSON");
        let commits = wire["commits"].as_array().expect("the commits");
        assert_eq!(commits.len(), 2, "{}", wire);
        for commit in commits {
            assert!(commit.get("welcome").is_none(), "{}", wire);
        }
        assert!(!wire.to_string().contains(&welcome), "{}", wire);

        let winning = assert_lost(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                add(),
            )
            .await,
            "an identical resubmit",
        );
        let wire = serde_json::to_value(&winning).expect("JSON");
        assert!(wire.get("welcome").is_none(), "{}", wire);
        assert!(!wire.to_string().contains(&welcome), "{}", wire);
    }

    // ---------------------------------------------------------------------
    // S4: the history visibility (2.5 "S4") and the minimum text protocol
    // (S4 plan appendix (2) item 3)
    // ---------------------------------------------------------------------

    /// `party`'s stored join intent for the group, claiming `protocol`
    async fn store_intent(setup: &Setup, party: &Party, protocol: Option<u32>) {
        setup
            .db()
            .upsert_mls_join_intent(&MlsJoinIntent {
                protocol,
                ..rejoin_intent(setup, party, Timestamp::now_utc())
            })
            .await
            .expect("the join intent");
    }

    /// `party`'s expected `added_protocols` entry
    fn added_protocol(party: &Party, protocol: Option<u32>) -> MlsAddedProtocol {
        MlsAddedProtocol {
            user_id: party.user.id.clone(),
            device_id: party.device_id.clone(),
            protocol,
        }
    }

    #[track_caller]
    fn assert_outdated(error: &Error, case: &str) {
        assert!(
            matches!(
                error.error_type,
                ErrorType::ProtectedClientOutdated { min: 2 }
            ),
            "{}: {:?}",
            case,
            error
        );
        assert_route_refusal(error, case);
    }

    /// The `formats_v2` the v2 fixture needs
    async fn with_formats_v2() {
        revolt_config::overwrite_config(|settings| {
            settings.features.protected_channels.formats_v2 = true;
        })
        .await;
    }

    /// On a v2 list the Add of a device with no stored intent, with an
    /// intent without `protocol` or with protocol 1 is refused with
    /// `ProtectedClientOutdated { min: 2 }`, alone or after a protocol-2
    /// device, and nothing is written. Protocol 2 passes and the row records
    /// the `hidden` list. The identical resubmit gets its own row back
    /// although the Add consumed both intents: the existing row answers
    /// before the floor
    #[test]
    fn a_v2_list_refuses_the_add_of_an_older_client() {
        crate::util::test::rt().block_on(async {
            with_formats_v2().await;
            a_v2_list_refuses_the_add_of_an_older_client_case().await
        })
    }

    async fn a_v2_list_refuses_the_add_of_an_older_client_case() {
        let setup = setup_v2(2, SeatListHistory::Hidden).await;
        let db = setup.db();
        let owner = &setup.owner;
        let (older, current) = (&setup.members[0], &setup.members[1]);
        store_intent(&setup, current, Some(MIN_TEXT_PROTOCOL_V2 + 1)).await;

        for (case, intent) in [
            ("no intent", None),
            ("no protocol", Some(None)),
            ("protocol 1", Some(Some(1))),
        ] {
            if let Some(protocol) = intent {
                store_intent(&setup, older, protocol).await;
            }
            for (shape, added) in [
                ("alone", vec![older.device()]),
                ("after protocol 3", vec![current.device(), older.device()]),
            ] {
                let case = format!("{case}, {shape}");
                let error = refusal(commit_next(&setup, owner, added, vec![]).await, &case);
                assert_outdated(&error, &case);
            }
        }

        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        assert_eq!(group.current_epoch, 0);
        assert_eq!(group.members.len(), 1);
        assert!(db
            .fetch_mls_commits_from(&setup.group_id, 0, 10)
            .await
            .expect("commit read")
            .is_empty());
        for party in [older, current] {
            assert!(
                envelopes_of(&setup.harness, &party.user.id, &party.device_id)
                    .await
                    .is_empty()
            );
        }
        assert_eq!(
            db.fetch_mls_join_intents_for_group(&setup.group_id)
                .await
                .expect("intents")
                .len(),
            2
        );

        store_intent(&setup, older, Some(MIN_TEXT_PROTOCOL_V2)).await;
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let add = || {
            request(
                &owner.device_id,
                &setup.group_id,
                1,
                &ad,
                vec![older.device(), current.device()],
                vec![],
            )
        };
        assert_won(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                add(),
            )
            .await,
            "protocol 2",
        );
        let row = stored_commit(&setup, 1).await;
        assert_eq!(row.history_visible, Some(false));
        // R-WELCOME: each added device's protocol, from its intent
        assert_eq!(
            row.added_protocols,
            vec![
                added_protocol(older, Some(MIN_TEXT_PROTOCOL_V2)),
                added_protocol(current, Some(MIN_TEXT_PROTOCOL_V2 + 1)),
            ]
        );
        assert!(
            db.fetch_mls_join_intents_for_group(&setup.group_id)
                .await
                .expect("intents")
                .is_empty(),
            "the Add consumed both intents"
        );

        let winning = assert_lost(
            submit(
                &setup.harness,
                &owner.user,
                &owner.session,
                &setup.group_id,
                add(),
            )
            .await,
            "an identical resubmit",
        );
        assert_eq!(winning.epoch, 1);
        assert_eq!(winning.commit, add().commit);
    }

    /// 2.5 "S4": on a v2 `history: visible` list a Text row records
    /// `history_visible: true`, an Update and an Add alike
    #[test]
    fn a_v2_visible_list_stores_history_visible() {
        crate::util::test::rt().block_on(async {
            with_formats_v2().await;
            a_v2_visible_list_stores_history_visible_case().await
        })
    }

    async fn a_v2_visible_list_stores_history_visible_case() {
        let setup = setup_v2(1, SeatListHistory::Visible).await;
        let owner = &setup.owner;
        let member = &setup.members[0];
        assert_won(
            commit_next(&setup, owner, vec![], vec![]).await,
            "an Update",
        );
        store_intent(&setup, member, Some(MIN_TEXT_PROTOCOL_V2)).await;
        assert_won(
            commit_next(&setup, owner, vec![member.device()], vec![]).await,
            "an Add",
        );
        for epoch in [1, 2] {
            assert_eq!(
                stored_commit(&setup, epoch).await.history_visible,
                Some(true),
                "epoch {epoch}"
            );
        }
    }

    /// A v1 list is unchanged by the floor: the Adds of a device whose
    /// intent has no `protocol`, of one with no intent and of one claiming
    /// protocol 1 go through. The row records `history_visible: false` (a
    /// v1 list promised nothing, O-2) and each device's protocol as found
    /// (R-WELCOME: every Text Add)
    #[test]
    fn a_v1_list_adds_without_a_protocol() {
        crate::util::test::rt().block_on(a_v1_list_adds_without_a_protocol_case())
    }

    async fn a_v1_list_adds_without_a_protocol_case() {
        let setup = setup(3).await;
        assert!(!setup
            .db()
            .fetch_seat_list(setup.channel_id())
            .await
            .expect("seat list read")
            .expect("a seat list")
            .is_v2());
        let (no_protocol, no_intent, protocol_1) =
            (&setup.members[0], &setup.members[1], &setup.members[2]);
        store_intent(&setup, no_protocol, None).await;
        store_intent(&setup, protocol_1, Some(1)).await;
        assert_won(
            commit_next(
                &setup,
                &setup.owner,
                vec![
                    no_protocol.device(),
                    no_intent.device(),
                    protocol_1.device(),
                ],
                vec![],
            )
            .await,
            "S1 Adds on a v1 list",
        );
        let row = stored_commit(&setup, 1).await;
        assert_eq!(row.history_visible, Some(false));
        assert_eq!(
            row.added_protocols,
            vec![
                added_protocol(no_protocol, None),
                added_protocol(no_intent, None),
                added_protocol(protocol_1, Some(1)),
            ]
        );
    }

    /// The floor runs after access (6.1): a seated, bound member who cannot
    /// view the v2 channel gets the unknown-group answer for an Add the
    /// floor refuses a viewer
    #[test]
    fn a_non_viewer_gets_the_unknown_answer_before_the_protocol_floor() {
        crate::util::test::rt().block_on(async {
            with_formats_v2().await;
            a_non_viewer_gets_the_unknown_answer_before_the_protocol_floor_case().await
        })
    }

    async fn a_non_viewer_gets_the_unknown_answer_before_the_protocol_floor_case() {
        let setup = setup_v2(2, SeatListHistory::Hidden).await;
        let (hidden_from, older) = (&setup.members[0], &setup.members[1]);
        let error = refusal(
            commit_next(&setup, &setup.owner, vec![older.device()], vec![]).await,
            "the owner",
        );
        assert_outdated(&error, "the owner");

        deny_view(&setup, &hidden_from.user).await;
        let ad = current_ad(&setup.harness, setup.channel_id()).await;
        let unknown_group_id = format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0);
        let mut answers = Vec::new();
        for group_id in [&unknown_group_id, &setup.group_id] {
            let error = refusal(
                submit(
                    &setup.harness,
                    &hidden_from.user,
                    &hidden_from.session,
                    group_id,
                    request(
                        &hidden_from.device_id,
                        group_id,
                        1,
                        &ad,
                        vec![older.device()],
                        vec![],
                    ),
                )
                .await,
                group_id,
            );
            answers.push(serde_json::to_string(&error).expect("an error body"));
        }
        assert_eq!(answers[1], answers[0]);
        assert!(
            !answers[1].contains("ProtectedClientOutdated"),
            "{}",
            answers[1]
        );
    }

    /// The re-Add of an evicted device on a v2 list (S2-D32, ruling
    /// R-REJOIN): the rule-6 eviction consumes the device's rejoin intent
    /// (2.5 step 5) and records its `protocol` on the `rejoin_readd` entry,
    /// which the floor reads when the device has no intent. Protocol 2 is
    /// re-Added and recorded on the row from the entry; none and 1 are
    /// refused. A fresh intent wins over the entry: one without `protocol`
    /// is refused although the entry says 2, one claiming 3 re-Adds a
    /// device whose entry says none
    #[test]
    fn a_v2_rejoin_readd_takes_the_evicted_intents_protocol() {
        crate::util::test::rt().block_on(async {
            with_formats_v2().await;
            a_v2_rejoin_readd_takes_the_evicted_intents_protocol_case().await
        })
    }

    async fn a_v2_rejoin_readd_takes_the_evicted_intents_protocol_case() {
        let setup = setup_v2(5, SeatListHistory::Hidden).await;
        let db = setup.db();
        let committer = &setup.members[0];
        let (none, one, two, fresh) = (
            &setup.members[1],
            &setup.members[2],
            &setup.members[3],
            &setup.members[4],
        );
        add_through_the_transaction(&setup, &[committer, none, one, two, fresh]).await;

        for (party, protocol) in [
            (none, None),
            (one, Some(1)),
            (two, Some(MIN_TEXT_PROTOCOL_V2)),
            (fresh, Some(MIN_TEXT_PROTOCOL_V2)),
        ] {
            store_intent(&setup, party, protocol).await;
            assert_won(
                commit_next(&setup, committer, vec![], vec![party.device()]).await,
                "a rule-6 eviction",
            );
            let group = db
                .fetch_mls_group(&setup.group_id)
                .await
                .expect("the group");
            let entry = group
                .rejoin_readd
                .iter()
                .find(|entry| entry.user_id == party.user.id && entry.device_id == party.device_id)
                .expect("the eviction records the re-Add");
            assert_eq!(entry.protocol, protocol, "the entry keeps the protocol");
        }
        assert!(db
            .fetch_mls_join_intents_for_group(&setup.group_id)
            .await
            .expect("intents")
            .is_empty());

        store_intent(&setup, fresh, None).await;
        for (case, party) in [
            ("an entry without protocol", none),
            ("an entry with protocol 1", one),
            (
                "a fresh intent without protocol over an entry with 2",
                fresh,
            ),
        ] {
            let error = refusal(
                commit_next(&setup, committer, vec![party.device()], vec![]).await,
                case,
            );
            assert_outdated(&error, case);
        }

        let epoch = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group")
            .current_epoch;
        assert_won(
            commit_next(&setup, committer, vec![two.device()], vec![]).await,
            "an entry with protocol 2",
        );
        assert_eq!(
            stored_commit(&setup, epoch + 1).await.added_protocols,
            vec![added_protocol(two, Some(MIN_TEXT_PROTOCOL_V2))]
        );

        store_intent(&setup, none, Some(MIN_TEXT_PROTOCOL_V2 + 1)).await;
        assert_won(
            commit_next(&setup, committer, vec![none.device()], vec![]).await,
            "a fresh intent with protocol 3 over an entry without one",
        );
        assert_eq!(
            stored_commit(&setup, epoch + 2).await.added_protocols,
            vec![added_protocol(none, Some(MIN_TEXT_PROTOCOL_V2 + 1))]
        );
    }

    /// End to end with the join intent route (W2-JI): a member's v2 intent
    /// sent through the route with protocol 2 is stored with it, and the
    /// owner's Add of that device is accepted and records 2. An intent
    /// without `protocol` is refused by the route, stores nothing, and the
    /// Add of that device is then refused by the floor
    #[test]
    fn the_join_intent_routes_protocol_reaches_the_add() {
        crate::util::test::rt().block_on(async {
            with_formats_v2().await;
            the_join_intent_routes_protocol_reaches_the_add_case().await
        })
    }

    async fn the_join_intent_routes_protocol_reaches_the_add_case() {
        let setup = setup_v2(2, SeatListHistory::Hidden).await;
        let db = setup.db();
        let group = db
            .fetch_mls_group(&setup.group_id)
            .await
            .expect("the group");
        let generation = group.generation.expect("a Text group generation");
        let intent = |index: usize, protocol: Option<u32>| {
            let party = &setup.members[index];
            let signer = TestE2EEDevice::new(
                &party.user.id,
                &party.device_id,
                MEMBER_DEVICE_SEED + index as u8,
                &party.session.id,
            );
            let payload = TextJoinPayload {
                user_id: party.user.id.clone(),
                device_id: party.device_id.clone(),
                channel_id: group.channel_id.clone(),
                generation,
                group_id: group.id.clone(),
                key_package_ref: "kp".to_string(),
                issued_at: FIXTURE_ISSUED_AT,
            }
            .build()
            .expect("a text join payload");
            v0::DataMlsJoinIntent {
                device_id: party.device_id.clone(),
                key_package_ref: "kp".to_string(),
                signature: signer.sign(&payload),
                generation: Some(generation),
                issued_at: Some(FIXTURE_ISSUED_AT),
                protocol,
            }
        };
        // No SFU nodes: the Text path never lists
        let voice_client =
            revolt_database::voice::VoiceClient::new(std::collections::HashMap::new());
        let join = |index: usize, protocol: Option<u32>| {
            let party = &setup.members[index];
            super::super::join_intent::join_intent(
                State::from(db),
                State::from(&voice_client),
                party.user.clone(),
                party.session.clone(),
                setup.group_id.clone(),
                Json(intent(index, protocol)),
            )
        };
        let (current, older) = (&setup.members[0], &setup.members[1]);

        if let Err(error) = join(0, Some(MIN_TEXT_PROTOCOL_V2)).await {
            panic!("the protocol-2 intent: {:?}", error);
        }
        match join(1, None).await {
            Ok(_) => panic!("the intent without protocol was stored"),
            Err(error) => assert_outdated(&error, "the intent without protocol"),
        }

        assert_won(
            commit_next(&setup, &setup.owner, vec![current.device()], vec![]).await,
            "the Add after the route's protocol-2 intent",
        );
        assert_eq!(
            stored_commit(&setup, 1).await.added_protocols,
            vec![added_protocol(current, Some(MIN_TEXT_PROTOCOL_V2))]
        );
        let error = refusal(
            commit_next(&setup, &setup.owner, vec![older.device()], vec![]).await,
            "the Add after the refused intent",
        );
        assert_outdated(&error, "the Add after the refused intent");
    }

    /// Store `lengths.len()` envelopes for `party`'s device, each with a
    /// ciphertext of that many characters, past every limit
    async fn fill_mailbox(
        db: &Database,
        party: &Party,
        scope: Option<EnvelopeScope>,
        lengths: &[usize],
    ) {
        let rows: Vec<E2EEEnvelope> = lengths
            .iter()
            .map(|length| E2EEEnvelope {
                id: Ulid::new().to_string(),
                recipient_user_id: party.user.id.clone(),
                recipient_device_id: party.device_id.clone(),
                sender_user_id: "sender".to_string(),
                sender_device_id: "ab".repeat(16),
                protocol_version: E2EE_PROTOCOL_VERSION,
                sequence: 0,
                ciphertext: "A".repeat(*length),
                timestamp: Timestamp::now_utc(),
                content_type: E2EEContentType::Olm,
                group_id: None,
                epoch: None,
                committer: None,
                added: vec![],
                removed: vec![],
                rejoin_intents: vec![],
                removed_reasons: vec![],
                control: false,
                scope,
            })
            .collect();
        db.insert_e2ee_envelopes(&rows).await.expect("the rows");
    }

    /// The MLS envelopes waiting for `party`'s device: content type and
    /// scope, oldest first
    async fn waiting_mls(
        db: &Database,
        party: &Party,
    ) -> Vec<(E2EEContentType, Option<EnvelopeScope>)> {
        db.fetch_e2ee_envelopes(&party.user.id, &party.device_id, 4096)
            .await
            .expect("the mailbox")
            .into_iter()
            .filter(|envelope| envelope.content_type != E2EEContentType::Olm)
            .map(|envelope| (envelope.content_type, envelope.scope))
            .collect()
    }

    /// A call in another channel of the server, started by the owner's
    /// device: it adds `added`, and then commits once more, so that `added`
    /// is sent a Welcome and a commit
    async fn call_with(setup: &Setup, added: &Party) {
        let db = setup.db();
        let channel = setup.harness.new_channel(&setup.protected.server).await;
        let creator = member_device(&setup.owner.user.id, &setup.owner.device_id);
        let group = MlsGroup {
            id: format!("{:032x}{:032x}", Ulid::new().0, Ulid::new().0),
            channel_id: channel.id().to_string(),
            open: true,
            created_by: creator.clone(),
            created_at: Timestamp::now_utc(),
            current_epoch: 0,
            members: vec![creator],
            closed_at: None,
            superseded_by: None,
            kind: MlsGroupKind::Call,
            generation: None,
            seat_list_ad_sha256: None,
            pending_removals: vec![],
            member_added: vec![],
            pending_device_removals: vec![],
            signer_lost: None,
            rejoin_readd: vec![],
            history_visible_at_create: None,
        };
        assert!(matches!(
            db.create_mls_group(&group, None).await.expect("call group"),
            MlsGroupCreateOutcome::Created
        ));
        for (epoch, added) in [(1, vec![added.device()]), (2, vec![])] {
            assert_won(
                submit(
                    &setup.harness,
                    &setup.owner.user,
                    &setup.owner.session,
                    &group.id,
                    v0::DataSubmitMlsCommit {
                        device_id: setup.owner.device_id.clone(),
                        epoch,
                        commit: STANDARD_NO_PAD.encode(b"opaque call commit"),
                        welcome: (!added.is_empty())
                            .then(|| STANDARD_NO_PAD.encode(b"opaque welcome")),
                        added,
                        removed: vec![],
                    },
                )
                .await,
                "a call commit",
            );
        }
    }

    const TEXT_WELCOME: (E2EEContentType, Option<EnvelopeScope>) =
        (E2EEContentType::MlsWelcome, Some(EnvelopeScope::Text));
    const CALL_WELCOME: (E2EEContentType, Option<EnvelopeScope>) =
        (E2EEContentType::MlsWelcome, None);
    const CALL_COMMIT: (E2EEContentType, Option<EnvelopeScope>) =
        (E2EEContentType::MlsCommit, None);

    /// Both kinds of envelope a text commit queues are marked as text; those
    /// of a call are not marked at all.
    ///
    /// Control: dropping `scope` from the text path's `build`.
    #[test]
    fn text_envelopes_are_marked_and_call_envelopes_are_not() {
        crate::util::test::rt().block_on(async {
            let setup = Box::pin(setup(2)).await;
            let (first, second) = (&setup.members[0], &setup.members[1]);
            for added in [first, second] {
                assert_won(
                    commit_next(&setup, &setup.owner, vec![added.device()], vec![]).await,
                    "a text Add",
                );
            }
            assert_eq!(
                waiting_mls(setup.db(), first).await,
                [
                    TEXT_WELCOME,
                    (E2EEContentType::MlsCommit, Some(EnvelopeScope::Text))
                ]
            );
            assert_eq!(waiting_mls(setup.db(), second).await, [TEXT_WELCOME]);

            Box::pin(call_with(&setup, second)).await;
            assert_eq!(
                waiting_mls(setup.db(), second).await,
                [TEXT_WELCOME, CALL_WELCOME, CALL_COMMIT]
            );
        })
    }

    /// The text mailbox takes 448 envelopes: the last one that fits is
    /// queued, the next is skipped and the commit still wins. Rows of the
    /// ordinary mailbox, a full one of 512, take no room in it.
    ///
    /// Controls: the ordinary limit used for text (the skipped commit is
    /// queued); the count over both mailboxes (nothing is queued).
    #[test]
    fn the_text_mailbox_is_limited_by_count() {
        crate::util::test::rt().block_on(async {
            let setup = Box::pin(setup(2)).await;
            let (first, second) = (&setup.members[0], &setup.members[1]);
            fill_mailbox(setup.db(), first, None, &[4; 512]).await;
            fill_mailbox(setup.db(), first, Some(EnvelopeScope::Text), &[4; 447]).await;

            for added in [first, second] {
                assert_won(
                    commit_next(&setup, &setup.owner, vec![added.device()], vec![]).await,
                    "a text Add",
                );
            }
            assert_eq!(waiting_mls(setup.db(), first).await, [TEXT_WELCOME]);
            assert_eq!(waiting_mls(setup.db(), second).await, [TEXT_WELCOME]);
        })
    }

    /// The text mailbox takes 8 MiB: a Welcome that fits exactly is queued,
    /// the next envelope is skipped.
    ///
    /// Controls: the ordinary byte limit used for text; no byte check.
    #[test]
    fn the_text_mailbox_is_limited_by_bytes() {
        crate::util::test::rt().block_on(async {
            let setup = Box::pin(setup(2)).await;
            let (first, second) = (&setup.members[0], &setup.members[1]);
            let welcome = STANDARD_NO_PAD.encode(b"opaque welcome").len();
            let part = 2 * 1024 * 1024;
            fill_mailbox(
                setup.db(),
                first,
                Some(EnvelopeScope::Text),
                &[part, part, part, part - welcome],
            )
            .await;

            for added in [first, second] {
                assert_won(
                    commit_next(&setup, &setup.owner, vec![added.device()], vec![]).await,
                    "a text Add",
                );
            }
            assert_eq!(waiting_mls(setup.db(), first).await, [TEXT_WELCOME]);
        })
    }

    /// A text backlog above every limit, by count and by bytes, never makes
    /// a call's Welcome or commit skipped.
    ///
    /// Controls: `count_e2ee_envelopes` back in `deliver` fails the first
    /// case, `sum_e2ee_envelope_bytes` the second.
    #[test]
    fn a_text_backlog_never_skips_call_envelopes() {
        crate::util::test::rt().block_on(async {
            let setup = Box::pin(setup(2)).await;
            let by_count = &setup.members[0];
            let by_bytes = &setup.members[1];
            fill_mailbox(setup.db(), by_count, Some(EnvelopeScope::Text), &[4; 600]).await;
            // 34 MiB, in batches a single write can carry
            for _ in 0..17 {
                fill_mailbox(
                    setup.db(),
                    by_bytes,
                    Some(EnvelopeScope::Text),
                    &[2 * 1024 * 1024],
                )
                .await;
            }

            for party in [by_count, by_bytes] {
                Box::pin(call_with(&setup, party)).await;
                assert_eq!(
                    waiting_mls(setup.db(), party).await,
                    [CALL_WELCOME, CALL_COMMIT]
                );
            }
        })
    }

    /// The ordinary mailbox keeps its own limit: a full one still skips a
    /// call's envelopes, rows stored without a scope counted.
    ///
    /// Control: counting only rows whose scope is "ordinary", or no count.
    #[test]
    fn a_full_ordinary_mailbox_still_skips() {
        crate::util::test::rt().block_on(async {
            let setup = Box::pin(setup(1)).await;
            let member = &setup.members[0];
            fill_mailbox(setup.db(), member, None, &[4; 512]).await;
            Box::pin(call_with(&setup, member)).await;
            assert!(waiting_mls(setup.db(), member).await.is_empty());
        })
    }

    /// Two full mailboxes come out in one read of the size a connection
    /// takes, each row once.
    ///
    /// Control: a read limit below 960.
    #[test]
    fn two_full_mailboxes_drain_together() {
        crate::util::test::rt().block_on(async {
            let setup = Box::pin(setup(1)).await;
            let member = &setup.members[0];
            fill_mailbox(setup.db(), member, None, &[4; 512]).await;
            fill_mailbox(setup.db(), member, Some(EnvelopeScope::Text), &[4; 448]).await;

            let rows = setup
                .db()
                .fetch_e2ee_envelopes(&member.user.id, &member.device_id, 1024)
                .await
                .expect("the mailbox");
            let ids: std::collections::HashSet<&str> =
                rows.iter().map(|row| row.id.as_str()).collect();
            assert_eq!((rows.len(), ids.len()), (960, 960));
        })
    }
}
