use iso8601_timestamp::Timestamp;
use revolt_database::{
    e2ee_claim_lock, events::client::EventV1, is_valid_device_id, Database, E2EEIdentity,
    E2EEOneTimeKey, Session, User, ValidatedTicket, E2EE_PROTOCOL_VERSION,
};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

use super::{MAX_KEY_ID_LENGTH, MAX_KEY_LENGTH, MAX_ONE_TIME_KEYS, MAX_SIGNATURE_LENGTH};

fn check_signed_key(key: &v0::E2EESignedKey) -> Result<()> {
    if key.key_id.is_empty()
        || key.key_id.len() > MAX_KEY_ID_LENGTH
        || key.key.len() > MAX_KEY_LENGTH
        || key.signature.len() > MAX_SIGNATURE_LENGTH
    {
        return Err(create_error!(FailedValidation {
            error: "invalid key encoding".to_string()
        }));
    }

    Ok(())
}

/// # Publish E2EE Keys
///
/// Publish (or replenish) the key bundle for one of the current user's
/// devices.
///
/// The first publication from a new device binds `(user, device_id)` and
/// requires a validated MFA ticket. Identity keys are immutable once bound —
/// republishing may only rotate the fallback key and add one-time keys; a
/// fresh identity requires revoking the device and enrolling a new one.
///
/// A first publication may carry `split_from` + `split_proof`: the install
/// leaves a device it shared with another install and becomes this new
/// device. The old device is unbound from this session, and its live-claim
/// lock released if this session holds it; it is not revoked. A
/// device id removed with `DELETE /e2ee/keys/{device}` cannot be published
/// again.
///
/// `features` is set by every publish, first or not: a publish without it
/// resets the stored value to 0. A non-zero value needs
/// `features_signature` by the device identity key.
///
/// All signatures are verified server-side as a hygiene check; clients MUST
/// still verify them on fetch — the server is outside the trust boundary.
#[openapi(tag = "E2EE")]
#[put("/keys", data = "<data>")]
pub async fn publish_keys(
    db: &State<Database>,
    user: User,
    session: Session,
    ticket: Option<ValidatedTicket>,
    data: Json<v0::DataPublishE2EEKeys>,
) -> Result<Json<v0::ResponsePublishE2EEKeys>> {
    super::require_e2ee_enabled().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let data = data.into_inner();
    let replace_one_time_keys = data.replace_one_time_keys;
    let split_from = data.split_from;
    let split_proof = data.split_proof;

    // Structural validation before any crypto
    if !is_valid_device_id(&data.device_id) {
        return Err(create_error!(FailedValidation {
            error: "device_id must be 128 bits of lowercase hex".to_string()
        }));
    }

    if data.protocol_version != E2EE_PROTOCOL_VERSION {
        return Err(create_error!(FailedValidation {
            error: format!("unsupported protocol version (expected {E2EE_PROTOCOL_VERSION})")
        }));
    }

    if data.ed25519_key.len() > MAX_KEY_LENGTH
        || data.curve25519_key.len() > MAX_KEY_LENGTH
        || data.signature.len() > MAX_SIGNATURE_LENGTH
        || data.one_time_keys.len() > MAX_ONE_TIME_KEYS
    {
        return Err(create_error!(FailedValidation {
            error: "invalid bundle encoding".to_string()
        }));
    }

    check_signed_key(&data.fallback_key)?;
    let mut seen_key_ids = std::collections::HashSet::new();
    for key in &data.one_time_keys {
        check_signed_key(key)?;
        if !seen_key_ids.insert(key.key_id.as_str()) {
            return Err(create_error!(FailedValidation {
                error: "duplicate one-time key ids".to_string()
            }));
        }
    }

    // Set by every publish: absent features store as 0, which carries no
    // signature (one sent with 0 is ignored). `identity.verify()` checks it
    let (features, features_signature) = match (data.features, data.features_signature) {
        (0, _) => (0, None),
        (features, Some(signature)) if signature.len() <= MAX_SIGNATURE_LENGTH => {
            (features, Some(signature))
        }
        _ => {
            return Err(create_error!(FailedValidation {
                error: "invalid features signature".to_string()
            }))
        }
    };

    let existing = db.fetch_e2ee_identity(&user.id, &data.device_id).await.ok();

    let mut identity = E2EEIdentity {
        id: E2EEIdentity::composite_id(&user.id, &data.device_id),
        // Scope is always the authenticated session's user — a session can
        // never touch another user's (or another device's) rows
        user_id: user.id.clone(),
        device_id: data.device_id.clone(),
        protocol_version: data.protocol_version,
        ed25519_key: data.ed25519_key,
        curve25519_key: data.curve25519_key,
        signature: data.signature,
        fallback_key: data.fallback_key.into(),
        previous_fallback_key: None,
        created_at: Timestamp::now_utc(),
        last_seen_at: Timestamp::now_utc(),
        last_session_id: session.id.clone(),
        features,
        features_signature,
    };

    // Verify the identity self-signature, fallback-key signature and
    // features signature; fails closed on any structural or signature error
    identity.verify()?;

    let one_time_keys: Vec<E2EEOneTimeKey> = data
        .one_time_keys
        .into_iter()
        .map(|key| E2EEOneTimeKey {
            id: E2EEOneTimeKey::composite_id(&user.id, &identity.device_id, &key.key_id),
            user_id: user.id.clone(),
            device_id: identity.device_id.clone(),
            key_id: key.key_id,
            key: key.key,
            signature: key.signature,
        })
        .collect();

    for key in &one_time_keys {
        key.verify(&identity)?;
    }

    if let Some(existing) = existing {
        // Republishing (fallback rotation / one-time-key replenishment)
        // requires the session bound to this device (design §8): a stolen
        // web token must not be able to re-upload previously-observed,
        // already-consumed public keys and wedge the device's peers
        existing.assert_bound_session(&session.id)?;

        // A split creates a device; it is never part of a republish
        if split_from.is_some() || split_proof.is_some() {
            return Err(create_error!(InvalidOperation));
        }

        // Identity keys are immutable per device: a differing key is a
        // substitution attempt (or a reinstall that must enroll fresh)
        if existing.ed25519_key != identity.ed25519_key
            || existing.curve25519_key != identity.curve25519_key
        {
            return Err(create_error!(FailedValidation {
                error: "identity keys are immutable; revoke this device and enroll a new one"
                    .to_string()
            }));
        }

        // Retain the previous fallback key across rotation so in-flight
        // prekey messages remain decryptable
        identity.created_at = existing.created_at;
        if existing.fallback_key.key_id != identity.fallback_key.key_id {
            identity.previous_fallback_key = Some(existing.fallback_key);
        } else {
            identity.previous_fallback_key = existing.previous_fallback_key;
        }

        db.replace_e2ee_identity(&identity).await?;

        // Key-backup restore (slice 5.5 §6.3): atomically replace this
        // device's server-side one-time keys. Honored ONLY on this
        // device-bound republish path AND ONLY with a non-empty batch (L3),
        // so a compromised webview cannot append the flag to strip a live
        // device's keys. Post-restore stale OTKs (their private halves died
        // with the old machine) become unclaimable; the fresh batch below is
        // inserted after the wipe.
        if replace_one_time_keys && !one_time_keys.is_empty() {
            db.delete_e2ee_one_time_keys(&user.id, &identity.device_id)
                .await?;
        }
    } else {
        // First publication from a new device requires MFA
        if ticket.is_none() {
            return Err(create_error!(InvalidToken));
        }

        // Split (multi-device D5): the old device, one of THIS user's rows,
        // must have signed the move to this device id and identity key from
        // this session (an unpadded standard base64 Ed25519 signature).
        // Every check runs before any write
        match (&split_from, &split_proof) {
            (None, None) => {}
            (Some(old_device_id), Some(proof)) => {
                let old = if is_valid_device_id(old_device_id) {
                    db.fetch_e2ee_identity(&user.id, old_device_id).await.ok()
                } else {
                    None
                };

                let verified = old.is_some_and(|old| {
                    old.verify_split_proof(
                        &identity.device_id,
                        &identity.ed25519_key,
                        &session.id,
                        proof,
                    )
                });

                if !verified {
                    return Err(create_error!(InvalidCredentials));
                }
            }
            (Some(_), None) => return Err(create_error!(InvalidCredentials)),
            (None, Some(_)) => return Err(create_error!(InvalidOperation)),
        }

        // A device id removed with `DELETE /e2ee/keys/{device}` stays
        // removed (multi-device D8); the install sets up a new device
        if db
            .is_e2ee_device_removed(&user.id, &identity.device_id)
            .await?
        {
            return Err(create_error!(E2EEDeviceRemoved));
        }

        if let Some(old_device_id) = &split_from {
            // Release the old device from this session only (one filtered
            // update, so a twin that re-bound it keeps its binding). A
            // failure writes nothing and fails the publish; the client
            // keeps the old device. A failed insert below leaves the old
            // row unbound, and this session's next claim of it rebinds it
            E2EEIdentity::unbind_session_if(db, &user.id, old_device_id, &session.id).await?;

            // ...and its live-claim lock (plan D4), iff this session holds
            // it: an acknowledgement for the old device then falls back to
            // the binding, `""`, and is refused. A twin's lock is left
            // alone. A Redis error is ignored (owner decision O4); the lock
            // then expires with its TTL
            let key = e2ee_claim_lock::lock_key(&user.id, old_device_id);
            if let Err(err) = e2ee_claim_lock::release_held_by_session(&key, &session.id).await {
                log::warn!(
                    "E2EE split left the old device's claim lock to its TTL: user={} device={} session={}: {}",
                    user.id,
                    old_device_id,
                    session.id,
                    err.0
                );
            }
        }

        // Uniqueness of (user_id, device_id) is index-enforced; a concurrent
        // duplicate publish loses the race here
        db.insert_e2ee_identity(&identity).await?;

        // The account now holds a device (`User.has_devices`). Best effort:
        // the device is stored, so a failed write never fails the publish
        if let Err(error) = E2EEIdentity::sync_has_devices(db, &user.id).await {
            revolt_config::capture_error(&error);
        }

        // Device-list changes are loud: notify the account's other devices
        // and DM peers
        E2EEIdentity::broadcast_device_change(
            db,
            &user.id,
            EventV1::E2EEDeviceCreate {
                user_id: user.id.clone(),
                device_id: identity.device_id.clone(),
                split_from: split_from.clone(),
            },
        )
        .await;

        // Same-session predecessor sweep (device-lifecycle fixes §2): a
        // first publication from this session proves any OTHER identity
        // row bound to the same session is a wiped predecessor store.
        // Best-effort; emits the existing loud delete events. A split's
        // old device is never one: the twin install still uses it
        E2EEIdentity::revoke_same_session_predecessors(
            db,
            &user.id,
            &session.id,
            &identity.device_id,
            split_from.as_deref(),
        )
        .await;
    }

    let current = db
        .count_e2ee_one_time_keys(&user.id, &identity.device_id)
        .await?;

    // Inserts upsert by key id, so a replenish reusing key ids replaces in
    // place — only genuinely new ids count toward the cap
    let key_ids: Vec<String> = one_time_keys
        .iter()
        .map(|key| key.key_id.clone())
        .collect();
    let already_stored = db
        .count_e2ee_one_time_keys_among(&user.id, &identity.device_id, &key_ids)
        .await?;

    if current + one_time_keys.len() as u64 - already_stored > MAX_ONE_TIME_KEYS as u64 {
        return Err(create_error!(FailedValidation {
            error: format!("at most {MAX_ONE_TIME_KEYS} one-time keys may be stored")
        }));
    }

    db.insert_e2ee_one_time_keys(&one_time_keys).await?;

    let one_time_key_count = db
        .count_e2ee_one_time_keys(&user.id, &identity.device_id)
        .await?;

    Ok(Json(v0::ResponsePublishE2EEKeys { one_time_key_count }))
}
