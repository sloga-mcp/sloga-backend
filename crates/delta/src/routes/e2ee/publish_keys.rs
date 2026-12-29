use iso8601_timestamp::Timestamp;
use revolt_database::{
    e2ee_claim_lock, events::client::EventV1, is_valid_device_id, Database, E2EEIdentity,
    E2EEOneTimeKey, Session, User, ValidatedTicket, E2EE_PROTOCOL_VERSION,
    PROTECTED_SCOPE_TEXT_GROUP,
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

/// A device that signs back in clears its own `signer_lost`: for every
/// protected channel whose stored seat list this device signed (the list's
/// signature verifies under the key it just published) and whose open Text
/// group still holds its leaf and carries a mark naming it, while the user
/// holds an active seat there, the mark is cleared and the channel is told
/// its Text group changed (`clear_returned_signer_lost` states the
/// conditions; the driver decides them).
///
/// Run by every publication, first or not, once the identity row is stored
/// and before the one-time keys are: the clear requires that row, so a
/// device removed again in between clears nothing. A failure here never
/// fails the publish and is repaired by the next publication.
///
/// Cost: a user with no seat pays one indexed read, and one with no group
/// marked for this device one more. Only a marked group costs a
/// transaction, normally one attempt; under lasting write conflicts on
/// that group it is retried for at most the driver's retry budget (10 s,
/// the bound every seat-list write has) before the publish goes on.
async fn clear_returned_signer_lost(db: &Database, identity: &E2EEIdentity) {
    match db
        .clear_returned_signer_lost(
            &identity.user_id,
            &identity.device_id,
            &identity.ed25519_key,
        )
        .await
    {
        Ok(cleared) => {
            for channel_id in cleared {
                EventV1::ProtectedChannelChanged {
                    id: channel_id.clone(),
                    scope: vec![PROTECTED_SCOPE_TEXT_GROUP.to_string()],
                }
                .p(channel_id)
                .await;
            }
        }
        Err(error) => {
            revolt_config::capture_error(&error);
        }
    }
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

    // Both branches end here with the identity row stored: a first
    // publication and a republication alike clear this device's own
    // `signer_lost` where it is the same device that signed the list
    clear_returned_signer_lost(db, &identity).await;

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

#[cfg(test)]
mod tests {
    //! The returning signer's clear at key publication. Run under nextest
    //! (one process per test).

    use revolt_database::{
        events::client::EventV1, Account, Database, MlsGroup, MlsSignerLost, MlsSignerLostCause,
        Session, User, PROTECTED_SCOPE_TEXT_GROUP,
    };
    use rocket::http::{ContentType, Header, Status};

    use crate::routes::e2ee::tests::{mfa_ticket, TestDevice};
    use crate::util::test::{
        without_comments, without_whitespace, ProtectedChannel, TestE2EEDevice, TestHarness,
    };

    /// A protected channel whose list the owner's device signed, with its
    /// first Text group (the owner's device holds the only leaf)
    struct World {
        harness: TestHarness,
        account: Account,
        session: Session,
        owner: User,
        protected: ProtectedChannel,
        group_id: String,
    }

    async fn world() -> World {
        let harness = TestHarness::new().await;
        let (account, session, owner) = harness.new_user().await;
        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let group = harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;
        World {
            harness,
            account,
            session,
            owner,
            protected,
            group_id: group.id,
        }
    }

    async fn edit_group(db: &Database, group_id: &str, edit: impl FnOnce(&mut MlsGroup)) {
        match db {
            Database::Reference(reference) => {
                edit(
                    reference
                        .mls_groups
                        .lock()
                        .await
                        .get_mut(group_id)
                        .expect("the group"),
                );
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::doc;

                let collection = mongo.col::<MlsGroup>("mls_groups");
                let mut group = collection
                    .find_one(doc! { "_id": group_id })
                    .await
                    .expect("the group read")
                    .expect("the group");
                edit(&mut group);
                let result = collection
                    .replace_one(doc! { "_id": group_id }, &group)
                    .await
                    .expect("the group write");
                assert_eq!(result.matched_count, 1, "the group");
            }
        }
    }

    impl World {
        fn mark(&self) -> MlsSignerLost {
            MlsSignerLost {
                user_id: self.owner.id.clone(),
                device_id: self.protected.owner_device.device_id.clone(),
                cause: MlsSignerLostCause::DeviceRevoked,
                at: iso8601_timestamp::Timestamp::UNIX_EPOCH,
            }
        }

        /// Mark the open group as having lost the owner's signer device
        async fn set_mark(&self) {
            let mark = self.mark();
            edit_group(&self.harness.db, &self.group_id, |group| {
                group.signer_lost = Some(mark)
            })
            .await;
        }

        async fn stored_mark(&self) -> Option<MlsSignerLost> {
            self.harness
                .db
                .fetch_mls_group(&self.group_id)
                .await
                .expect("the group")
                .signer_lost
        }

        /// The signer device as the publish route sees it: its device id,
        /// its signing key and its stored Curve25519 key
        fn signer(&self) -> TestDevice {
            Self::publisher(&self.protected.owner_device, &self.protected.owner_device)
        }

        /// A publisher with `keys`' identity keys under `id`'s device id
        fn publisher(id: &TestE2EEDevice, keys: &TestE2EEDevice) -> TestDevice {
            TestDevice {
                signing_key: keys.signing_key.clone(),
                device_id: id.device_id.clone(),
                curve25519_key: keys.identity.curve25519_key.clone(),
            }
        }

        /// `PUT /e2ee/keys` from the owner's session, with a ticket when
        /// `first`
        async fn publish(&self, device: &TestDevice, first: bool) -> Status {
            let mut request = self
                .harness
                .client
                .put("/e2ee/keys")
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", self.session.token.clone()))
                .body(serde_json::to_string(&device.bundle(1)).expect("JSON"));
            if first {
                let ticket = mfa_ticket(&self.harness, &self.account.id).await;
                request = request.header(Header::new("X-MFA-Ticket", ticket));
            }
            request.dispatch().await.status()
        }

        async fn wait_for_text_group_change(&mut self) {
            let channel_id = self.protected.channel.id().to_string();
            self.harness
                .wait_for_event(&channel_id, |event| {
                    matches!(event, EventV1::ProtectedChannelChanged { id, scope }
                        if id == &channel_id
                            && *scope == vec![PROTECTED_SCOPE_TEXT_GROUP.to_string()])
                })
                .await;
        }
    }

    /// A republication by the device that signed the list clears its own
    /// mark and tells the channel its Text group changed. Control: drop the
    /// step from the republication branch.
    #[test]
    fn a_republication_by_the_signer_device_clears_its_mark() {
        crate::util::test::rt().block_on(Box::pin(async {
            let mut world = world().await;
            world.set_mark().await;

            assert_eq!(world.publish(&world.signer(), false).await, Status::Ok);
            assert_eq!(world.stored_mark().await, None);
            world.wait_for_text_group_change().await;

            // Again, with nothing to clear
            assert_eq!(world.publish(&world.signer(), false).await, Status::Ok);
            assert_eq!(world.stored_mark().await, None);
        }))
    }

    /// The signer's session ended (its identity row is gone) and it signs in
    /// again: its FIRST publication under the same key clears the mark and
    /// tells the channel. Control: drop the step from the first-publication
    /// branch.
    #[test]
    fn a_first_publication_by_the_returning_signer_clears_its_mark() {
        crate::util::test::rt().block_on(Box::pin(async {
            let mut world = world().await;
            assert!(world
                .harness
                .db
                .delete_e2ee_device(&world.owner.id, &world.protected.owner_device.device_id)
                .await
                .expect("the identity delete"));
            world.set_mark().await;

            assert_eq!(world.publish(&world.signer(), true).await, Status::Ok);
            assert_eq!(world.stored_mark().await, None);
            world.wait_for_text_group_change().await;
        }))
    }

    /// Another device registering under the signer's device id with another
    /// key is not the signer coming back: the mark stays. Control: match
    /// the device id alone.
    #[test]
    fn a_first_publication_under_another_key_leaves_the_mark() {
        crate::util::test::rt().block_on(Box::pin(async {
            let world = world().await;
            let signer = &world.protected.owner_device;
            assert!(world
                .harness
                .db
                .delete_e2ee_device(&world.owner.id, &signer.device_id)
                .await
                .expect("the identity delete"));
            world.set_mark().await;

            let other = TestE2EEDevice::new(&world.owner.id, &signer.device_id, 0x41, "");
            assert_eq!(
                world
                    .publish(&World::publisher(signer, &other), true)
                    .await,
                Status::Ok
            );
            assert_eq!(world.stored_mark().await, Some(world.mark()));
        }))
    }

    /// Both publication branches reach the step, after the identity row is
    /// stored and after the removed-device refusal: one call, behind the
    /// `if existing / else`, so a removed device id never gets there.
    #[test]
    fn the_clear_runs_once_for_both_branches_after_the_identity_is_stored() {
        let source = include_str!("publish_keys.rs");
        let route = &source[..source.find("#[cfg(test)]").expect("the test module")];
        let code = without_whitespace(&without_comments(route));
        let at = |needle: &str| {
            assert_eq!(code.matches(needle).count(), 1, "{}", needle);
            code.find(needle).expect("present")
        };

        // Spelled in two halves: other pins scan this whole file and count
        // these statements, so the test module must not spell them itself
        let replace = at(concat!("db.replace_e2ee_", "identity(&identity).await?;"));
        let removed = at(concat!("returnErr(create_error!(", "E2EEDeviceRemoved));"));
        let insert = at(concat!("db.insert_e2ee_", "identity(&identity).await?;"));
        let clear = at(concat!("clear_returned_signer_", "lost(db,&identity).await;"));
        let keys = at(concat!("db.insert_e2ee_one_time_", "keys(&one_time_keys).await?;"));
        assert!(replace < removed && removed < insert && insert < clear && clear < keys);
    }

    /// A clear that fails does not fail the publish, whose keys are stored,
    /// and the next publication repairs it. MONGODB only: the failure is a
    /// seat row of the owner whose `channel_id` cannot be read, which the
    /// reference driver cannot hold, so under REFERENCE this test asserts
    /// nothing. Control: return the clear's error from the route.
    #[test]
    fn a_failed_clear_does_not_fail_the_publish_and_the_next_one_repairs_it() {
        crate::util::test::rt().block_on(Box::pin(async {
            use revolt_database::mongodb::bson::{doc, Document};

            let mut world = world().await;
            let mongo = match &world.harness.db {
                Database::MongoDb(mongo) => mongo.clone(),
                Database::Reference(_) => return,
            };
            let seats = mongo.col::<Document>("channel_seats");
            world.set_mark().await;
            seats
                .insert_one(doc! {
                    "_id": "unreadable",
                    "user_id": &world.owner.id,
                    "channel_id": 5_i32
                })
                .await
                .expect("the unreadable seat row");

            assert_eq!(world.publish(&world.signer(), false).await, Status::Ok);
            assert_eq!(
                world.stored_mark().await,
                Some(world.mark()),
                "the failed clear left the mark"
            );

            seats
                .delete_one(doc! { "_id": "unreadable" })
                .await
                .expect("the row removed");
            assert_eq!(world.publish(&world.signer(), false).await, Status::Ok);
            assert_eq!(world.stored_mark().await, None);
            world.wait_for_text_group_change().await;
        }))
    }
}
