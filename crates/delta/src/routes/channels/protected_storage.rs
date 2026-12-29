//! File storage of a protected channel (S3 plan 2.7, design 7.7.16): what
//! the storage meter shows, and the owner's release of the uploads under
//! way (Phase 4 slice 2, OD-R5-12). The files themselves are autumn's
//! (`protected_blobs.rs`); these routes answer its fetch route's refusals,
//! in its order, so a caller who may not fetch a file learns nothing here.
//!
//! All channels of a Protected server share one storage (`PoolKey`). There
//! the numbers are the server's, and only the owner sees them: a member who
//! can't view one of the channels must not see its files come and go in a
//! total.

use revolt_config::ProtectedChannelFeatures;
use revolt_database::{
    iso8601_timestamp::Timestamp,
    protected_storage_quota, release_day,
    util::{protected_access::seat_holder_lacks_access, reference::Reference},
    ChannelEntitlement, Database, MlsGroupKind, PoolKey, ProtectedChannelStorage, Session, User,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use schemars::JsonSchema;
use serde::Serialize;

use crate::routes::mls::{require_protected_available, require_seated};

/// Most entries of the per-member breakdown
const MEMBERS_LIMIT: i64 = 100;

/// # Fetch Protected Storage
///
/// How much file storage a protected channel uses, in bytes (design
/// 7.7.16): stored files, uploads under way, the allowance and the most one
/// uploader may hold. Of the channel as a whole, never of one member.
///
/// In a Protected server all channels share one storage. The owner gets its
/// numbers; everyone else gets their own: `used` is what they hold, uploads
/// under way included, and both limits are the most they may hold.
///
/// Seated members, from a device in the channel's text group: the checks
/// and answers of the file routes. Every access miss is the same 404.
#[openapi(tag = "E2EE")]
#[get("/<target>/protected_storage")]
pub async fn fetch_protected_storage(
    db: &State<Database>,
    user: User,
    session: Session,
    target: Reference<'_>,
) -> Result<Json<v0::ResponseProtectedStorage>> {
    let settings = files_gate().await?;
    let access = authorize(db, &user, &session, target.id, Caller::Seated).await?;

    let storage = db.fetch_protected_pool_storage(&access.place.pool).await?;
    let reading = storage_reading(
        &storage,
        settings.storage_per_slot_bytes,
        access.entitlement.slot_cap,
        settings.storage_max_share_pct,
    )?;
    if access.place.sees_the_whole() {
        return Ok(Json(reading));
    }

    let own = db
        .fetch_protected_pool_uploader_bytes(&access.place.pool, &user.id)
        .await?;
    own_reading(own, reading.share_limit).map(Json)
}

/// # Fetch Protected Storage By Member
///
/// The bytes of each uploader's files in sent messages of a protected
/// channel (design 7.7.16), largest first, at most 100 uploaders. Uploads
/// under way are not in it (the share limit still counts them). Uploaders
/// who lost their seat are listed too. Rows the server cannot trust are
/// left out, and then `partial` is `true`. In a Protected server the list is
/// of all its channels, and it is answered whatever the state of the grant.
///
/// The server owner only, who must also pass the checks of the storage
/// route. Anyone else gets its 404.
#[openapi(tag = "E2EE")]
#[get("/<target>/protected_storage/members")]
pub async fn fetch_protected_storage_members(
    db: &State<Database>,
    user: User,
    session: Session,
    target: Reference<'_>,
) -> Result<Json<v0::ResponseProtectedStorageMembers>> {
    files_gate().await?;
    let place = authorize_access(db, &user, &session, target.id, Caller::Owner).await?;
    if let PoolKey::Channel(_) = &place.pool {
        live_entitlement(db, &place).await?;
    }

    let (rows, skipped) = db
        .fetch_protected_pool_storage_by_uploader(&place.pool, MEMBERS_LIMIT)
        .await?;
    if skipped > 0 {
        log::warn!(
            "PROTECTED_STORAGE_MEMBERS_SKIPPED channel={} skipped={skipped}",
            place.pool.counter_id()
        );
    }
    let members = rows
        .into_iter()
        .map(|(user_id, bytes)| v0::ProtectedStorageMember { user_id, bytes })
        .collect();
    Ok(Json(v0::ResponseProtectedStorageMembers {
        members,
        // A list with rows left out never passes for a complete one
        partial: (skipped > 0).then_some(true),
    }))
}

/// # Released Protected Uploads
#[derive(Serialize, JsonSchema, Debug)]
pub struct ResponseProtectedStorageReleased {
    /// How many uploads under way were stopped
    pub released: u64,
}

/// # Release Protected Uploads
///
/// Stop every large upload under way in a protected channel (Phase 4 slice
/// 2, OD-R5-12) and give its reserved storage back. The bytes of each one
/// count toward its uploader's daily release cap, so an uploader whose
/// uploads keep being released cannot start new ones for the rest of the
/// day. Uploads under a legal hold, small uploads and sent files are not
/// touched. Answers how many were released and names nobody.
///
/// The server owner only, who must also pass the access checks of the
/// storage route. Anyone else gets its 404. Unlike the storage routes it
/// answers on a frozen or deleted channel, or one with no entitlement:
/// releasing only gives storage back. In a Protected server it stops the
/// uploads in all its channels.
#[openapi(tag = "E2EE")]
#[post("/<target>/protected_storage/release_pending")]
pub async fn release_pending_protected_uploads(
    db: &State<Database>,
    user: User,
    session: Session,
    target: Reference<'_>,
) -> Result<Json<ResponseProtectedStorageReleased>> {
    // Not gated on `[features.e2ee_attachments]`: what was reserved while
    // it was on stays releasable after it is turned off
    files_gate().await?;
    // Steps 2 to 5 and the owner check, but not step 6 (the entitlement):
    // a release only gives bytes back, so the owner of a stopped channel
    // can still stop the uploads that hold its storage (wave-2 audit)
    let place = authorize_access(db, &user, &session, target.id, Caller::Owner).await?;

    let released = db
        .release_chunked_protected_reservations_for_pool(
            &place.pool,
            release_day(&Timestamp::now_utc()),
        )
        .await?;
    log::info!(
        "PROTECTED_STORAGE_RELEASE_PENDING channel={} released={released}",
        place.pool.counter_id()
    );
    Ok(Json(ResponseProtectedStorageReleased { released }))
}

/// The one answer of every access miss
fn not_found() -> Error {
    create_error!(NotFound)
}

/// A read that found nothing is an access miss like any other
fn or_miss<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| match error.error_type {
        ErrorType::NotFound => not_found(),
        _ => error,
    })
}

/// Steps 1 and 1b of the file routes: the text plane's kill switch, then
/// the files flag. Before any channel is read, so it answers everyone alike.
async fn files_gate() -> Result<ProtectedChannelFeatures> {
    require_protected_available().await?;
    let settings = revolt_config::config().await.features.protected_channels;
    if !settings.attachments {
        return Err(create_error!(FeatureDisabled {
            feature: "protected_attachments".to_string()
        }));
    }

    Ok(settings)
}

/// Step 2: the E2EE device this session is bound to. A bot has none.
async fn bound_device_id(db: &Database, user: &User, session: &Session) -> Result<String> {
    if user.bot.is_some() || session.user_id != user.id {
        return Err(create_error!(NotAuthenticated));
    }

    db.fetch_e2ee_identities(&user.id)
        .await?
        .into_iter()
        .find(|identity| identity.last_session_id == session.id)
        .map(|identity| identity.device_id)
        .ok_or_else(|| create_error!(NotAuthenticated))
}

/// Who a route answers, past the checks they all share
#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    /// Any seated member
    Seated,
    /// The server owner
    Owner,
}

/// The channel a caller passed the access checks of
struct Place {
    channel_id: String,
    /// Whose storage it uses. From the server, so it is the same once the
    /// entitlement is gone
    pool: PoolKey,
    /// Whether the caller owns the server, by id
    is_owner: bool,
}

impl Place {
    /// Whether the caller sees the numbers of the whole storage
    fn sees_the_whole(&self) -> bool {
        match self.pool {
            PoolKey::Channel(_) => true,
            PoolKey::Server(_) => self.is_owner,
        }
    }
}

/// A caller that passed every check
struct Access {
    place: Place,
    /// Active or Grace
    entitlement: ChannelEntitlement,
}

/// Steps 2 to 6 of the file routes' fetch: `authorize_access`, then the
/// entitlement
async fn authorize(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    caller: Caller,
) -> Result<Access> {
    let place = authorize_access(db, user, session, channel_id, caller).await?;
    let entitlement = live_entitlement(db, &place).await?;
    Ok(Access { place, entitlement })
}

/// Step 6. A missing entitlement refuses, unlike the send's gate
async fn live_entitlement(db: &Database, place: &Place) -> Result<ChannelEntitlement> {
    db.fetch_channel_entitlement(&place.channel_id)
        .await?
        .filter(|entitlement| entitlement.allows_text_traffic())
        .ok_or_else(|| create_error!(ProtTankFrozen))
}

/// Steps 2 to 5 of the file routes' fetch, and the owner check after them;
/// the channel and its storage. Steps 3 to 5 and the owner check all miss
/// with the same `NotFound`: a protected server text channel, access to it
/// (the seat reconciler's predicate: no bot, no staff), an active seat, and
/// the calling device in the open Text group.
async fn authorize_access(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    caller: Caller,
) -> Result<Place> {
    // 2
    let device_id = bound_device_id(db, user, session).await?;

    // 3. A protected server text channel
    let channel = or_miss(db.fetch_channel(channel_id).await)?;
    if !channel.is_protected() {
        return Err(not_found());
    }
    let Some(server_id) = channel.server() else {
        return Err(not_found());
    };
    let server = or_miss(db.fetch_server(server_id).await)?;

    // 4. Access and an active seat
    let member = or_miss(db.fetch_member(&server.id, &user.id).await)?;
    if seat_holder_lacks_access(db, Some(user), Some(&member), &channel, &server).await {
        return Err(not_found());
    }
    require_seated(db, channel.id(), &user.id)
        .await
        .map_err(|error| match error.error_type {
            ErrorType::NotSeated => not_found(),
            _ => error,
        })?;

    // 5. The device is in the open Text group
    let in_group = db
        .fetch_open_mls_group_for_channel(channel.id(), MlsGroupKind::Text)
        .await?
        .is_some_and(|group| group.has_member(&user.id, &device_id));
    if !in_group {
        return Err(not_found());
    }

    // The owner: the hard id check of the seat-list write (4.3 step 2),
    // never the permission calculus, which grants everything to staff
    let is_owner = server.owner == user.id;
    if caller == Caller::Owner && !is_owner {
        return Err(not_found());
    }

    Ok(Place {
        channel_id: channel.id().to_string(),
        pool: PoolKey::of_channel(&server, channel.id()),
        is_owner,
    })
}

/// The limits of a reservation beside the counters it starts from. A value
/// it would not trust is an error and never a number: the meter then shows
/// nothing, and the recount heals a corrupt counter.
fn storage_reading(
    storage: &ProtectedChannelStorage,
    per_slot_bytes: i64,
    slot_cap: u32,
    max_share_pct: u8,
) -> Result<v0::ResponseProtectedStorage> {
    let untrusted = || create_error!(InternalError);
    // A refused limit is a broken config, a server bug like on the upload
    let quota = protected_storage_quota(per_slot_bytes, slot_cap, storage, max_share_pct)
        .map_err(|_| untrusted())?;
    let (Some(allowance), Some(share_limit)) = (quota.total_allowance, quota.max_share) else {
        return Err(untrusted());
    };
    if storage.used < 0 || storage.reserved < 0 || allowance < 0 {
        return Err(untrusted());
    }

    Ok(v0::ResponseProtectedStorage {
        used: storage.used,
        reserved: storage.reserved,
        allowance,
        share_limit,
    })
}

/// What a member who is not the owner reads of a Protected server's storage:
/// the numbers a refused upload of theirs names. The reservation counts
/// uploads under way into them, so they are in `used` and `reserved` is 0.
fn own_reading(own: i64, share_limit: i64) -> Result<v0::ResponseProtectedStorage> {
    if own < 0 {
        return Err(create_error!(InternalError));
    }
    Ok(v0::ResponseProtectedStorage {
        used: own,
        reserved: 0,
        allowance: share_limit,
        share_limit,
    })
}

#[cfg(test)]
mod tests {
    //! Run under nextest (one process per test): every route test sets the
    //! files flag with `overwrite_config`, which works once per process.

    use revolt_database::{
        iso8601_timestamp::{Duration, Timestamp},
        protected_slot_allowance, release_day, BotInformation, ChannelEntitlementState, Database,
        MlsGroup, MlsMemberDevice, PartialChannel, PartialUser, PoolKey,
        ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob,
        ProtectedChannelStorage, Session, User,
    };
    use revolt_models::v0;
    use revolt_permissions::{ChannelPermission, OverrideField};
    use revolt_result::{ErrorType, Result};
    use rocket::http::{Header, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::{own_reading, storage_reading, MEMBERS_LIMIT};
    use crate::routes::mls::text::text_group_id;
    use crate::util::test::{
        ProtectedChannel, TestE2EEDevice, TestHarness, FIXTURE_SLOT_CAP, MEMBER_DEVICE_SEED,
    };

    /// Key seeds of the callers who are neither the owner nor the member
    const OTHER_DEVICE_SEED: u8 = 0x40;
    const THIRD_DEVICE_SEED: u8 = 0x60;
    const BOT_DEVICE_SEED: u8 = 0xa0;
    /// Key seeds of devices bound to a second session of the member and of
    /// the owner
    const MEMBER_SECOND_DEVICE_SEED: u8 = 0xc0;
    const OWNER_SECOND_DEVICE_SEED: u8 = 0xe0;

    /// A protected channel the fixture never made: its rows are raw
    const OTHER_CHANNEL: &str = "01PROTOTHERCHANNEL0000000Z";

    const PER_SLOT: i64 = 1_000;
    const EXTRA: i64 = 500;
    /// `PER_SLOT` x `FIXTURE_SLOT_CAP` + `EXTRA`
    const ALLOWANCE: i64 = 10_500;

    /// E2EE as given, the files flag as given, small numbers
    async fn configure(e2ee: bool, attachments: bool, share_pct: u8) {
        revolt_config::overwrite_config(move |settings| {
            settings.features.e2ee_enabled = e2ee;
            let protected = &mut settings.features.protected_channels;
            protected.attachments = attachments;
            protected.storage_per_slot_bytes = PER_SLOT;
            protected.storage_max_share_pct = share_pct;
        })
        .await;
    }

    /// A protected channel seating the owner and one member, with a bound
    /// device each, both in its Text group
    struct Fixture {
        harness: TestHarness,
        protected: ProtectedChannel,
        owner: User,
        owner_session: Session,
        member: User,
        member_session: Session,
        member_device: TestE2EEDevice,
    }

    async fn fixture() -> Fixture {
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let protected = harness
            .new_protected_channel(&owner, &owner_session, &[&member])
            .await;
        let member_device = harness
            .new_e2ee_device(&member, &member_session.id, MEMBER_DEVICE_SEED)
            .await;
        harness
            .new_text_group(&protected.channel, &protected.owner_device, 0, None)
            .await;

        let fixture = Fixture {
            harness,
            protected,
            owner,
            owner_session,
            member,
            member_session,
            member_device,
        };
        fixture.add_to_group(&fixture.member_device).await;
        fixture
    }

    impl Fixture {
        fn channel_id(&self) -> &str {
            self.protected.channel.id()
        }

        fn storage_path(&self) -> String {
            format!("/channels/{}/protected_storage", self.channel_id())
        }

        fn members_path(&self) -> String {
            format!("/channels/{}/protected_storage/members", self.channel_id())
        }

        fn release_path(&self) -> String {
            release_path(self.channel_id())
        }

        async fn get(&self, session: &Session, path: &str) -> (Status, String) {
            let response = self
                .harness
                .client
                .get(path.to_string())
                .header(Header::new("x-session-token", session.token.clone()))
                .dispatch()
                .await;
            let status = response.status();
            (status, response.into_string().await.unwrap_or_default())
        }

        async fn post(&self, session: &Session, path: &str) -> (Status, String) {
            let response = self
                .harness
                .client
                .post(path.to_string())
                .header(Header::new("x-session-token", session.token.clone()))
                .dispatch()
                .await;
            let status = response.status();
            (status, response.into_string().await.unwrap_or_default())
        }

        /// The 200 body of the storage route
        async fn reading(&self, session: &Session) -> Value {
            let answer = self.get(session, &self.storage_path()).await;
            assert_eq!(answer.0, Status::Ok, "{:?}", answer);
            body(&answer)
        }

        /// Change the stored Text group, raw
        async fn edit_group(&self, edit: impl FnOnce(&mut MlsGroup)) {
            let id = text_group_id(self.channel_id(), 0);
            let mut group = self
                .harness
                .db
                .fetch_mls_group(&id)
                .await
                .expect("the group");
            edit(&mut group);
            match &self.harness.db {
                Database::Reference(reference) => {
                    reference.mls_groups.lock().await.insert(id, group);
                }
                Database::MongoDb(mongo) => {
                    use revolt_database::mongodb::bson::doc;

                    let result = mongo
                        .col::<MlsGroup>("mls_groups")
                        .replace_one(doc! { "_id": &id }, &group)
                        .await
                        .expect("the group write");
                    assert_eq!(result.matched_count, 1);
                }
            }
        }

        async fn add_to_group(&self, device: &TestE2EEDevice) {
            let device = MlsMemberDevice {
                user_id: device.user_id.clone(),
                device_id: device.device_id.clone(),
            };
            self.edit_group(|group| group.members.push(device)).await;
        }

        async fn remove_from_group(&self, device: &TestE2EEDevice) {
            self.edit_group(|group| {
                let before = group.members.len();
                group
                    .members
                    .retain(|member| member.device_id != device.device_id);
                assert_eq!(group.members.len() + 1, before);
            })
            .await;
        }

        /// Write the channel's storage document, raw
        async fn store_counters(&self, used: i64, reserved: i64) {
            let row = ProtectedChannelStorage {
                used,
                reserved,
                extra_bytes: EXTRA,
                version: 1,
                ..ProtectedChannelStorage::empty(self.channel_id())
            };
            match &self.harness.db {
                Database::Reference(reference) => {
                    reference
                        .protected_channel_storage
                        .lock()
                        .await
                        .insert(row.id.clone(), row);
                }
                Database::MongoDb(mongo) => {
                    mongo
                        .col::<ProtectedChannelStorage>("protected_channel_storage")
                        .insert_one(&row)
                        .await
                        .expect("the storage write");
                }
            }
        }

        /// Set the entitlement's state, or delete it (`None`), raw: only the
        /// tank's transactions change it
        async fn set_entitlement(&self, state: Option<ChannelEntitlementState>) {
            let channel_id = self.channel_id();
            let expected = state.clone();
            match &self.harness.db {
                Database::Reference(reference) => {
                    let mut entitlements = reference.channel_entitlements.lock().await;
                    let id = entitlements
                        .values()
                        .find(|entitlement| entitlement.channel_id == channel_id)
                        .map(|entitlement| entitlement.id.clone())
                        .expect("an entitlement");
                    match state {
                        Some(state) => {
                            entitlements.get_mut(&id).expect("an entitlement").state = state;
                        }
                        None => {
                            entitlements.remove(&id);
                        }
                    }
                }
                Database::MongoDb(mongo) => {
                    use revolt_database::mongodb::bson::{doc, to_bson, Document};

                    let collection = mongo.col::<Document>("channel_entitlements");
                    match state {
                        Some(state) => {
                            collection
                                .update_one(
                                    doc! { "channel_id": channel_id },
                                    doc! { "$set": { "state": to_bson(&state).expect("a state") } },
                                )
                                .await
                                .expect("raw state write");
                        }
                        None => {
                            collection
                                .delete_one(doc! { "channel_id": channel_id })
                                .await
                                .expect("raw delete");
                        }
                    }
                }
            }

            let stored = self
                .harness
                .db
                .fetch_channel_entitlement(channel_id)
                .await
                .expect("entitlement read");
            assert_eq!(stored.map(|entitlement| entitlement.state), expected);
        }

        fn blob(&self, uploader_user_id: &str, size: i64) -> ProtectedChannelBlob {
            let id = Ulid::new().to_string();
            let now = Timestamp::now_utc();
            ProtectedChannelBlob {
                path: ProtectedChannelBlob::object_path(self.channel_id(), &id),
                id,
                channel_id: self.channel_id().to_string(),
                server_id: self.protected.server.id.clone(),
                uploader_user_id: uploader_user_id.to_string(),
                uploader_device_id: self.member_device.device_id.clone(),
                size,
                bucket_id: "attachments".to_string(),
                chunked: false,
                state: ProtectedBlobState::Reserved,
                message_id: None,
                deleted_reason: None,
                held: false,
                reserved_until: None,
                created_at: now,
                updated_at: now,
                pool: None,
            }
        }

        /// Reserve as the upload route does: the per-slot allowance of the
        /// stored entitlement (the driver adds the extra storage itself).
        /// Returns the blob id.
        async fn reserve(&self, uploader: &str, size: i64, share_pct: u8) -> Result<String> {
            let blob = self.blob(uploader, size);
            let allowance =
                protected_slot_allowance(PER_SLOT, self.protected.entitlement.slot_cap)?;
            self.harness
                .db
                .insert_protected_blob_reserved(&blob, allowance, share_pct)
                .await?;
            Ok(blob.id)
        }

        /// A chunked upload's row, live for an hour
        fn chunked_blob(&self, uploader_user_id: &str, size: i64) -> ProtectedChannelBlob {
            let until = Timestamp::now_utc()
                .checked_add(Duration::hours(1))
                .expect("an hour from now");
            ProtectedChannelBlob {
                chunked: true,
                reserved_until: Some(until),
                ..self.blob(uploader_user_id, size)
            }
        }

        /// Reserve a chunked row as the chunked create does. Returns the
        /// blob id.
        async fn reserve_chunked(&self, uploader: &str, size: i64) -> String {
            let blob = self.chunked_blob(uploader, size);
            let allowance = protected_slot_allowance(PER_SLOT, self.protected.entitlement.slot_cap)
                .expect("the allowance");
            self.harness
                .db
                .insert_protected_blob_reserved(&blob, allowance, 100)
                .await
                .expect("the chunked reservation");
            blob.id
        }

        /// The stored row `id` of `channel_id`, whatever its state
        async fn stored_blob(&self, channel_id: &str, id: &str) -> ProtectedChannelBlob {
            self.harness
                .db
                .fetch_protected_blob(channel_id, id)
                .await
                .expect("the row")
        }

        /// The channel's `reserved` counter
        async fn reserved(&self) -> i64 {
            self.harness
                .db
                .fetch_protected_storage(self.channel_id())
                .await
                .expect("the storage document")
                .reserved
        }

        /// What `user_id`'s chunked reservations in the channel released on
        /// `day`
        async fn released_bytes(&self, user_id: &str, day: i32) -> i64 {
            self.harness
                .db
                .fetch_protected_upload_released_bytes(self.channel_id(), user_id, day)
                .await
                .expect("the release counter")
        }

        /// Reserve, upload and attach to a message of its own, as a send
        /// does. Returns the blob id.
        async fn attach(&self, uploader: &str, size: i64) -> String {
            let id = self
                .reserve(uploader, size, 100)
                .await
                .expect("the reservation");
            let db = &self.harness.db;
            db.mark_protected_blob_uploaded(&id)
                .await
                .expect("the upload");
            db.claim_protected_blobs(
                self.channel_id(),
                uploader,
                &self.member_device.device_id,
                &Ulid::new().to_string(),
                std::slice::from_ref(&id),
            )
            .await
            .expect("the claim");
            id
        }

        /// Write a blob row as given, raw: nothing a driver would write
        async fn put_blob(&self, blob: &ProtectedChannelBlob) {
            match &self.harness.db {
                Database::Reference(reference) => {
                    reference
                        .protected_channel_blobs
                        .lock()
                        .await
                        .insert(blob.id.clone(), blob.clone());
                }
                Database::MongoDb(mongo) => {
                    mongo
                        .col::<ProtectedChannelBlob>("protected_channel_blobs")
                        .insert_one(blob)
                        .await
                        .expect("the blob write");
                }
            }
        }

        /// A second session of `user`, as a second login makes
        async fn second_session(&self, user: &User) -> Session {
            let db = &self.harness.db;
            db.fetch_account(&user.id)
                .await
                .expect("the account")
                .create_session(db, String::new())
                .await
                .expect("a second session")
        }

        /// The server's `owner_is_creator`, as an owner change (false) or
        /// `Server::create` (true) writes it
        async fn set_creator(&self, flag: bool) {
            self.harness
                .db
                .update_server(
                    &self.protected.server.id,
                    &revolt_database::PartialServer {
                        owner_is_creator: Some(flag),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the creator flag");
        }

        async fn set_privileged(&self, user: &User, privileged: bool) {
            self.harness
                .db
                .update_user(
                    &user.id,
                    &PartialUser {
                        privileged: Some(privileged),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the privileged flag");
        }

        async fn make_bot(&self, user: &User) {
            self.harness
                .db
                .update_user(
                    &user.id,
                    &PartialUser {
                        bot: Some(BotInformation {
                            owner: self.owner.id.clone(),
                        }),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("make the user a bot");
        }

        /// A server member with a bound device in the Text group and no seat
        async fn unseated(&self, seed: u8) -> (User, Session) {
            let (_, session, user) = self.harness.new_user().await;
            self.harness
                .join_server(&self.protected.server, &user)
                .await;
            let device = self
                .harness
                .new_e2ee_device(&user, &session.id, seed)
                .await;
            self.add_to_group(&device).await;
            (user, session)
        }

        /// A user outside the server, with a bound device
        async fn outsider(&self) -> Session {
            let (_, session, user) = self.harness.new_user().await;
            self.harness
                .new_e2ee_device(&user, &session.id, OTHER_DEVICE_SEED)
                .await;
            session
        }
    }

    fn release_path(channel_id: &str) -> String {
        format!("/channels/{channel_id}/protected_storage/release_pending")
    }

    #[track_caller]
    fn body(answer: &(Status, String)) -> Value {
        serde_json::from_str(&answer.1).unwrap_or_else(|_| panic!("not JSON: {:?}", answer))
    }

    /// The access 404, the whole body
    #[track_caller]
    fn assert_miss(answer: &(Status, String), case: &str) {
        assert_eq!(answer.0, Status::NotFound, "{}: {:?}", case, answer);
        assert_eq!(body(answer), json!({ "type": "NotFound" }), "{}", case);
    }

    #[track_caller]
    fn assert_refused(answer: &(Status, String), status: Status, error: &str, case: &str) {
        assert_eq!(answer.0, status, "{}: {:?}", case, answer);
        assert_eq!(body(answer)["type"], error, "{}: {:?}", case, answer);
    }

    #[track_caller]
    fn assert_disabled(answer: &(Status, String), feature: &str, case: &str) {
        assert_refused(answer, Status::BadRequest, "FeatureDisabled", case);
        assert_eq!(body(answer)["feature"], feature, "{}", case);
    }

    /// Every seated member gets the channel's numbers and nothing else
    #[test]
    fn seated_members_get_the_channels_numbers() {
        crate::util::test::rt().block_on(Box::pin(seated_members_get_the_channels_numbers_case()))
    }

    async fn seated_members_get_the_channels_numbers_case() {
        configure(true, true, 25).await;
        let fixture = Box::pin(fixture()).await;
        fixture.store_counters(1_234, 56).await;

        let expected = json!({
            "used": 1_234,
            "reserved": 56,
            "allowance": ALLOWANCE,
            "share_limit": 2_625,
        });
        for session in [&fixture.owner_session, &fixture.member_session] {
            assert_eq!(fixture.reading(session).await, expected);
        }

        // Grace keeps answering (7.7.8)
        fixture
            .set_entitlement(Some(ChannelEntitlementState::Grace))
            .await;
        assert_eq!(fixture.reading(&fixture.member_session).await, expected);
    }

    /// No storage document is zeros, with the allowance and the share of a
    /// channel that bought nothing extra; the read writes none
    #[test]
    fn a_channel_without_a_storage_document_reads_zero() {
        crate::util::test::rt().block_on(Box::pin(
            a_channel_without_a_storage_document_reads_zero_case(),
        ))
    }

    async fn a_channel_without_a_storage_document_reads_zero_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;

        assert_eq!(
            fixture.reading(&fixture.member_session).await,
            json!({
                "used": 0,
                "reserved": 0,
                "allowance": 10_000,
                "share_limit": 10_000,
            })
        );
        let documents = fixture
            .harness
            .db
            .fetch_protected_storage_channels_page(None, 1_000)
            .await
            .expect("the storage documents");
        assert!(!documents.iter().any(|id| id == fixture.channel_id()));
    }

    /// A negative counter is never served (a reservation does not trust it
    /// either): an error, so the client shows no meter
    #[test]
    fn a_corrupt_counter_is_not_served() {
        crate::util::test::rt().block_on(Box::pin(a_corrupt_counter_is_not_served_case()))
    }

    async fn a_corrupt_counter_is_not_served_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        fixture.store_counters(-1, 0).await;

        let answer = fixture
            .get(&fixture.member_session, &fixture.storage_path())
            .await;
        assert_refused(
            &answer,
            Status::InternalServerError,
            "InternalError",
            "corrupt",
        );
    }

    /// Everyone without live access gets the one 404 from both routes, and a
    /// channel that is not there gets it too
    #[test]
    fn every_access_miss_is_the_one_404() {
        crate::util::test::rt().block_on(Box::pin(every_access_miss_is_the_one_404_case()))
    }

    async fn every_access_miss_is_the_one_404_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        fixture.store_counters(1_234, 56).await;

        // The fixture's member does have access
        fixture.reading(&fixture.member_session).await;

        let outsider_session = fixture.outsider().await;
        // In the server and the group roster: only the seat is missing
        let (_, unseated_session) = fixture.unseated(THIRD_DEVICE_SEED).await;
        let unprotected = fixture
            .harness
            .new_channel(&fixture.protected.server)
            .await;

        for path in [fixture.storage_path(), fixture.members_path()] {
            for (case, session) in [
                ("outsider", &outsider_session),
                ("unseated", &unseated_session),
            ] {
                assert_miss(&fixture.get(session, &path).await, case);
            }
        }
        for suffix in ["", "/members"] {
            for (case, channel_id) in [
                ("missing channel", Ulid::new().to_string()),
                ("unprotected channel", unprotected.id().to_string()),
            ] {
                let path = format!("/channels/{channel_id}/protected_storage{suffix}");
                assert_miss(&fixture.get(&fixture.owner_session, &path).await, case);
            }
        }

        // A seated member whose device was removed from the group
        fixture.remove_from_group(&fixture.member_device).await;
        let answer = fixture
            .get(&fixture.member_session, &fixture.storage_path())
            .await;
        assert_miss(&answer, "removed device");
        fixture.add_to_group(&fixture.member_device).await;
        fixture.reading(&fixture.member_session).await;

        // A seated member who became staff
        fixture.set_privileged(&fixture.member, true).await;
        let answer = fixture
            .get(&fixture.member_session, &fixture.storage_path())
            .await;
        assert_miss(&answer, "seated staff");
        fixture.set_privileged(&fixture.member, false).await;
        fixture.reading(&fixture.member_session).await;

        // A closed group is no group
        fixture.edit_group(|group| group.open = false).await;
        for path in [fixture.storage_path(), fixture.members_path()] {
            assert_miss(&fixture.get(&fixture.owner_session, &path).await, "closed");
        }
        fixture.edit_group(|group| group.open = true).await;
        fixture.reading(&fixture.member_session).await;

        // A seated member who can no longer view the channel
        let mut channel = fixture.protected.channel.clone();
        channel
            .update(
                &fixture.harness.db,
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
        let answer = fixture
            .get(&fixture.member_session, &fixture.storage_path())
            .await;
        assert_miss(&answer, "lost ViewChannel");
    }

    /// Bots and sessions with no E2EE device are refused before the channel
    /// is looked at, like on the file routes
    #[test]
    fn bots_and_unbound_sessions_are_refused() {
        crate::util::test::rt().block_on(Box::pin(bots_and_unbound_sessions_are_refused_case()))
    }

    async fn bots_and_unbound_sessions_are_refused_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        let (bot, bot_session) = fixture.unseated(BOT_DEVICE_SEED).await;
        fixture.make_bot(&bot).await;
        let (_, unbound_session, unbound) = fixture.harness.new_user().await;
        fixture
            .harness
            .join_server(&fixture.protected.server, &unbound)
            .await;

        let missing = format!("/channels/{}/protected_storage", Ulid::new());
        for path in [fixture.storage_path(), fixture.members_path(), missing] {
            for (case, session) in [("bot", &bot_session), ("unbound", &unbound_session)] {
                assert_refused(
                    &fixture.get(session, &path).await,
                    Status::Unauthorized,
                    "NotAuthenticated",
                    case,
                );
            }
        }

        // The same for a seated member and for the owner, whatever they hold
        fixture.make_bot(&fixture.member).await;
        fixture.make_bot(&fixture.owner).await;
        for (case, session, path) in [
            (
                "seated bot",
                &fixture.member_session,
                fixture.storage_path(),
            ),
            ("owner bot", &fixture.owner_session, fixture.members_path()),
        ] {
            assert_refused(
                &fixture.get(session, &path).await,
                Status::Unauthorized,
                "NotAuthenticated",
                case,
            );
        }
    }

    /// The flags answer first and alike for everyone, so a dark server says
    /// nothing about a channel
    async fn flag_case(e2ee: bool, attachments: bool, feature: &str) {
        configure(e2ee, attachments, 100).await;
        let fixture = Box::pin(fixture()).await;
        let (_, outsider_session, _) = fixture.harness.new_user().await;
        let missing = format!("/channels/{}/protected_storage", Ulid::new());
        for path in [fixture.storage_path(), fixture.members_path(), missing] {
            for (case, session) in [
                ("owner", &fixture.owner_session),
                ("member", &fixture.member_session),
                ("outsider", &outsider_session),
            ] {
                assert_disabled(&fixture.get(session, &path).await, feature, case);
            }
        }
        let missing = release_path(&Ulid::new().to_string());
        for path in [fixture.release_path(), missing] {
            for (case, session) in [
                ("owner release", &fixture.owner_session),
                ("member release", &fixture.member_session),
                ("outsider release", &outsider_session),
            ] {
                assert_disabled(&fixture.post(session, &path).await, feature, case);
            }
        }
    }

    #[test]
    fn the_files_flag_off_refuses() {
        crate::util::test::rt().block_on(Box::pin(flag_case(true, false, "protected_attachments")))
    }

    #[test]
    fn e2ee_off_refuses_first() {
        crate::util::test::rt().block_on(Box::pin(flag_case(false, true, "e2ee")))
    }

    #[test]
    fn both_flags_off_refuse_as_e2ee() {
        crate::util::test::rt().block_on(Box::pin(flag_case(false, false, "e2ee")))
    }

    /// Frozen, Deleted and no entitlement: what the file routes answer, and
    /// only after the access checks
    #[test]
    fn a_stopped_channel_refuses_as_the_file_routes_do() {
        crate::util::test::rt().block_on(Box::pin(
            a_stopped_channel_refuses_as_the_file_routes_do_case(),
        ))
    }

    async fn a_stopped_channel_refuses_as_the_file_routes_do_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        let (_, unseated_session) = fixture.unseated(THIRD_DEVICE_SEED).await;

        for state in [
            Some(ChannelEntitlementState::Frozen),
            Some(ChannelEntitlementState::Deleted),
            None,
        ] {
            let case = format!("{:?}", state);
            fixture.set_entitlement(state).await;
            for (session, path) in [
                (&fixture.owner_session, fixture.storage_path()),
                (&fixture.member_session, fixture.storage_path()),
                (&fixture.owner_session, fixture.members_path()),
            ] {
                assert_refused(
                    &fixture.get(session, &path).await,
                    Status::Forbidden,
                    "ProtTankFrozen",
                    &case,
                );
            }
            // No access, or not the owner: the 404 and never the stage
            for (session, path) in [
                (&unseated_session, fixture.storage_path()),
                (&unseated_session, fixture.members_path()),
                (&fixture.member_session, fixture.members_path()),
            ] {
                assert_miss(&fixture.get(session, &path).await, &case);
            }
        }
    }

    /// Frozen, Deleted and no entitlement: the owner's release still
    /// answers and gives the reservation back (releasing only returns
    /// bytes), while a member and a caller without a seat get the 404 and
    /// release nothing. One test per state, each with its own fixture, so
    /// no session spends more than one call of the release's 2-per-10-s
    /// bucket.
    async fn stopped_channel_release_case(state: Option<ChannelEntitlementState>) {
        configure(true, true, 100).await;
        let case = format!("{:?}", state);
        let fixture = Box::pin(fixture()).await;
        let (_, unseated_session) = fixture.unseated(THIRD_DEVICE_SEED).await;
        let id = fixture.reserve_chunked(&fixture.member.id, 100).await;
        fixture.set_entitlement(state).await;

        for session in [&unseated_session, &fixture.member_session] {
            assert_miss(&fixture.post(session, &fixture.release_path()).await, &case);
        }
        let row = fixture.stored_blob(fixture.channel_id(), &id).await;
        assert_eq!(
            row.state,
            ProtectedBlobState::Reserved,
            "{}: {:?}",
            case,
            row
        );

        let answer = fixture
            .post(&fixture.owner_session, &fixture.release_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{}: {:?}", case, answer);
        assert_eq!(body(&answer), json!({ "released": 1 }), "{}", case);
        let row = fixture.stored_blob(fixture.channel_id(), &id).await;
        assert_eq!(
            row.state,
            ProtectedBlobState::Deleted,
            "{}: {:?}",
            case,
            row
        );
        assert_eq!(
            row.deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted),
            "{}: {:?}",
            case,
            row
        );
        assert_eq!(fixture.reserved().await, 0, "{}", case);
    }

    #[test]
    fn a_frozen_channel_still_lets_the_owner_release() {
        crate::util::test::rt().block_on(Box::pin(stopped_channel_release_case(Some(
            ChannelEntitlementState::Frozen,
        ))))
    }

    #[test]
    fn a_deleted_entitlement_still_lets_the_owner_release() {
        crate::util::test::rt().block_on(Box::pin(stopped_channel_release_case(Some(
            ChannelEntitlementState::Deleted,
        ))))
    }

    #[test]
    fn a_channel_without_entitlement_still_lets_the_owner_release() {
        crate::util::test::rt().block_on(Box::pin(stopped_channel_release_case(None)))
    }

    /// The served allowance is exactly what a reservation enforces
    #[test]
    fn the_allowance_is_what_a_reservation_enforces() {
        crate::util::test::rt().block_on(Box::pin(
            the_allowance_is_what_a_reservation_enforces_case(),
        ))
    }

    async fn the_allowance_is_what_a_reservation_enforces_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        fixture.store_counters(0, 0).await;
        // The slots the reservations below are made with
        assert_eq!(fixture.protected.entitlement.slot_cap, FIXTURE_SLOT_CAP);
        let member = fixture.member.id.as_str();

        let reading = fixture.reading(&fixture.member_session).await;
        let allowance = reading["allowance"].as_i64().expect("allowance");
        assert_eq!(allowance, ALLOWANCE);

        fixture
            .reserve(member, allowance - 1, 100)
            .await
            .expect("one byte under the allowance");
        let error = fixture
            .reserve(member, 2, 100)
            .await
            .expect_err("one byte over the allowance");
        assert!(
            matches!(
                error.error_type,
                ErrorType::ProtectedStorageFull { used, allowance: enforced }
                    if used == allowance - 1 && enforced == allowance
            ),
            "{:?}",
            error
        );

        // What was reserved is in the reading, and the last byte still fits
        let reading = fixture.reading(&fixture.member_session).await;
        assert_eq!(reading["used"], 0);
        assert_eq!(reading["reserved"], allowance - 1);
        assert_eq!(reading["allowance"], allowance);
        fixture
            .reserve(member, 1, 100)
            .await
            .expect("exactly the allowance");
    }

    /// The served share limit is exactly what a reservation enforces
    #[test]
    fn the_share_limit_is_what_a_reservation_enforces() {
        crate::util::test::rt().block_on(Box::pin(
            the_share_limit_is_what_a_reservation_enforces_case(),
        ))
    }

    async fn the_share_limit_is_what_a_reservation_enforces_case() {
        configure(true, true, 33).await;
        let fixture = Box::pin(fixture()).await;
        fixture.store_counters(0, 0).await;
        let member = fixture.member.id.as_str();

        let reading = fixture.reading(&fixture.member_session).await;
        let share_limit = reading["share_limit"].as_i64().expect("share_limit");
        assert_eq!(share_limit, 3_465);

        fixture
            .reserve(member, share_limit, 33)
            .await
            .expect("exactly the share");
        let error = fixture
            .reserve(member, 1, 33)
            .await
            .expect_err("over the share");
        assert!(
            matches!(
                error.error_type,
                ErrorType::ProtectedStorageShareFull { used, max_share }
                    if used == share_limit && max_share == share_limit
            ),
            "{:?}",
            error
        );
    }

    /// The owner gets the files in sent messages of every uploader, seated
    /// or not, largest first, ties by id; uploads under way are not in it
    /// (B5-FR, owner: "Yes, sent files only"). Nothing else is in the body,
    /// `partial` included.
    #[test]
    fn the_owner_gets_the_members_bytes() {
        crate::util::test::rt().block_on(Box::pin(the_owner_gets_the_members_bytes_case()))
    }

    async fn the_owner_gets_the_members_bytes_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;

        let answer = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer), json!({ "members": [] }));

        // Two uploaders who hold no seat tie, behind the member
        let (first, second, unsent) = (
            "01AAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            "01AAAAAAAAAAAAAAAAAAAAAAAB".to_string(),
            "01AAAAAAAAAAAAAAAAAAAAAAAC".to_string(),
        );
        for (user_id, size) in [
            (&fixture.member.id, 300),
            (&second, 250),
            (&first, 250),
            (&fixture.owner.id, 50),
        ] {
            fixture.attach(user_id, size).await;
        }
        // Uploads under way: the member's, and all of `unsent`'s
        let uploaded = fixture
            .reserve(&fixture.member.id, 77, 100)
            .await
            .expect("the reservation");
        fixture
            .harness
            .db
            .mark_protected_blob_uploaded(&uploaded)
            .await
            .expect("the upload");
        for (user_id, size) in [(&fixture.member.id, 100), (&unsent, 999)] {
            fixture
                .reserve(user_id, size, 100)
                .await
                .expect("the reservation");
        }

        let answer = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(
            body(&answer),
            json!({ "members": [
                { "user_id": fixture.member.id, "bytes": 300 },
                { "user_id": first, "bytes": 250 },
                { "user_id": second, "bytes": 250 },
                { "user_id": fixture.owner.id, "bytes": 50 },
            ] })
        );
    }

    /// A row the server cannot trust is left out, the rest is served, and
    /// the list says it is not complete (B5 audit F2)
    #[test]
    fn corrupt_rows_are_left_out_and_the_list_says_so() {
        crate::util::test::rt().block_on(Box::pin(
            corrupt_rows_are_left_out_and_the_list_says_so_case(),
        ))
    }

    async fn corrupt_rows_are_left_out_and_the_list_says_so_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        fixture.attach(&fixture.member.id, 40).await;
        let (first, second) = (
            "01AAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            "01AAAAAAAAAAAAAAAAAAAAAAAB".to_string(),
        );
        // A negative size, and a total the client could not read exactly
        for (user_id, size) in [(&first, -1_i64), (&second, 1_i64 << 53)] {
            let mut row = fixture.blob(user_id, 1);
            row.size = size;
            row.state = ProtectedBlobState::Attached;
            row.message_id = Some(Ulid::new().to_string());
            fixture.put_blob(&row).await;
        }

        let answer = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(
            body(&answer),
            json!({
                "members": [{ "user_id": fixture.member.id, "bytes": 40 }],
                "partial": true,
            })
        );
    }

    /// At most 100 uploaders, the largest
    #[test]
    fn the_members_list_is_cut() {
        crate::util::test::rt().block_on(Box::pin(the_members_list_is_cut_case()))
    }

    async fn the_members_list_is_cut_case() {
        assert_eq!(MEMBERS_LIMIT, 100);
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        for n in 1..=101_i64 {
            fixture.attach(&format!("01MEMBER{n:018}"), n).await;
        }

        let answer = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        let expected: Vec<Value> = (2..=101_i64)
            .rev()
            .map(|n| json!({ "user_id": format!("01MEMBER{n:018}"), "bytes": n }))
            .collect();
        assert_eq!(body(&answer), json!({ "members": expected }));
    }

    /// Nobody but the owner reads the breakdown: the 404 of a caller with no
    /// access at all. An owner whose device left the group gets it too.
    #[test]
    fn only_the_owner_reads_the_breakdown() {
        crate::util::test::rt().block_on(Box::pin(only_the_owner_reads_the_breakdown_case()))
    }

    async fn only_the_owner_reads_the_breakdown_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        fixture
            .reserve(&fixture.member.id, 100, 100)
            .await
            .expect("the reservation");

        // The member is seated, and reads the channel's own numbers
        fixture.reading(&fixture.member_session).await;
        let outsider_session = fixture.outsider().await;
        let (staff, staff_session) = fixture.unseated(THIRD_DEVICE_SEED).await;
        fixture.set_privileged(&staff, true).await;
        for (case, session) in [
            ("seated member", &fixture.member_session),
            ("outsider", &outsider_session),
            ("staff", &staff_session),
        ] {
            assert_miss(&fixture.get(session, &fixture.members_path()).await, case);
        }

        fixture.set_privileged(&fixture.member, true).await;
        assert_miss(
            &fixture
                .get(&fixture.member_session, &fixture.members_path())
                .await,
            "seated staff",
        );

        fixture
            .remove_from_group(&fixture.protected.owner_device)
            .await;
        assert_miss(
            &fixture
                .get(&fixture.owner_session, &fixture.members_path())
                .await,
            "the owner's removed device",
        );
    }

    /// Staff who own a server they did not create get the 404 on both
    /// routes like any staff (B5 audit F3): the owner check compares ids
    /// only, so it is the access predicate that keeps staff out, and it
    /// comes first. S1 amendment 2026-11 ("staff owner"): a staff owner of
    /// a server it created passes the predicate and reads like any owner.
    /// Controls: the old `privileged` predicate (the creator gets the 404);
    /// the flag read as `!= Some(false)` (the cleared owner reads).
    #[test]
    fn a_staff_owner_gets_the_404() {
        crate::util::test::rt().block_on(Box::pin(a_staff_owner_gets_the_404_case()))
    }

    async fn a_staff_owner_gets_the_404_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        fixture.attach(&fixture.member.id, 100).await;
        let members = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(members.0, Status::Ok, "{:?}", members);

        fixture.set_privileged(&fixture.owner, true).await;
        let members = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(members.0, Status::Ok, "staff creator owner: {:?}", members);

        fixture.set_creator(false).await;
        for path in [fixture.members_path(), fixture.storage_path()] {
            assert_miss(
                &fixture.get(&fixture.owner_session, &path).await,
                "staff owner of a server it did not create",
            );
        }

        fixture.set_privileged(&fixture.owner, false).await;
        let members = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(members.0, Status::Ok, "{:?}", members);
    }

    /// The device is the session's own: a second session of a seated member
    /// or of the owner does not borrow the device in the Text group that
    /// another session of the same user is bound to (B5 audit F3). With no
    /// device of its own it is refused before any channel is read; with
    /// one that is not in the group it gets the 404.
    #[test]
    fn a_device_of_another_session_is_not_borrowed() {
        crate::util::test::rt().block_on(Box::pin(
            a_device_of_another_session_is_not_borrowed_case(),
        ))
    }

    async fn a_device_of_another_session_is_not_borrowed_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        let member_second = fixture.second_session(&fixture.member).await;
        let owner_second = fixture.second_session(&fixture.owner).await;
        let cases = [
            (&member_second, fixture.storage_path()),
            (&owner_second, fixture.storage_path()),
            (&owner_second, fixture.members_path()),
        ];

        for (session, path) in &cases {
            assert_refused(
                &fixture.get(session, path).await,
                Status::Unauthorized,
                "NotAuthenticated",
                "second session, no device",
            );
        }

        for (user, session, seed) in [
            (&fixture.member, &member_second, MEMBER_SECOND_DEVICE_SEED),
            (&fixture.owner, &owner_second, OWNER_SECOND_DEVICE_SEED),
        ] {
            fixture
                .harness
                .new_e2ee_device(user, &session.id, seed)
                .await;
        }
        for (session, path) in &cases {
            assert_miss(
                &fixture.get(session, path).await,
                "second session, its device outside the group",
            );
        }

        // The first sessions still read
        fixture.reading(&fixture.member_session).await;
        let members = fixture
            .get(&fixture.owner_session, &fixture.members_path())
            .await;
        assert_eq!(members.0, Status::Ok, "{:?}", members);
    }

    /// The owner's release (OD-R5-12) moves every chunked reservation of
    /// the channel, whoever made it, to `Deleted { Aborted }` and gives its
    /// bytes back. A one-shot reservation, a sent file, a held chunked row
    /// and a chunked row of another channel stay as they were. The answer is
    /// the count and nothing else, and a second release finds nothing.
    #[test]
    fn owner_release_pending_marks_every_chunked_reservation() {
        crate::util::test::rt().block_on(Box::pin(
            owner_release_pending_marks_every_chunked_reservation_case(),
        ))
    }

    async fn owner_release_pending_marks_every_chunked_reservation_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        let (member, owner) = (fixture.member.id.as_str(), fixture.owner.id.as_str());

        let chunked = [
            fixture.reserve_chunked(member, 100).await,
            fixture.reserve_chunked(member, 200).await,
            fixture.reserve_chunked(owner, 50).await,
        ];
        let one_shot = fixture
            .reserve(member, 30, 100)
            .await
            .expect("the one-shot reservation");
        let sent = fixture.attach(member, 40).await;
        let mut held = fixture.chunked_blob(member, 60);
        held.held = true;
        fixture.put_blob(&held).await;
        let mut elsewhere = fixture.chunked_blob(member, 70);
        elsewhere.channel_id = OTHER_CHANNEL.to_string();
        elsewhere.path = ProtectedChannelBlob::object_path(OTHER_CHANNEL, &elsewhere.id);
        fixture.put_blob(&elsewhere).await;
        assert_eq!(fixture.reserved().await, 100 + 200 + 50 + 30);

        let answer = fixture
            .post(&fixture.owner_session, &fixture.release_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer), json!({ "released": 3 }));

        for id in &chunked {
            let row = fixture.stored_blob(fixture.channel_id(), id).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted, "{:?}", row);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted),
                "{:?}",
                row
            );
        }
        for (case, channel_id, id, state) in [
            (
                "one-shot",
                fixture.channel_id(),
                &one_shot,
                ProtectedBlobState::Reserved,
            ),
            (
                "sent",
                fixture.channel_id(),
                &sent,
                ProtectedBlobState::Attached,
            ),
            (
                "held",
                fixture.channel_id(),
                &held.id,
                ProtectedBlobState::Reserved,
            ),
            (
                "other channel",
                OTHER_CHANNEL,
                &elsewhere.id,
                ProtectedBlobState::Reserved,
            ),
        ] {
            let row = fixture.stored_blob(channel_id, id).await;
            assert_eq!(row.state, state, "{}: {:?}", case, row);
            assert_eq!(row.deleted_reason, None, "{}: {:?}", case, row);
        }
        // Only the one-shot reservation is still reserved
        assert_eq!(fixture.reserved().await, 30);

        let again = fixture
            .post(&fixture.owner_session, &fixture.release_path())
            .await;
        assert_eq!(again.0, Status::Ok, "{:?}", again);
        assert_eq!(body(&again), json!({ "released": 0 }));
    }

    /// Nobody but the owner releases: a seated member, an outsider, a member
    /// without a seat, staff, the owner as staff and the owner whose device
    /// left the group all get the 404 of a caller with no access, as on the
    /// breakdown, and so does the owner on a channel that is missing or not
    /// protected. Nothing is released and nobody is charged.
    #[test]
    fn non_owner_gets_404() {
        crate::util::test::rt().block_on(Box::pin(non_owner_gets_404_case()))
    }

    async fn non_owner_gets_404_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        let member = fixture.member.id.as_str();
        let id = fixture.reserve_chunked(member, 100).await;
        let day = release_day(&Timestamp::now_utc());

        let outsider_session = fixture.outsider().await;
        let (_, unseated_session) = fixture.unseated(THIRD_DEVICE_SEED).await;
        let (staff, staff_session) = fixture.unseated(BOT_DEVICE_SEED).await;
        fixture.set_privileged(&staff, true).await;
        let unprotected = fixture.harness.new_channel(&fixture.protected.server).await;
        let path = fixture.release_path();
        for (case, session, path) in [
            ("seated member", &fixture.member_session, path.clone()),
            ("outsider", &outsider_session, path.clone()),
            ("unseated", &unseated_session, path.clone()),
            ("staff", &staff_session, path.clone()),
            (
                "missing channel",
                &fixture.owner_session,
                release_path(&Ulid::new().to_string()),
            ),
            (
                "unprotected channel",
                &fixture.owner_session,
                release_path(unprotected.id()),
            ),
        ] {
            assert_miss(&fixture.post(session, &path).await, case);
        }

        // A staff owner of a server it did not create (S1 amendment
        // 2026-11: the creator flag cleared, as an owner change does)
        fixture.set_creator(false).await;
        fixture.set_privileged(&fixture.owner, true).await;
        assert_miss(
            &fixture.post(&fixture.owner_session, &path).await,
            "staff owner",
        );
        fixture.set_privileged(&fixture.owner, false).await;
        fixture
            .remove_from_group(&fixture.protected.owner_device)
            .await;
        assert_miss(
            &fixture.post(&fixture.owner_session, &path).await,
            "the owner's removed device",
        );

        let row = fixture.stored_blob(fixture.channel_id(), &id).await;
        assert_eq!(row.state, ProtectedBlobState::Reserved, "{:?}", row);
        assert_eq!(fixture.reserved().await, 100);
        assert_eq!(fixture.released_bytes(member, day).await, 0);
    }

    /// The owner's release charges each released row to its uploader's
    /// daily release counter, the one the chunked create refuses on
    /// (OD-R5-12): each counter rises by exactly the bytes released, on
    /// top of what it held, and a row it leaves is not charged
    #[test]
    fn owner_release_counts_toward_daily_cap() {
        crate::util::test::rt().block_on(Box::pin(owner_release_counts_toward_daily_cap_case()))
    }

    async fn owner_release_counts_toward_daily_cap_case() {
        configure(true, true, 100).await;
        let fixture = Box::pin(fixture()).await;
        let (member, owner) = (fixture.member.id.as_str(), fixture.owner.id.as_str());
        let day = release_day(&Timestamp::now_utc());

        // An earlier release today, as the session reaper makes one
        let earlier = fixture.reserve_chunked(member, 40).await;
        assert!(fixture
            .harness
            .db
            .release_chunked_protected_reservation(
                &earlier,
                ProtectedBlobDeletedReason::Aborted,
                day,
            )
            .await
            .expect("the earlier release"));
        assert_eq!(fixture.released_bytes(member, day).await, 40);
        assert_eq!(fixture.released_bytes(owner, day).await, 0);

        fixture.reserve_chunked(member, 100).await;
        fixture.reserve_chunked(member, 200).await;
        fixture.reserve_chunked(owner, 50).await;
        // Never charged: a one-shot reservation is not the release's
        fixture
            .reserve(member, 30, 100)
            .await
            .expect("the one-shot reservation");

        let answer = fixture
            .post(&fixture.owner_session, &fixture.release_path())
            .await;
        assert_eq!(answer.0, Status::Ok, "{:?}", answer);
        assert_eq!(body(&answer), json!({ "released": 3 }));

        // The route charges the UTC day it ran on; across a midnight that is
        // the next one, so the counters are summed over both
        let after = release_day(&Timestamp::now_utc());
        let days = if after == day {
            vec![day]
        } else {
            vec![day, after]
        };
        for (user_id, expected) in [(member, 40 + 100 + 200), (owner, 50)] {
            let mut charged = 0;
            for day in &days {
                charged += fixture.released_bytes(user_id, *day).await;
            }
            assert_eq!(charged, expected, "{}", user_id);
        }
    }

    fn counters(used: i64, reserved: i64, extra_bytes: i64) -> ProtectedChannelStorage {
        ProtectedChannelStorage {
            used,
            reserved,
            extra_bytes,
            ..ProtectedChannelStorage::empty("channel")
        }
    }

    /// The numbers, and what is never served as one
    #[test]
    fn storage_reading_never_serves_what_cannot_be_true() {
        assert_eq!(
            storage_reading(&counters(7, 8, 1), 5_000_000_000, 10, 50).expect("a reading"),
            v0::ResponseProtectedStorage {
                used: 7,
                reserved: 8,
                allowance: 50_000_000_001,
                share_limit: 25_000_000_000,
            }
        );
        // Over the allowance is a state, not an error
        let over = storage_reading(&counters(500, 0, 0), 10, 1, 100).expect("a reading");
        assert_eq!((over.used, over.allowance, over.share_limit), (500, 10, 10));

        for (storage, per_slot, slots, pct) in [
            (counters(-1, 0, 0), 10, 1, 50),
            (counters(0, -1, 0), 10, 1, 50),
            (counters(0, 0, -11), 10, 1, 50),
            (counters(0, 0, 1), i64::MAX, 1, 50),
            (counters(0, 0, 0), i64::MAX, 2, 50),
            (counters(0, 0, 0), 0, 1, 50),
            (counters(0, 0, 0), 10, 1, 0),
            (counters(0, 0, 0), 10, 1, 101),
        ] {
            let error = storage_reading(&storage, per_slot, slots, pct)
                .expect_err("not a number to serve");
            assert!(
                matches!(error.error_type, ErrorType::InternalError),
                "{:?} {} {} {}",
                storage,
                per_slot,
                slots,
                pct
            );
        }
    }

    // -----------------------------------------------------------------------
    // One storage for all channels of a Protected server
    // -----------------------------------------------------------------------

    impl Fixture {
        fn pool(&self) -> PoolKey {
            PoolKey::Server(self.protected.server.id.clone())
        }

        /// Turn the fixture's server into a Protected one its channel
        /// follows. Only a new server is made that way, so its rows are
        /// written directly.
        async fn protect_server(&self) {
            let server_id = self.protected.server.id.as_str();
            let channel_id = self.channel_id();
            match &self.harness.db {
                Database::Reference(reference) => {
                    reference
                        .servers
                        .lock()
                        .await
                        .get_mut(server_id)
                        .expect("the server")
                        .protected_mode = true;
                    reference
                        .channel_entitlements
                        .lock()
                        .await
                        .values_mut()
                        .find(|entitlement| entitlement.channel_id == channel_id)
                        .expect("the entitlement")
                        .server_scope = true;
                }
                Database::MongoDb(mongo) => {
                    use revolt_database::mongodb::bson::{doc, Document};

                    for (collection, filter, field) in [
                        ("servers", doc! { "_id": server_id }, "protected_mode"),
                        (
                            "channel_entitlements",
                            doc! { "channel_id": channel_id },
                            "server_scope",
                        ),
                    ] {
                        let written = mongo
                            .col::<Document>(collection)
                            .update_one(filter, doc! { "$set": { field: true } })
                            .await
                            .expect("raw write");
                        assert_eq!(written.matched_count, 1, "{collection}");
                    }
                }
            }
        }

        /// Reserve in `channel_id` of the Protected server, as the upload
        /// routes do there
        async fn reserve_in(
            &self,
            channel_id: &str,
            uploader: &str,
            size: i64,
            share_pct: u8,
            chunked: bool,
        ) -> Result<String> {
            let row = if chunked {
                self.chunked_blob(uploader, size)
            } else {
                self.blob(uploader, size)
            };
            let row = ProtectedChannelBlob {
                path: ProtectedChannelBlob::object_path(channel_id, &row.id),
                channel_id: channel_id.to_string(),
                pool: self.pool().blob_pool(),
                ..row
            };
            let allowance =
                protected_slot_allowance(PER_SLOT, self.protected.entitlement.slot_cap)?;
            self.harness
                .db
                .insert_protected_blob_reserved(&row, allowance, share_pct)
                .await?;
            Ok(row.id)
        }

        /// Reserve, upload and send in `channel_id` of the Protected server
        async fn attach_in(&self, channel_id: &str, uploader: &str, size: i64) {
            let id = self
                .reserve_in(channel_id, uploader, size, 100, false)
                .await
                .expect("the reservation");
            let db = &self.harness.db;
            db.mark_protected_blob_uploaded(&id)
                .await
                .expect("the upload");
            db.claim_protected_blobs(
                channel_id,
                uploader,
                &self.member_device.device_id,
                &Ulid::new().to_string(),
                std::slice::from_ref(&id),
            )
            .await
            .expect("the claim");
        }
    }

    /// The owner reads the storage of the whole server, files of a channel
    /// the member may not see included. The member reads what they hold in
    /// all channels, uploads under way included, against their share: the two
    /// numbers the refusal of a full storage names to them.
    ///
    /// Controls: `PoolKey::Channel` in `authorize_access`; answer everyone
    /// the whole reading; read the member's bytes without their uploads under
    /// way; `sees_the_whole` true for every seated member.
    #[test]
    fn the_owner_reads_the_whole_server_and_a_member_their_own() {
        crate::util::test::rt().block_on(Box::pin(async {
            configure(true, true, 50).await;
            let fixture = Box::pin(fixture()).await;
            // The channel's own counters are no longer used
            fixture.store_counters(7, 7).await;
            fixture.protect_server().await;
            let (here, member) = (fixture.channel_id(), fixture.member.id.as_str());

            assert_eq!(
                fixture.reading(&fixture.member_session).await,
                json!({ "used": 0, "reserved": 0, "allowance": 5_000, "share_limit": 5_000 })
            );

            fixture.attach_in(here, member, 300).await;
            fixture
                .attach_in(OTHER_CHANNEL, &fixture.owner.id, 1_000)
                .await;
            for (channel_id, uploader, size, chunked) in [
                (OTHER_CHANNEL, member, 200, true),
                (OTHER_CHANNEL, "01SOMEONEELSE0000000000000", 5_000, false),
                (here, "01ANOTHERONE00000000000000", 3_400, false),
            ] {
                fixture
                    .reserve_in(channel_id, uploader, size, 50, chunked)
                    .await
                    .expect("the reservation");
            }

            assert_eq!(
                fixture.reading(&fixture.owner_session).await,
                json!({
                    "used": 1_300,
                    "reserved": 8_600,
                    "allowance": 10_000,
                    "share_limit": 5_000,
                })
            );
            let own = fixture.reading(&fixture.member_session).await;
            assert_eq!(
                own,
                json!({ "used": 500, "reserved": 0, "allowance": 5_000, "share_limit": 5_000 })
            );

            // 100 bytes are left, for everyone
            let full = fixture
                .reserve_in(here, member, 101, 50, false)
                .await
                .expect_err("a full storage");
            match full.error_type {
                ErrorType::ProtectedStorageFull { used, allowance } => {
                    assert_eq!(own["used"], used);
                    assert_eq!(own["allowance"], allowance);
                }
                other => panic!("not the refusal of a full storage: {:?}", other),
            }
        }))
    }

    /// A member's own bytes that can't be right are not served. Control: drop
    /// the check in `own_reading`.
    #[test]
    fn negative_own_bytes_are_not_served() {
        assert!(own_reading(-1, 10).is_err());
        let reading = own_reading(3, 10).expect("a reading");
        assert_eq!(
            (reading.used, reading.reserved, reading.allowance),
            (3, 0, 10)
        );
        assert_eq!(reading.share_limit, 10);
    }

    /// The owner's list of uploaders covers every channel, and is still
    /// answered once the channel's entitlement is gone, while the storage
    /// route refuses. Nobody else gets it. Controls: the channel's method
    /// instead of the pool's; ask `live_entitlement` of a server too.
    #[test]
    fn the_members_list_of_a_protected_server_adds_up_its_channels() {
        crate::util::test::rt().block_on(Box::pin(async {
            configure(true, true, 100).await;
            let fixture = Box::pin(fixture()).await;
            fixture.protect_server().await;
            let member = fixture.member.id.as_str();
            fixture.attach_in(fixture.channel_id(), member, 300).await;
            fixture.attach_in(OTHER_CHANNEL, member, 200).await;
            fixture
                .attach_in(OTHER_CHANNEL, &fixture.owner.id, 50)
                .await;
            let expected = json!({ "members": [
                { "user_id": member, "bytes": 500 },
                { "user_id": fixture.owner.id, "bytes": 50 },
            ] });

            for entitled in [true, false] {
                if !entitled {
                    fixture.set_entitlement(None).await;
                }
                let answer = fixture
                    .get(&fixture.owner_session, &fixture.members_path())
                    .await;
                assert_eq!(answer.0, Status::Ok, "{:?}", answer);
                assert_eq!(body(&answer), expected);
                assert_miss(
                    &fixture
                        .get(&fixture.member_session, &fixture.members_path())
                        .await,
                    "the member",
                );
            }
            assert_eq!(
                body(
                    &fixture
                        .get(&fixture.owner_session, &fixture.storage_path())
                        .await
                )["type"],
                "ProtTankFrozen"
            );
        }))
    }

    /// The owner's release stops the large uploads in every channel, also
    /// once the entitlement is gone, and charges them to the server's daily
    /// counter of each uploader. Those of another server go on. Control: the
    /// channel's method instead of the pool's.
    #[test]
    fn the_owner_releases_the_uploads_of_every_channel_of_the_server() {
        crate::util::test::rt().block_on(Box::pin(async {
            configure(true, true, 100).await;
            let fixture = Box::pin(fixture()).await;
            fixture.protect_server().await;
            let member = fixture.member.id.as_str();
            let mut chunked = Vec::new();
            for (channel_id, size) in [(fixture.channel_id(), 100), (OTHER_CHANNEL, 200)] {
                let id = fixture
                    .reserve_in(channel_id, member, size, 100, true)
                    .await
                    .expect("the reservation");
                chunked.push((channel_id, id));
            }
            let mut elsewhere = fixture.chunked_blob(member, 70);
            elsewhere.server_id = Ulid::new().to_string();
            elsewhere.channel_id = "01CHANNELOFANOTHERSERVER00".to_string();
            fixture.put_blob(&elsewhere).await;
            fixture.set_entitlement(None).await;
            let day = release_day(&Timestamp::now_utc());

            assert_miss(
                &fixture
                    .post(&fixture.member_session, &fixture.release_path())
                    .await,
                "the member",
            );
            let answer = fixture
                .post(&fixture.owner_session, &fixture.release_path())
                .await;
            assert_eq!(answer.0, Status::Ok, "{:?}", answer);
            assert_eq!(body(&answer), json!({ "released": 2 }));

            for (channel_id, id) in &chunked {
                let row = fixture.stored_blob(channel_id, id).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted, "{:?}", row);
            }
            let row = fixture
                .stored_blob(&elsewhere.channel_id, &elsewhere.id)
                .await;
            assert_eq!(row.state, ProtectedBlobState::Reserved, "{:?}", row);

            // The route charges the UTC day it ran on
            let mut days = vec![day, release_day(&Timestamp::now_utc())];
            days.dedup();
            let mut released = 0;
            for day in days {
                released += fixture
                    .harness
                    .db
                    .fetch_protected_pool_released_bytes(&fixture.pool(), member, day)
                    .await
                    .expect("the counter");
            }
            assert_eq!(released, 300);
        }))
    }
}
