use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::Result;

use crate::{DmGuard, FieldsUser, PartialUser, RelationshipStatus, User, GUEST_PURGE_LEASE};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The only stored fields `fetch_badged_users` returns, by their stored
/// (serde) names; every other field comes back as its default.
///
/// The anonymous streamer directory is the caller, and it reads nothing
/// else: the card fields, plus what it filters on. Without this a cache miss
/// pulled every badged user's full document, relations and all, into delta.
///
/// The four non-optional fields of `User` (`_id`, `username`,
/// `discriminator`, `last_acknowledged_policy_change`) must stay listed or
/// the projected document no longer deserializes.
pub(crate) const BADGED_USER_FIELDS: &[&str] = &[
    "_id",
    "username",
    "discriminator",
    "last_acknowledged_policy_change",
    "display_name",
    "avatar",
    "badges",
    "flags",
    "suspended_until",
    "bot",
    // Without this a guest loaded here would read as an ordinary user, and
    // every `is_guest()` check on it would let it through. The upgrade mark
    // is inside it (`guest.upgrading`), so a guest being upgraded reads as
    // one too.
    "guest",
    "profile_visibility",
    "connections",
    // Filter-only: the directory hides users whose DMs the anti-spam guard
    // has paused. Dropping this would silently publish them again.
    "dm_guard",
];

/// The cause a purge claim records when only the expiry asked for it
pub(crate) const GUEST_PURGE_CAUSE_EXPIRED: &str = "expired";

/// `at` cut to whole milliseconds (MongoDB's precision). Every stamp the
/// guest ops store goes through this, so a stamp read back from either
/// driver compares equal to the one that was written.
pub(crate) fn guest_stamp(at: Timestamp) -> Timestamp {
    let millis = at
        .duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64;
    Timestamp::UNIX_EPOCH + Duration::milliseconds(millis)
}

/// A purge claim made at or before this instant is stale at `now`
pub(crate) fn guest_purge_cutoff(now: Timestamp) -> Timestamp {
    guest_stamp(now) - GUEST_PURGE_LEASE
}

#[async_trait]
pub trait AbstractUsers: Sync + Send {
    /// Insert a new user into the database
    async fn insert_user(&self, user: &User) -> Result<()>;

    /// Fetch a user from the database
    async fn fetch_user(&self, id: &str) -> Result<User>;

    /// Fetch a user from the database by their username
    async fn fetch_user_by_username(&self, username: &str, discriminator: &str) -> Result<User>;

    /// Fetch multiple users by their ids
    async fn fetch_users<'a>(&self, ids: &'a [String]) -> Result<Vec<User>>;

    /// Fetch every user with at least one *stored* badge bit, positive
    /// bitfield only.
    ///
    /// Dynamic badges (early adopter) are computed per-user in
    /// `User::get_badges` and are not visible to this query.
    ///
    /// `badges` is sparse: users with no badges have no `badges` field at all, and some
    /// carry an explicit 0. Callers bitmask-test the result themselves, because Mongo's
    /// `$bits*` operators cannot use an index.
    ///
    /// A NEGATIVE `badges` value is never returned. It is reachable only by a
    /// direct database write, but it would sign-extend in a caller's `as u32`
    /// bit test (-1 becomes 0xFFFFFFFF, every bit set), so both drivers
    /// exclude it at the source rather than trusting each call site.
    ///
    /// Newest first (ulid ids sort chronologically), so a caller that caps the
    /// list sees the same page under either driver.
    ///
    /// The users are PROJECTED to `BADGED_USER_FIELDS`: relations, status,
    /// profile, supporter data and every other unlisted field come back empty.
    /// Never write one of these users back or treat it as the whole record.
    ///
    /// NOTE (Mongo): `badges` is `Option<i32>` with `skip_serializing_if =
    /// Option::is_none`, so "no badges" is an ABSENT field — filters must
    /// exclude missing/null as well as 0, never a bare `{"badges": {"$ne": 0}}`.
    async fn fetch_badged_users(&self) -> Result<Vec<User>>;

    /// Fetch all discriminators in use for a username
    async fn fetch_discriminators_in_use(&self, username: &str) -> Result<Vec<String>>;

    /// Fetch ids of users that both users are friends with
    async fn fetch_mutual_user_ids(&self, user_a: &str, user_b: &str) -> Result<Vec<String>>;

    /// Fetch ids of channels that both users are in
    async fn fetch_mutual_channel_ids(&self, user_a: &str, user_b: &str) -> Result<Vec<String>>;

    /// Fetch ids of servers that both users share
    async fn fetch_mutual_server_ids(&self, user_a: &str, user_b: &str) -> Result<Vec<String>>;

    /// Update a user by their id given some data
    async fn update_user(
        &self,
        id: &str,
        user: &PartialUser,
        remove: Vec<FieldsUser>,
    ) -> Result<()>;

    /// Set relationship with another user
    ///
    /// This should use pull_relationship if relationship is None.
    async fn set_relationship(
        &self,
        user_id: &str,
        target_id: &str,
        relationship: &RelationshipStatus,
        note: Option<&str>,
    ) -> Result<()>;

    /// Remove relationship with another user
    async fn pull_relationship(&self, user_id: &str, target_id: &str) -> Result<()>;

    /// Delete a user by their id
    async fn delete_user(&self, id: &str) -> Result<()>;

    /// Removes all relationships with the user from the list of users
    async fn clear_user_relationships(&self, target_id: &str, user_ids: Vec<String>) -> Result<()>;

    /// Fetch the user whose supporter payer hashes contain the given hash
    async fn fetch_user_by_payer_hmac(&self, hmac: &str) -> Result<Option<User>>;

    /// Fetch all users with a referral count of at least `n`
    async fn fetch_users_with_referral_count_at_least(&self, n: i32) -> Result<Vec<User>>;

    /// Fetch all users welcomed between the given timestamps (in milliseconds)
    ///
    /// The window applies to the raw `welcomed_at` value; the caller is
    /// responsible for offsetting it by the trial length.
    async fn fetch_users_welcomed_between(&self, from_ms: i64, to_ms: i64) -> Result<Vec<User>>;

    /// Fetch all users whose monthly supporter status ends between the given
    /// timestamps (in milliseconds)
    async fn fetch_users_monthly_until_between(
        &self,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<User>>;

    /// Fetch all users with a pending referral
    async fn fetch_users_with_referral_pending(&self) -> Result<Vec<User>>;

    /// Claim a payer hash for a user
    ///
    /// Ensures `supporter` exists (lifetime 0, no hashes, badges shown),
    /// removes the hash from every other user's `supporter.payer_hmacs` and
    /// adds it to this user's. Returns the ids of the users that lost it.
    async fn claim_payer_hmac(&self, user_id: &str, hmac: &str) -> Result<Vec<String>>;

    /// Set a user's supporter totals
    ///
    /// Ensures `supporter` exists, sets `lifetime_usd_cents` and sets or
    /// unsets `monthly_until`.
    async fn set_supporter_totals(
        &self,
        user_id: &str,
        lifetime_usd_cents: i64,
        monthly_until: Option<i64>,
    ) -> Result<()>;

    /// Set whether a user's supporter badges are shown
    ///
    /// Ensures `supporter` exists, then sets `show_badges`.
    async fn set_supporter_show_badges(&self, user_id: &str, show: bool) -> Result<()>;

    /// Set a user's DM guard
    ///
    /// Atomic: only succeeds if the user has no guard, or their guard was
    /// cleared before `rearm_before`. Returns whether the guard was set.
    async fn claim_dm_guard(
        &self,
        user_id: &str,
        guard: &DmGuard,
        rearm_before: Timestamp,
    ) -> Result<bool>;

    /// Lift the DM pause of the guard filed under `report_id`
    ///
    /// Returns whether a guard with that report id matched.
    async fn clear_dm_guard_pause(
        &self,
        user_id: &str,
        report_id: &str,
        at: Timestamp,
    ) -> Result<bool>;

    /// Remove the DM guard filed under `report_id`
    ///
    /// Returns whether a guard with that report id matched.
    async fn release_dm_guard(&self, user_id: &str, report_id: &str) -> Result<bool>;

    /// Fetch users with an id of at least `cutoff_id` that are not bots, not
    /// guests, not privileged, carry no flags and have no DM guard
    async fn fetch_users_created_since(&self, cutoff_id: &str) -> Result<Vec<User>>;

    /// Count the guests of a server whose time has not run out
    ///
    /// A guest being upgraded still counts; an expired one that has not been
    /// purged yet does not.
    async fn count_guests_in_server(&self, server_id: &str) -> Result<u64>;

    /// Stop accepting a guest of `server_id` from `now` on
    ///
    /// Only ever lowers the expiry, and applies to a guest being upgraded
    /// too. Returns false when `user_id` is not a guest of that server.
    async fn expire_guest_in_server(
        &self,
        user_id: &str,
        server_id: &str,
        now: Timestamp,
    ) -> Result<bool>;

    /// The same for every guest of a server
    ///
    /// Returns how many guests the server has, whether or not their expiry
    /// had to move.
    async fn expire_guests_of_server(&self, server_id: &str, now: Timestamp) -> Result<u64>;

    /// Fetch the ids of up to `limit` guests of a server, expired or not,
    /// lowest id first
    async fn fetch_guest_ids_of_server(&self, server_id: &str, limit: usize)
        -> Result<Vec<String>>;

    /// Claim one guest for removal, whatever its expiry
    ///
    /// Atomic. Applies only to a guest that is not being upgraded and that
    /// is unclaimed or whose claim is older than `GUEST_PURGE_LEASE`. A new
    /// claim records `cause` and `actor`; a stale one keeps its cause, actor
    /// and deleted count and only gets the new stamp. Either way the
    /// guest's expiry is lowered to `now`.
    ///
    /// With `server_id` the claim also applies only to a guest of that
    /// server, as part of the same atomic write: for a guest of any other
    /// server nothing is written and `None` is returned. Every removal a
    /// server asks for passes its own id here. `None` is for the guest
    /// acting on itself.
    ///
    /// Returns the claimed user. Its `guest_purge.claimed_at` (`now` in
    /// whole milliseconds) is the fence for `add_guest_purge_progress` and
    /// `delete_guest_user`.
    async fn claim_guest_purge(
        &self,
        user_id: &str,
        server_id: Option<&str>,
        now: Timestamp,
        cause: &str,
        actor: Option<&str>,
    ) -> Result<Option<User>>;

    /// Claim up to `limit` guests whose time is up, oldest expiry first
    ///
    /// The same rules as `claim_guest_purge`, one atomic claim per guest, so
    /// two concurrent callers never both get a guest. A new claim records
    /// the cause `expired`. With `ignore_expiry` every claimable guest is
    /// taken, expired or not.
    async fn claim_expired_guests(
        &self,
        now: Timestamp,
        limit: usize,
        ignore_expiry: bool,
    ) -> Result<Vec<User>>;

    /// Add to the count of messages a purge has deleted
    ///
    /// Applies only while the guest is still under the claim stamped
    /// `claimed_at`. False means the claim was lost: stop.
    async fn add_guest_purge_progress(
        &self,
        user_id: &str,
        claimed_at: Timestamp,
        deleted: u32,
    ) -> Result<bool>;

    /// Delete a guest's user row at the end of its purge
    ///
    /// Applies only while the row is a guest under the claim stamped
    /// `claimed_at`. It never removes an ordinary user, an upgraded one, a
    /// guest being upgraded or a guest under another claim.
    async fn delete_guest_user(&self, user_id: &str, claimed_at: Timestamp) -> Result<bool>;

    /// Remember that a guest reacted to a message
    ///
    /// Atomic. True when the message is on the guest's list, already or
    /// newly. False when the list holds `cap` other messages, when the user
    /// is not a guest, or when the guest is being removed; the caller then
    /// refuses the reaction.
    async fn record_guest_reaction(
        &self,
        user_id: &str,
        message_id: &str,
        cap: usize,
    ) -> Result<bool>;

    /// Mark a guest as being upgraded to a full account
    ///
    /// Atomic. Applies only to a guest that has not expired at `now`, is not
    /// marked already and is not claimed for removal. The account stays a
    /// guest everywhere while marked.
    async fn claim_guest_upgrade(&self, user_id: &str, now: Timestamp) -> Result<bool>;

    /// Take the upgrade mark off again; the guest stays a guest
    ///
    /// Applies only where the mark is set.
    async fn rollback_guest_upgrade(&self, user_id: &str) -> Result<bool>;

    /// Turn a marked guest into an ordinary user
    ///
    /// Applies only where the upgrade mark is set: removes the guest details
    /// (and the guest-only bookkeeping) and records `at` as `upgraded_at`.
    async fn finish_guest_upgrade(&self, user_id: &str, at: Timestamp) -> Result<bool>;

    /// Finish an upgrade from under a held purge claim: the row is a guest that is
    /// NOT mid-upgrade and whose `guest_purge.claimed_at` is this runner's stamp.
    /// Same write as `finish_guest_upgrade` (drop `guest`, stamp `upgraded_at`,
    /// drop `guest_purge` and `guest_reacted`). Returns whether it applied.
    async fn finish_guest_upgrade_claimed(
        &self,
        user_id: &str,
        claimed_at: Timestamp,
        at: Timestamp,
    ) -> Result<bool>;

    /// Fetch up to `limit` guests carrying the upgrade mark, oldest expiry
    /// first
    async fn fetch_guests_mid_upgrade(&self, limit: usize) -> Result<Vec<User>>;

    /// Fetch up to `limit` guests whose time has not run out, lowest id
    /// first, starting after `after_id`
    async fn fetch_live_guests(&self, after_id: Option<&str>, limit: usize) -> Result<Vec<User>>;
}

#[cfg(test)]
mod tests {
    // NOTE: `AbstractUsers` is deliberately NOT imported -- `Database` derefs
    // to `dyn AbstractDatabase`, which has this trait as a supertrait, so the
    // import would be dead code (and a warning).
    use crate::{GuestInfo, GuestPurge, User, GUEST_PURGE_LEASE};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_models::v0::UserBadges;
    use ulid::Ulid;

    fn user(id: &str, badges: Option<i32>) -> User {
        // Fixture ids must be decodable ULIDs -- the Crockford alphabet
        // excludes I, L, O and U.
        //
        // Id-derived logic fails CLOSED on an unparseable id rather than
        // announcing itself: `User::get_badges` gates the early-adopter bit on
        // `Ulid::from_string(&self.id).is_ok_and(...)` (`model.rs:1005`), so a
        // malformed fixture id just silently skips that branch and the user
        // quietly never earns the badge. A test built on such an id would pass
        // for the wrong reason. Assert here so the fixture is rejected loudly
        // instead.
        assert!(
            Ulid::from_string(id).is_ok(),
            "fixture id is not a decodable ULID: {id}"
        );

        User {
            id: id.to_string(),
            username: format!("u{id}"),
            discriminator: "0001".to_string(),
            badges,
            ..Default::default()
        }
    }

    /// The privacy settings round-trip through insert, update and fetch on
    /// both drivers, a document without them reads as status on, and an
    /// update that does not name them leaves them alone.
    ///
    /// Control: `privacy` left out of the stored document (skip on
    /// serialize).
    #[tokio::test]
    async fn privacy_round_trips() {
        use crate::{PartialUser, UserPrivacy};

        database_test!(|db| async move {
            let id = Ulid::new().to_string();
            db.insert_user(&user(&id, None)).await.unwrap();
            let fetched = db.fetch_user(&id).await.unwrap();
            assert_eq!(fetched.privacy, None);
            assert!(fetched.message_status_on(), "no stored setting reads on");

            let off = UserPrivacy {
                message_status: false,
            };
            db.update_user(
                &id,
                &PartialUser {
                    privacy: Some(off.clone()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();
            let fetched = db.fetch_user(&id).await.unwrap();
            assert_eq!(fetched.privacy, Some(off.clone()));
            assert!(!fetched.message_status_on());

            db.update_user(
                &id,
                &PartialUser {
                    display_name: Some("Kept".to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();
            assert_eq!(db.fetch_user(&id).await.unwrap().privacy, Some(off));

            let on_id = Ulid::new().to_string();
            let mut stored_on = user(&on_id, None);
            stored_on.privacy = Some(UserPrivacy {
                message_status: true,
            });
            db.insert_user(&stored_on).await.unwrap();
            assert!(db.fetch_user(&on_id).await.unwrap().message_status_on());
        });
    }

    /// Regression guard for the sparse-field trap: `badges` is skip-serialized
    /// when `None`, so an unbadged user has NO `badges` field on Mongo and a
    /// naive `{"badges": {"$ne": 0}}` returns them. The reference driver
    /// iterates a `HashMap` and passes either way — run under
    /// `TEST_DB=MONGODB` for this assertion to mean anything.
    #[tokio::test]
    async fn fetch_badged_users_skips_zero_and_absent_badges() {
        database_test!(|db| async move {
            // carries the FoundingStreamer bit
            db.insert_user(&user(
                "01TEST00000000000000BADGED",
                Some(UserBadges::FoundingStreamer as i32),
            ))
            .await
            .unwrap();
            // carries some OTHER badge: the driver must NOT filter by bit
            db.insert_user(&user("01TEST00000000000000BADGE1", Some(1)))
                .await
                .unwrap();
            // stored field, but no badges set
            db.insert_user(&user("01TEST0000000000000000ZER0", Some(0)))
                .await
                .unwrap();
            // no `badges` field on the stored document at all
            db.insert_user(&user("01TEST00000000000000NBADGE", None))
                .await
                .unwrap();
            // negative bitfield: only reachable by a direct DB write, but the
            // route's `as u32` bit test sign-extends -1 to 0xFFFFFFFF, which
            // has EVERY bit set -- including FoundingStreamer. Must not be
            // returned; excluding it at the source is the fail-closed choice.
            db.insert_user(&user("01TEST00000000000000NEGATV", Some(-1)))
                .await
                .unwrap();

            let mut ids: Vec<String> = db
                .fetch_badged_users()
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.id)
                .collect();
            ids.sort();

            // Sort both sides: this assertion is about set membership, the
            // ordering contract has its own test below.
            let mut expected = vec![
                "01TEST00000000000000BADGED".to_string(),
                "01TEST00000000000000BADGE1".to_string(),
            ];
            expected.sort();

            assert_eq!(
                ids, expected,
                "expected exactly the two users carrying a non-zero badge bitfield"
            );
        });
    }

    /// Both drivers promise newest-first, so a caller that caps the list keeps
    /// the same page whichever driver is behind it.
    #[tokio::test]
    async fn fetch_badged_users_orders_newest_first() {
        database_test!(|db| async move {
            db.insert_user(&user(
                "01TEST00000000000000BADGED",
                Some(UserBadges::FoundingStreamer as i32),
            ))
            .await
            .unwrap();
            db.insert_user(&user(
                "01TEST00000000000000BADGE1",
                Some(UserBadges::FoundingStreamer as i32),
            ))
            .await
            .unwrap();

            let ids: Vec<String> = db
                .fetch_badged_users()
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.id)
                .collect();

            // "01TEST00000000000000BADGED" > "01TEST00000000000000BADGE1" lexicographically
            assert_eq!(
                ids,
                vec![
                    "01TEST00000000000000BADGED".to_string(),
                    "01TEST00000000000000BADGE1".to_string()
                ]
            );
        });
    }

    /// Only `BADGED_USER_FIELDS` come back: the fields the directory reads
    /// survive, and private ones it never needs are not loaded at all.
    #[tokio::test]
    async fn fetch_badged_users_projects_to_the_listed_fields() {
        use crate::{
            ConnectionPlatform, DmGuard, ProfileVisibility, Relationship, RelationshipStatus,
            UserConnection, UserProfile, UserStatus,
        };

        database_test!(|db| async move {
            let mut full = user(
                "01TEST00000000000000BADGED",
                Some(UserBadges::FoundingStreamer as i32),
            );
            // Kept
            full.display_name = Some("Streamer".to_string());
            full.flags = Some(0);
            full.profile_visibility = Some(ProfileVisibility::Everyone);
            full.connections = Some(vec![UserConnection {
                platform: ConnectionPlatform::Twitch,
                handle: "streamer".to_string(),
                display_name: "Streamer".to_string(),
                live: true,
                live_title: Some("live now".to_string()),
                live_since: None,
            }]);
            full.dm_guard = Some(DmGuard {
                report_id: "01TEST00000000000000REPRT1".to_string(),
                flagged_at: Timestamp::now_utc(),
                paused: true,
                cleared_at: None,
                recipients: 5,
                fingerprint: "fp".to_string(),
            });
            // Millisecond-exact, so it survives the stored round trip
            full.guest = Some(GuestInfo {
                expires_at: Timestamp::parse("2099-01-01T00:00:00.000Z").expect("valid timestamp"),
                server: "01TEST00000000000000SERVER".to_string(),
                // The upgrade mark must come through with the rest
                upgrading: Some(
                    Timestamp::parse("2098-01-01T00:00:00.000Z").expect("valid timestamp"),
                ),
            });
            // Dropped
            full.relations = Some(vec![Relationship {
                id: "01TEST00000000000000FR1END".to_string(),
                status: RelationshipStatus::Friend,
                note: Some("private note".to_string()),
            }]);
            full.status = Some(UserStatus {
                text: Some("status".to_string()),
                ..Default::default()
            });
            full.profile = Some(UserProfile {
                content: Some("bio".to_string()),
                ..Default::default()
            });
            full.pronouns = Some("they/them".to_string());
            full.privileged = true;
            full.referral_count = Some(3);
            db.insert_user(&full).await.unwrap();

            let fetched = db.fetch_badged_users().await.unwrap();
            assert_eq!(fetched.len(), 1);
            let fetched = &fetched[0];

            assert_eq!(fetched.id, full.id);
            assert_eq!(fetched.username, full.username);
            assert_eq!(fetched.discriminator, full.discriminator);
            assert_eq!(fetched.display_name, full.display_name);
            assert_eq!(fetched.badges, full.badges);
            assert_eq!(fetched.flags, full.flags);
            assert_eq!(fetched.profile_visibility, full.profile_visibility);
            assert_eq!(fetched.connections, full.connections);
            // Timestamps left out: their round trip is not what this pins
            let guard = |user: &User| {
                user.dm_guard
                    .as_ref()
                    .map(|g| (g.report_id.clone(), g.paused, g.cleared_at.is_some()))
            };
            assert_eq!(
                guard(fetched),
                guard(&full),
                "dm_guard was projected away; the directory's pause filter would never fire"
            );
            assert!(
                fetched.is_guest(),
                "guest was projected away; a guest would pass for an ordinary user"
            );
            assert_eq!(fetched.guest, full.guest);
            assert!(
                fetched
                    .guest
                    .as_ref()
                    .is_some_and(|guest| guest.upgrading.is_some()),
                "the upgrade mark was projected away"
            );

            assert_eq!(fetched.relations, None, "relations were loaded");
            assert_eq!(fetched.status, None, "status was loaded");
            assert_eq!(fetched.profile, None, "profile was loaded");
            assert_eq!(fetched.pronouns, None, "pronouns were loaded");
            assert!(!fetched.privileged, "privileged was loaded");
            assert_eq!(fetched.referral_count, None, "referral_count was loaded");
        });
    }

    const GUEST_HOME: &str = "01TEST00000000000000SERVER";
    const GUEST_ELSEWHERE: &str = "01TEST0000000000000SERVER2";
    const MODERATOR: &str = "01TEST00000000000000000M0D";

    /// A time relative to now, in whole milliseconds so that it survives the
    /// stored round trip on MongoDB
    fn from_now(offset: Duration) -> Timestamp {
        super::guest_stamp(Timestamp::now_utc() + offset)
    }

    fn guest_of(server: &str, expires_at: Timestamp) -> User {
        User {
            guest: Some(GuestInfo {
                expires_at,
                server: server.to_string(),
                upgrading: None,
            }),
            ..user(&Ulid::new().to_string(), None)
        }
    }

    fn live_guest() -> User {
        guest_of(GUEST_HOME, from_now(Duration::hours(1)))
    }

    fn lapsed_guest() -> User {
        guest_of(GUEST_HOME, from_now(Duration::hours(-1)))
    }

    fn ordinary_user() -> User {
        user(&Ulid::new().to_string(), None)
    }

    /// A purge claim with a record a later claim must not overwrite
    fn purge_claim(claimed_at: Timestamp) -> GuestPurge {
        GuestPurge {
            claimed_at,
            cause: "banned".to_string(),
            actor: Some(MODERATOR.to_string()),
            deleted: 7,
        }
    }

    /// A claim stamp one minute past the lease, and one a minute inside it
    fn stale_and_fresh_stamps() -> (Timestamp, Timestamp) {
        let lease_ago = Timestamp::now_utc() - GUEST_PURGE_LEASE;
        (
            super::guest_stamp(lease_ago - Duration::minutes(1)),
            super::guest_stamp(lease_ago + Duration::minutes(1)),
        )
    }

    async fn stored_guest(db: &crate::Database, id: &str) -> GuestInfo {
        db.fetch_user(id)
            .await
            .unwrap()
            .guest
            .expect("the row is still a guest")
    }

    fn sorted_ids(users: &[User]) -> Vec<String> {
        let mut ids: Vec<String> = users.iter().map(|user| user.id.clone()).collect();
        ids.sort();
        ids
    }

    /// Stamps are cut to whole milliseconds, and the lease is ten minutes
    #[test]
    fn guest_stamps_are_whole_milliseconds() {
        let now = Timestamp::UNIX_EPOCH + Duration::nanoseconds(1_700_000_000_123_456_789);
        assert_eq!(
            super::guest_stamp(now),
            Timestamp::UNIX_EPOCH + Duration::milliseconds(1_700_000_000_123)
        );
        assert_eq!(super::guest_stamp(super::guest_stamp(now)), super::guest_stamp(now));
        assert_eq!(
            super::guest_purge_cutoff(now),
            Timestamp::UNIX_EPOCH + Duration::milliseconds(1_700_000_000_123)
                - Duration::minutes(10)
        );
    }

    /// Only unexpired guests of the server count; one being upgraded does
    #[tokio::test]
    async fn count_guests_in_server_counts_live_guests_of_that_server() {
        database_test!(|db| async move {
            assert_eq!(db.count_guests_in_server(GUEST_HOME).await.unwrap(), 0);

            db.insert_user(&live_guest()).await.unwrap();
            db.insert_user(&live_guest()).await.unwrap();
            let parked = live_guest();
            db.insert_user(&parked).await.unwrap();
            assert!(db
                .claim_guest_upgrade(&parked.id, Timestamp::now_utc())
                .await
                .unwrap());

            db.insert_user(&lapsed_guest()).await.unwrap();
            db.insert_user(&guest_of(GUEST_ELSEWHERE, from_now(Duration::hours(1))))
                .await
                .unwrap();
            db.insert_user(&ordinary_user()).await.unwrap();

            assert_eq!(db.count_guests_in_server(GUEST_HOME).await.unwrap(), 3);
            assert_eq!(db.count_guests_in_server(GUEST_ELSEWHERE).await.unwrap(), 1);
            assert_eq!(
                db.count_guests_in_server("01TEST00000000000000N0BODY")
                    .await
                    .unwrap(),
                0
            );
        });
    }

    /// The single expire write needs the guest's own server, lowers the
    /// expiry to `now`, never raises it, and reaches a guest being upgraded
    #[tokio::test]
    async fn expire_guest_in_server_lowers_and_never_raises() {
        database_test!(|db| async move {
            let guest = live_guest();
            let original = guest.guest.as_ref().unwrap().expires_at;
            db.insert_user(&guest).await.unwrap();
            let ordinary = ordinary_user();
            db.insert_user(&ordinary).await.unwrap();

            let now = from_now(Duration::ZERO);
            assert!(!db
                .expire_guest_in_server(&guest.id, GUEST_ELSEWHERE, now)
                .await
                .unwrap());
            assert!(!db
                .expire_guest_in_server(&ordinary.id, GUEST_HOME, now)
                .await
                .unwrap());
            assert!(!db
                .expire_guest_in_server(&Ulid::new().to_string(), GUEST_HOME, now)
                .await
                .unwrap());
            assert_eq!(stored_guest(&db, &guest.id).await.expires_at, original);
            assert!(!db.fetch_user(&ordinary.id).await.unwrap().is_guest());

            assert!(db
                .expire_guest_in_server(&guest.id, GUEST_HOME, now)
                .await
                .unwrap());
            assert_eq!(stored_guest(&db, &guest.id).await.expires_at, now);
            assert!(db.fetch_user(&guest.id).await.unwrap().guest_expired());

            // A later time still names a guest of the server, but moves nothing
            assert!(db
                .expire_guest_in_server(&guest.id, GUEST_HOME, from_now(Duration::minutes(30)))
                .await
                .unwrap());
            assert_eq!(stored_guest(&db, &guest.id).await.expires_at, now);

            let parked = live_guest();
            db.insert_user(&parked).await.unwrap();
            assert!(db.claim_guest_upgrade(&parked.id, now).await.unwrap());
            assert!(db
                .expire_guest_in_server(&parked.id, GUEST_HOME, now)
                .await
                .unwrap());
            let stored = stored_guest(&db, &parked.id).await;
            assert_eq!(stored.expires_at, now);
            assert_eq!(stored.upgrading, Some(now), "the upgrade mark was lost");
        });
    }

    /// The server-wide expire write touches that server's guests only and
    /// never raises an expiry
    #[tokio::test]
    async fn expire_guests_of_server_lowers_every_guest_of_that_server() {
        database_test!(|db| async move {
            let live = live_guest();
            let parked = live_guest();
            let lapsed = lapsed_guest();
            let lapsed_at = lapsed.guest.as_ref().unwrap().expires_at;
            let elsewhere = guest_of(GUEST_ELSEWHERE, from_now(Duration::hours(1)));
            let elsewhere_at = elsewhere.guest.as_ref().unwrap().expires_at;
            for user in [&live, &parked, &lapsed, &elsewhere, &ordinary_user()] {
                db.insert_user(user).await.unwrap();
            }
            assert!(db
                .claim_guest_upgrade(&parked.id, Timestamp::now_utc())
                .await
                .unwrap());

            let now = from_now(Duration::ZERO);
            assert_eq!(
                db.expire_guests_of_server("01TEST00000000000000N0BODY", now)
                    .await
                    .unwrap(),
                0
            );
            assert_eq!(db.expire_guests_of_server(GUEST_HOME, now).await.unwrap(), 3);

            assert_eq!(stored_guest(&db, &live.id).await.expires_at, now);
            assert_eq!(stored_guest(&db, &parked.id).await.expires_at, now);
            assert_eq!(
                stored_guest(&db, &lapsed.id).await.expires_at,
                lapsed_at,
                "an expiry already in the past was moved"
            );
            assert_eq!(
                stored_guest(&db, &elsewhere.id).await.expires_at,
                elsewhere_at,
                "a guest of another server was expired"
            );
            assert_eq!(db.count_guests_in_server(GUEST_HOME).await.unwrap(), 0);
            assert_eq!(db.count_guests_in_server(GUEST_ELSEWHERE).await.unwrap(), 1);

            // Running it again with a later time raises nothing
            assert_eq!(
                db.expire_guests_of_server(GUEST_HOME, from_now(Duration::hours(2)))
                    .await
                    .unwrap(),
                3
            );
            assert_eq!(stored_guest(&db, &live.id).await.expires_at, now);
        });
    }

    /// Guest ids of one server, expired ones included, lowest first, capped
    #[tokio::test]
    async fn fetch_guest_ids_of_server_lists_that_server_only() {
        database_test!(|db| async move {
            let guests = [live_guest(), lapsed_guest(), live_guest()];
            for user in &guests {
                db.insert_user(user).await.unwrap();
            }
            db.insert_user(&guest_of(GUEST_ELSEWHERE, from_now(Duration::hours(1))))
                .await
                .unwrap();
            db.insert_user(&ordinary_user()).await.unwrap();

            let expected = sorted_ids(&guests);
            assert_eq!(
                db.fetch_guest_ids_of_server(GUEST_HOME, 10).await.unwrap(),
                expected
            );
            assert_eq!(
                db.fetch_guest_ids_of_server(GUEST_HOME, 2).await.unwrap(),
                expected[..2].to_vec()
            );
            assert!(db
                .fetch_guest_ids_of_server(GUEST_HOME, 0)
                .await
                .unwrap()
                .is_empty());
            assert!(db
                .fetch_guest_ids_of_server("01TEST00000000000000N0BODY", 10)
                .await
                .unwrap()
                .is_empty());
        });
    }

    /// A purge claim by id applies once, records who asked and why, ends
    /// the guest's time, and refuses everything that is not a claimable guest
    #[tokio::test]
    async fn claim_guest_purge_applies_once_and_refuses_excluded_states() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            let ordinary = ordinary_user();
            db.insert_user(&ordinary).await.unwrap();
            let parked = live_guest();
            db.insert_user(&parked).await.unwrap();
            assert!(db.claim_guest_upgrade(&parked.id, now).await.unwrap());

            for refused in [&ordinary.id, &parked.id, &Ulid::new().to_string()] {
                assert!(db
                    .claim_guest_purge(refused, None, now, "kicked", Some(MODERATOR))
                    .await
                    .unwrap()
                    .is_none());
            }
            assert_eq!(db.fetch_user(&ordinary.id).await.unwrap().guest_purge, None);
            assert_eq!(db.fetch_user(&parked.id).await.unwrap().guest_purge, None);

            // A live guest is claimed whatever its expiry
            let guest = live_guest();
            db.insert_user(&guest).await.unwrap();
            let claimed = db
                .claim_guest_purge(&guest.id, None, now, "kicked", Some(MODERATOR))
                .await
                .unwrap()
                .expect("a live guest is claimable");
            assert_eq!(claimed.id, guest.id);
            assert_eq!(
                claimed.guest_purge,
                Some(GuestPurge {
                    claimed_at: now,
                    cause: "kicked".to_string(),
                    actor: Some(MODERATOR.to_string()),
                    deleted: 0,
                })
            );
            assert_eq!(
                claimed.guest.as_ref().unwrap().expires_at,
                now,
                "the claim did not end the guest's time"
            );
            assert_eq!(db.fetch_user(&guest.id).await.unwrap(), claimed);

            // While the claim is fresh nobody else gets it
            assert!(db
                .claim_guest_purge(&guest.id, None, from_now(Duration::minutes(1)), "left", None)
                .await
                .unwrap()
                .is_none());
            assert_eq!(db.fetch_user(&guest.id).await.unwrap(), claimed);

            // No actor: the field is left out
            let quiet = lapsed_guest();
            let lapsed_at = quiet.guest.as_ref().unwrap().expires_at;
            db.insert_user(&quiet).await.unwrap();
            let claimed = db
                .claim_guest_purge(&quiet.id, None, now, "left", None)
                .await
                .unwrap()
                .expect("an expired guest is claimable");
            let purge = claimed.guest_purge.expect("the claim is on the row");
            assert_eq!(purge.cause, "left");
            assert_eq!(purge.actor, None);
            assert_eq!(
                claimed.guest.unwrap().expires_at,
                lapsed_at,
                "the claim raised an expiry that was already in the past"
            );
        });
    }

    /// A purge claim held to a server takes a guest of that server only,
    /// unclaimed or under a stale claim, and writes nothing on anyone else
    #[tokio::test]
    async fn claim_guest_purge_for_a_server_takes_only_its_guests() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);
            let (stale_at, _) = stale_and_fresh_stamps();

            let unclaimed = live_guest();
            let stale = User {
                guest_purge: Some(purge_claim(stale_at)),
                ..lapsed_guest()
            };
            let ordinary = ordinary_user();
            for user in [&unclaimed, &stale, &ordinary] {
                db.insert_user(user).await.unwrap();
            }

            // Another server, no server at all, and an id that is no server
            for id in [&unclaimed.id, &stale.id, &ordinary.id] {
                let before = db.fetch_user(id).await.unwrap();
                for server in [GUEST_ELSEWHERE, "", MODERATOR] {
                    assert!(
                        db.claim_guest_purge(id, Some(server), now, "banned", Some(MODERATOR))
                            .await
                            .unwrap()
                            .is_none(),
                        "a claim for server {server:?} took a row that is not its guest"
                    );
                }
                assert_eq!(
                    db.fetch_user(id).await.unwrap(),
                    before,
                    "a refused claim wrote to the row"
                );
            }

            // Its own server claims it
            let claimed = db
                .claim_guest_purge(&unclaimed.id, Some(GUEST_HOME), now, "banned", Some(MODERATOR))
                .await
                .unwrap()
                .expect("a guest of the server is claimable");
            assert_eq!(
                claimed.guest_purge,
                Some(GuestPurge {
                    claimed_at: now,
                    cause: "banned".to_string(),
                    actor: Some(MODERATOR.to_string()),
                    deleted: 0,
                })
            );
            assert_eq!(claimed.guest.as_ref().unwrap().expires_at, now);
            assert_eq!(db.fetch_user(&unclaimed.id).await.unwrap(), claimed);

            // A stale claim is taken over by its own server and keeps its record
            let retaken = db
                .claim_guest_purge(&stale.id, Some(GUEST_HOME), now, "kicked", None)
                .await
                .unwrap()
                .expect("a stale claim is claimable again");
            assert_eq!(
                retaken.guest_purge,
                Some(GuestPurge {
                    claimed_at: now,
                    ..purge_claim(stale_at)
                })
            );

            // An ordinary account is no server's guest
            assert!(db
                .claim_guest_purge(&ordinary.id, Some(GUEST_HOME), now, "banned", None)
                .await
                .unwrap()
                .is_none());
            assert_eq!(db.fetch_user(&ordinary.id).await.unwrap().guest_purge, None);
        });
    }

    /// A claim older than the lease is taken again and keeps its cause,
    /// actor and deleted count, however its stamp was stored; a claim inside
    /// the lease is left alone
    #[tokio::test]
    async fn stale_purge_claim_is_reclaimed_and_keeps_its_record() {
        use crate::PartialUser;

        database_test!(|db| async move {
            let (stale_at, fresh_at) = stale_and_fresh_stamps();
            let now = from_now(Duration::ZERO);

            // Written by a typed insert (Int64 on MongoDB) and through
            // `update_user` (an ISO string on MongoDB)
            let mut stale_ids = vec![];
            let mut fresh_ids = vec![];
            for (stamp, ids) in [(stale_at, &mut stale_ids), (fresh_at, &mut fresh_ids)] {
                let inserted = User {
                    guest_purge: Some(purge_claim(stamp)),
                    ..lapsed_guest()
                };
                db.insert_user(&inserted).await.unwrap();
                ids.push(inserted.id);

                let updated = lapsed_guest();
                db.insert_user(&updated).await.unwrap();
                db.update_user(
                    &updated.id,
                    &PartialUser {
                        guest_purge: Some(purge_claim(stamp)),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .unwrap();
                ids.push(updated.id);
            }

            for id in &fresh_ids {
                assert!(
                    db.claim_guest_purge(id, None, now, "expired", None)
                        .await
                        .unwrap()
                        .is_none(),
                    "a claim inside its lease was taken"
                );
                assert_eq!(
                    db.fetch_user(id).await.unwrap().guest_purge,
                    Some(purge_claim(fresh_at))
                );
            }

            // One by id, one through the expiry sweep
            let kept = GuestPurge {
                claimed_at: now,
                ..purge_claim(stale_at)
            };
            let by_id = db
                .claim_guest_purge(&stale_ids[0], None, now, "expired", None)
                .await
                .unwrap()
                .expect("a stale claim is claimable again");
            assert_eq!(by_id.guest_purge, Some(kept.clone()));

            let swept = db.claim_expired_guests(now, 10, false).await.unwrap();
            assert_eq!(sorted_ids(&swept), vec![stale_ids[1].clone()]);
            assert_eq!(swept[0].guest_purge, Some(kept.clone()));

            for id in &stale_ids {
                assert_eq!(db.fetch_user(id).await.unwrap().guest_purge, Some(kept.clone()));
                // The new stamp starts a new lease
                assert!(db
                    .claim_guest_purge(id, None, now, "expired", None)
                    .await
                    .unwrap()
                    .is_none());
            }
        });
    }

    /// The expiry sweep takes expired guests and stale claims only, once;
    /// with `ignore_expiry` it also takes live guests, but still never one
    /// being upgraded or one under a fresh claim
    #[tokio::test]
    async fn claim_expired_guests_takes_only_claimable_guests() {
        database_test!(|db| async move {
            let (stale_at, fresh_at) = stale_and_fresh_stamps();
            let now = from_now(Duration::ZERO);

            let due = lapsed_guest();
            let live = live_guest();
            let mut parked = lapsed_guest();
            parked.guest.as_mut().unwrap().upgrading = Some(from_now(Duration::hours(-2)));
            let mut parked_live = live_guest();
            parked_live.guest.as_mut().unwrap().upgrading = Some(from_now(Duration::minutes(-1)));
            let held = User {
                guest_purge: Some(purge_claim(fresh_at)),
                ..lapsed_guest()
            };
            let stale = User {
                guest_purge: Some(purge_claim(stale_at)),
                ..lapsed_guest()
            };
            let ordinary = ordinary_user();
            for user in [&due, &live, &parked, &parked_live, &held, &stale, &ordinary] {
                db.insert_user(user).await.unwrap();
            }

            assert!(db
                .claim_expired_guests(now, 0, false)
                .await
                .unwrap()
                .is_empty());

            let claimed = db.claim_expired_guests(now, 10, false).await.unwrap();
            assert_eq!(
                sorted_ids(&claimed),
                sorted_ids(&[due.clone(), stale.clone()])
            );
            for user in &claimed {
                let purge = user.guest_purge.as_ref().expect("the claim is on the row");
                assert_eq!(purge.claimed_at, now);
                if user.id == due.id {
                    assert_eq!(purge.cause, "expired");
                    assert_eq!(purge.actor, None);
                    assert_eq!(purge.deleted, 0);
                } else {
                    assert_eq!(
                        purge,
                        &GuestPurge {
                            claimed_at: now,
                            ..purge_claim(stale_at)
                        }
                    );
                }
                assert_eq!(&db.fetch_user(&user.id).await.unwrap(), user);
            }

            assert!(db
                .claim_expired_guests(now, 10, false)
                .await
                .unwrap()
                .is_empty());

            // The operator switch: expiry no longer matters
            let all = db.claim_expired_guests(now, 10, true).await.unwrap();
            assert_eq!(sorted_ids(&all), vec![live.id.clone()]);
            assert_eq!(all[0].guest_purge.as_ref().unwrap().cause, "expired");
            assert_eq!(
                all[0].guest.as_ref().unwrap().expires_at,
                now,
                "the claim did not end the guest's time"
            );

            for untouched in [&parked, &parked_live, &ordinary] {
                assert_eq!(
                    db.fetch_user(&untouched.id).await.unwrap().guest_purge,
                    None
                );
            }
            assert_eq!(
                db.fetch_user(&held.id).await.unwrap().guest_purge,
                Some(purge_claim(fresh_at))
            );
        });
    }

    /// The sweep takes the oldest expiry first and stops at the limit
    #[tokio::test]
    async fn claim_expired_guests_takes_the_oldest_first() {
        database_test!(|db| async move {
            let newest = guest_of(GUEST_HOME, from_now(Duration::hours(-1)));
            let oldest = guest_of(GUEST_HOME, from_now(Duration::hours(-3)));
            let middle = guest_of(GUEST_ELSEWHERE, from_now(Duration::hours(-2)));
            for user in [&newest, &oldest, &middle] {
                db.insert_user(user).await.unwrap();
            }

            let now = from_now(Duration::ZERO);
            let first: Vec<String> = db
                .claim_expired_guests(now, 2, false)
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.id)
                .collect();
            assert_eq!(first, vec![oldest.id.clone(), middle.id.clone()]);

            let second: Vec<String> = db
                .claim_expired_guests(now, 2, false)
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.id)
                .collect();
            assert_eq!(second, vec![newest.id.clone()]);
        });
    }

    /// Progress and the final delete apply only under the claim that is on
    /// the row; a runner whose claim was taken over is stopped by both
    #[tokio::test]
    async fn guest_purge_progress_and_delete_are_fenced() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);
            let guest = lapsed_guest();
            db.insert_user(&guest).await.unwrap();

            let stamp = db
                .claim_guest_purge(&guest.id, None, now, "left", None)
                .await
                .unwrap()
                .expect("claimed")
                .guest_purge
                .expect("the claim is on the row")
                .claimed_at;
            assert_eq!(stamp, now);
            let other = stamp + Duration::milliseconds(1);
            let deleted = |user: User| user.guest_purge.map(|purge| purge.deleted);

            assert!(!db
                .add_guest_purge_progress(&guest.id, other, 5)
                .await
                .unwrap());
            assert!(!db
                .add_guest_purge_progress(&Ulid::new().to_string(), stamp, 5)
                .await
                .unwrap());
            assert_eq!(deleted(db.fetch_user(&guest.id).await.unwrap()), Some(0));

            for step in [5, 0, 2] {
                assert!(db
                    .add_guest_purge_progress(&guest.id, stamp, step)
                    .await
                    .unwrap());
            }
            assert_eq!(deleted(db.fetch_user(&guest.id).await.unwrap()), Some(7));

            assert!(!db.delete_guest_user(&guest.id, other).await.unwrap());
            assert!(
                db.fetch_user(&guest.id).await.is_ok(),
                "a wrong claim stamp deleted the row"
            );
            assert!(db.delete_guest_user(&guest.id, stamp).await.unwrap());
            assert!(db.fetch_user(&guest.id).await.is_err());
            assert!(!db.delete_guest_user(&guest.id, stamp).await.unwrap());

            // A claim that was taken over: the first runner holds a dead stamp
            let (stale_at, _) = stale_and_fresh_stamps();
            let lost = User {
                guest_purge: Some(purge_claim(stale_at)),
                ..lapsed_guest()
            };
            db.insert_user(&lost).await.unwrap();
            assert!(db
                .add_guest_purge_progress(&lost.id, stale_at, 1)
                .await
                .unwrap());
            assert!(db
                .claim_guest_purge(&lost.id, None, now, "expired", None)
                .await
                .unwrap()
                .is_some());

            assert!(!db
                .add_guest_purge_progress(&lost.id, stale_at, 1)
                .await
                .unwrap());
            assert!(!db.delete_guest_user(&lost.id, stale_at).await.unwrap());
            assert_eq!(deleted(db.fetch_user(&lost.id).await.unwrap()), Some(8));
            assert!(db.delete_guest_user(&lost.id, now).await.unwrap());
        });
    }

    /// The final delete never removes a row that is not a guest, whatever
    /// claim it carries, nor a guest that holds no claim
    #[tokio::test]
    async fn delete_guest_user_refuses_everything_but_a_claimed_guest() {
        database_test!(|db| async move {
            let stamp = from_now(Duration::ZERO);

            // An ordinary user carrying a claim it should never have
            let ordinary = User {
                guest_purge: Some(purge_claim(stamp)),
                ..ordinary_user()
            };
            // An upgraded user that kept one
            let upgraded = User {
                guest_purge: Some(purge_claim(stamp)),
                upgraded_at: Some(stamp),
                ..ordinary_user()
            };
            // A guest nobody claimed, and one being upgraded
            let unclaimed = live_guest();
            let mut parked = User {
                guest_purge: Some(purge_claim(stamp)),
                ..live_guest()
            };
            parked.guest.as_mut().unwrap().upgrading = Some(stamp);
            for user in [&ordinary, &upgraded, &unclaimed, &parked] {
                db.insert_user(user).await.unwrap();
            }

            // A guest that went through the real upgrade
            let finished = live_guest();
            db.insert_user(&finished).await.unwrap();
            assert!(db.claim_guest_upgrade(&finished.id, stamp).await.unwrap());
            assert!(db.finish_guest_upgrade(&finished.id, stamp).await.unwrap());

            for id in [
                &ordinary.id,
                &upgraded.id,
                &unclaimed.id,
                &parked.id,
                &finished.id,
            ] {
                assert!(
                    !db.delete_guest_user(id, stamp).await.unwrap(),
                    "{id} was deleted"
                );
                assert!(!db.add_guest_purge_progress(id, stamp, 1).await.unwrap());
                assert!(db.fetch_user(id).await.is_ok(), "{id} is gone");
            }
        });
    }

    /// Run on one row at the same time, the upgrade claim and the purge
    /// claim never both apply, and one of them always does
    #[tokio::test]
    async fn purge_and_upgrade_claims_exclude_each_other() {
        database_test!(|db| async move {
            for round in 0..24 {
                let guest = live_guest();
                db.insert_user(&guest).await.unwrap();
                let now = Timestamp::now_utc();

                let (upgraded, purged) = if round % 2 == 0 {
                    tokio::join!(
                        db.claim_guest_upgrade(&guest.id, now),
                        db.claim_guest_purge(&guest.id, None, now, "kicked", None)
                    )
                } else {
                    let (purged, upgraded) = tokio::join!(
                        db.claim_guest_purge(&guest.id, None, now, "kicked", None),
                        db.claim_guest_upgrade(&guest.id, now)
                    );
                    (upgraded, purged)
                };
                let upgraded = upgraded.unwrap();
                let purged = purged.unwrap().is_some();
                assert!(
                    upgraded != purged,
                    "round {round}: upgrade claim {upgraded}, purge claim {purged}"
                );

                let stored = db.fetch_user(&guest.id).await.unwrap();
                assert_eq!(
                    stored.guest.expect("still a guest").upgrading.is_some(),
                    upgraded
                );
                assert_eq!(stored.guest_purge.is_some(), purged);
            }
        });
    }

    /// Concurrent purge claims on one row: exactly one gets it, by id and
    /// through the expiry sweep
    #[tokio::test]
    async fn concurrent_purge_claims_have_one_winner() {
        database_test!(|db| async move {
            for round in 0..12 {
                let now = Timestamp::now_utc();

                let guest = live_guest();
                db.insert_user(&guest).await.unwrap();
                let claims =
                    (0..4).map(|_| db.claim_guest_purge(&guest.id, None, now, "kicked", None));
                let won = futures::future::join_all(claims)
                    .await
                    .into_iter()
                    .filter(|claim| claim.as_ref().unwrap().is_some())
                    .count();
                assert_eq!(won, 1, "round {round}: {won} claims by id won");

                let swept = lapsed_guest();
                db.insert_user(&swept).await.unwrap();
                let (a, b) = tokio::join!(
                    db.claim_expired_guests(now, 10, false),
                    db.claim_expired_guests(now, 10, false)
                );
                let won = a
                    .unwrap()
                    .into_iter()
                    .chain(b.unwrap())
                    .filter(|user| user.id == swept.id)
                    .count();
                assert_eq!(won, 1, "round {round}: {won} sweeps claimed the guest");
            }
        });
    }

    /// The upgrade mark is set once on a live unclaimed guest, comes off
    /// again on rollback, and finishing turns the row into an ordinary user
    /// with `upgraded_at`
    #[tokio::test]
    async fn guest_upgrade_claim_rollback_and_finish() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            let ordinary = ordinary_user();
            let lapsed = lapsed_guest();
            let claimed = User {
                guest_purge: Some(purge_claim(now)),
                ..live_guest()
            };
            let guest = live_guest();
            for user in [&ordinary, &lapsed, &claimed, &guest] {
                db.insert_user(user).await.unwrap();
            }
            assert!(db.record_guest_reaction(&guest.id, "m1", 5).await.unwrap());

            // Nothing to claim, undo or finish on these
            let unknown = Ulid::new().to_string();
            for id in [&ordinary.id, &lapsed.id, &claimed.id, &unknown] {
                assert!(
                    !db.claim_guest_upgrade(id, now).await.unwrap(),
                    "{id} was marked"
                );
                assert!(!db.rollback_guest_upgrade(id).await.unwrap());
                assert!(!db.finish_guest_upgrade(id, now).await.unwrap());
            }
            assert_eq!(db.fetch_user(&ordinary.id).await.unwrap().upgraded_at, None);
            assert_eq!(stored_guest(&db, &lapsed.id).await.upgrading, None);
            assert_eq!(stored_guest(&db, &claimed.id).await.upgrading, None);

            // An unmarked guest cannot be finished or rolled back either
            assert!(!db.finish_guest_upgrade(&guest.id, now).await.unwrap());
            assert!(!db.rollback_guest_upgrade(&guest.id).await.unwrap());
            assert!(db.fetch_guests_mid_upgrade(10).await.unwrap().is_empty());

            assert!(db.claim_guest_upgrade(&guest.id, now).await.unwrap());
            let marked = db.fetch_user(&guest.id).await.unwrap();
            assert!(marked.is_guest(), "a guest being upgraded is still a guest");
            assert_eq!(
                marked.guest,
                Some(GuestInfo {
                    upgrading: Some(now),
                    ..guest.guest.clone().unwrap()
                })
            );
            assert!(!db.claim_guest_upgrade(&guest.id, now).await.unwrap());
            assert_eq!(
                sorted_ids(&db.fetch_guests_mid_upgrade(10).await.unwrap()),
                vec![guest.id.clone()]
            );
            assert!(db.fetch_guests_mid_upgrade(0).await.unwrap().is_empty());

            // Rollback: the same guest as before the claim
            assert!(db.rollback_guest_upgrade(&guest.id).await.unwrap());
            assert_eq!(db.fetch_user(&guest.id).await.unwrap().guest, guest.guest);
            assert!(!db.rollback_guest_upgrade(&guest.id).await.unwrap());

            // Finish
            assert!(db.claim_guest_upgrade(&guest.id, now).await.unwrap());
            let at = from_now(Duration::seconds(5));
            assert!(db.finish_guest_upgrade(&guest.id, at).await.unwrap());
            let finished = db.fetch_user(&guest.id).await.unwrap();
            assert!(!finished.is_guest());
            assert_eq!(finished.guest, None);
            assert_eq!(finished.upgraded_at, Some(at));
            assert_eq!(finished.guest_purge, None);
            assert!(
                finished.guest_reacted.is_empty(),
                "the guest-only reaction list outlived the upgrade"
            );
            assert_eq!(finished.username, guest.username);

            assert!(!db.finish_guest_upgrade(&guest.id, now).await.unwrap());
            assert!(!db.claim_guest_upgrade(&guest.id, now).await.unwrap());
            assert_eq!(
                db.fetch_user(&guest.id).await.unwrap().upgraded_at,
                Some(at),
                "a second finish moved upgraded_at"
            );
            assert!(db.fetch_guests_mid_upgrade(10).await.unwrap().is_empty());

            // Capped, oldest expiry first
            let sooner = guest_of(GUEST_HOME, from_now(Duration::minutes(30)));
            let later = guest_of(GUEST_ELSEWHERE, from_now(Duration::hours(2)));
            for user in [&later, &sooner] {
                db.insert_user(user).await.unwrap();
                assert!(db.claim_guest_upgrade(&user.id, now).await.unwrap());
            }
            let marked: Vec<String> = db
                .fetch_guests_mid_upgrade(1)
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.id)
                .collect();
            assert_eq!(marked, vec![sooner.id.clone()]);
        });
    }

    /// Under the purge claim that is on the row, a guest that is not being
    /// upgraded becomes an ordinary upgraded user, and the purge that held
    /// the claim can no longer delete it. Any other stamp or state is refused.
    #[tokio::test]
    async fn finish_guest_upgrade_claimed_needs_the_held_claim() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            let guest = live_guest();
            db.insert_user(&guest).await.unwrap();
            assert!(db.record_guest_reaction(&guest.id, "m1", 5).await.unwrap());
            let stamp = db
                .claim_guest_purge(&guest.id, None, now, "expired", None)
                .await
                .unwrap()
                .expect("claimed")
                .guest_purge
                .expect("the claim is on the row")
                .claimed_at;
            assert!(db
                .add_guest_purge_progress(&guest.id, stamp, 3)
                .await
                .unwrap());
            let other = stamp + Duration::milliseconds(1);
            let at = from_now(Duration::seconds(5));

            // A guest nobody claimed
            let unclaimed = live_guest();
            // A guest being upgraded that carries the same claim
            let mut parked = User {
                guest_purge: Some(purge_claim(stamp)),
                ..live_guest()
            };
            parked.guest.as_mut().unwrap().upgrading = Some(stamp);
            // An ordinary user carrying a claim it should never have
            let ordinary = User {
                guest_purge: Some(purge_claim(stamp)),
                ..ordinary_user()
            };
            for user in [&unclaimed, &parked, &ordinary] {
                db.insert_user(user).await.unwrap();
            }

            let unknown = Ulid::new().to_string();
            for id in [&unclaimed.id, &parked.id, &ordinary.id, &unknown] {
                assert!(
                    !db.finish_guest_upgrade_claimed(id, stamp, at).await.unwrap(),
                    "{id} was upgraded"
                );
            }
            assert_eq!(
                db.fetch_user(&unclaimed.id).await.unwrap().guest,
                unclaimed.guest
            );
            assert_eq!(db.fetch_user(&unclaimed.id).await.unwrap().upgraded_at, None);
            let still_parked = db.fetch_user(&parked.id).await.unwrap();
            assert_eq!(still_parked.guest, parked.guest);
            assert_eq!(still_parked.upgraded_at, None);
            assert!(still_parked.guest_purge.is_some());
            let still_ordinary = db.fetch_user(&ordinary.id).await.unwrap();
            assert_eq!(still_ordinary.upgraded_at, None);
            assert!(still_ordinary.guest_purge.is_some());

            // Another runner's stamp, and the strict finish, leave the guest alone
            assert!(!db
                .finish_guest_upgrade_claimed(&guest.id, other, at)
                .await
                .unwrap());
            assert!(!db.finish_guest_upgrade(&guest.id, at).await.unwrap());
            let held = db.fetch_user(&guest.id).await.unwrap();
            assert!(held.is_guest(), "a wrong claim stamp upgraded the guest");
            assert_eq!(held.upgraded_at, None);
            assert_eq!(held.guest_purge.map(|purge| purge.deleted), Some(3));

            // The held claim
            assert!(db
                .finish_guest_upgrade_claimed(&guest.id, stamp, at)
                .await
                .unwrap());
            let finished = db.fetch_user(&guest.id).await.unwrap();
            assert!(!finished.is_guest());
            assert_eq!(finished.guest, None);
            assert_eq!(finished.upgraded_at, Some(at));
            assert_eq!(finished.guest_purge, None);
            assert!(
                finished.guest_reacted.is_empty(),
                "the guest-only reaction list outlived the upgrade"
            );
            assert_eq!(finished.username, guest.username);

            // The purge that held the claim has nothing left to act on
            assert!(!db.delete_guest_user(&guest.id, stamp).await.unwrap());
            assert!(!db
                .add_guest_purge_progress(&guest.id, stamp, 1)
                .await
                .unwrap());
            assert!(db
                .claim_guest_purge(&guest.id, None, from_now(Duration::hours(1)), "kicked", None)
                .await
                .unwrap()
                .is_none());
            assert!(!db
                .finish_guest_upgrade_claimed(&guest.id, stamp, now)
                .await
                .unwrap());
            let after = db.fetch_user(&guest.id).await.unwrap();
            assert_eq!(after.upgraded_at, Some(at), "a second finish moved upgraded_at");
            assert_eq!(after.guest_purge, None);
        });
    }

    /// The reaction list takes a message once, stops at the cap, still
    /// answers true for a message it already holds, and is closed to anyone
    /// who is not a guest or is being removed
    #[tokio::test]
    async fn record_guest_reaction_caps_and_is_idempotent() {
        database_test!(|db| async move {
            let ordinary = ordinary_user();
            let guest = live_guest();
            let capped = live_guest();
            let removed = live_guest();
            for user in [&ordinary, &guest, &capped, &removed] {
                db.insert_user(user).await.unwrap();
            }

            assert!(!db.record_guest_reaction(&ordinary.id, "m1", 2).await.unwrap());
            assert!(db
                .fetch_user(&ordinary.id)
                .await
                .unwrap()
                .guest_reacted
                .is_empty());
            assert!(!db
                .record_guest_reaction(&Ulid::new().to_string(), "m1", 2)
                .await
                .unwrap());

            assert!(db.record_guest_reaction(&guest.id, "m1", 2).await.unwrap());
            assert!(db.record_guest_reaction(&guest.id, "m1", 2).await.unwrap());
            assert_eq!(
                db.fetch_user(&guest.id).await.unwrap().guest_reacted,
                vec!["m1".to_string()],
                "a repeated message grew the list"
            );
            assert!(db.record_guest_reaction(&guest.id, "m2", 2).await.unwrap());
            assert!(!db.record_guest_reaction(&guest.id, "m3", 2).await.unwrap());
            // Full, but these two are on it
            assert!(db.record_guest_reaction(&guest.id, "m1", 2).await.unwrap());
            assert!(db.record_guest_reaction(&guest.id, "m2", 2).await.unwrap());
            assert_eq!(
                db.fetch_user(&guest.id).await.unwrap().guest_reacted,
                vec!["m1".to_string(), "m2".to_string()]
            );

            assert!(!db.record_guest_reaction(&capped.id, "m1", 0).await.unwrap());
            assert!(db
                .fetch_user(&capped.id)
                .await
                .unwrap()
                .guest_reacted
                .is_empty());

            // Once a removal has claimed the guest nothing more is recorded
            assert!(db.record_guest_reaction(&removed.id, "m1", 2).await.unwrap());
            assert!(db
                .claim_guest_purge(&removed.id, None, Timestamp::now_utc(), "kicked", None)
                .await
                .unwrap()
                .is_some());
            assert!(!db.record_guest_reaction(&removed.id, "m2", 2).await.unwrap());
            assert!(!db.record_guest_reaction(&removed.id, "m1", 2).await.unwrap());
            assert_eq!(
                db.fetch_user(&removed.id).await.unwrap().guest_reacted,
                vec!["m1".to_string()]
            );
        });
    }

    /// Unexpired guests only, paged by id; one being upgraded is included
    #[tokio::test]
    async fn fetch_live_guests_pages_by_id() {
        database_test!(|db| async move {
            let guests = [
                live_guest(),
                guest_of(GUEST_ELSEWHERE, from_now(Duration::hours(1))),
                live_guest(),
            ];
            for user in &guests {
                db.insert_user(user).await.unwrap();
            }
            assert!(db
                .claim_guest_upgrade(&guests[0].id, Timestamp::now_utc())
                .await
                .unwrap());
            db.insert_user(&lapsed_guest()).await.unwrap();
            db.insert_user(&ordinary_user()).await.unwrap();

            let ids = sorted_ids(&guests);
            let page = |users: Vec<User>| users.into_iter().map(|user| user.id).collect::<Vec<_>>();

            assert_eq!(
                page(db.fetch_live_guests(None, 10).await.unwrap()),
                ids
            );
            assert_eq!(
                page(db.fetch_live_guests(None, 2).await.unwrap()),
                ids[..2].to_vec()
            );
            assert_eq!(
                page(db.fetch_live_guests(Some(ids[1].as_str()), 2).await.unwrap()),
                ids[2..].to_vec()
            );
            assert!(db
                .fetch_live_guests(Some(ids[2].as_str()), 2)
                .await
                .unwrap()
                .is_empty());
            assert!(db.fetch_live_guests(None, 0).await.unwrap().is_empty());
        });
    }

    #[cfg(feature = "mongodb")]
    fn unix_ms(at: Timestamp) -> bson::Bson {
        bson::Bson::Int64(
            at.duration_since(Timestamp::UNIX_EPOCH)
                .whole_milliseconds() as i64,
        )
    }

    #[cfg(feature = "mongodb")]
    async fn raw_user(mongo: &crate::MongoDb, id: &str) -> bson::Document {
        mongo
            .col::<bson::Document>("users")
            .find_one(bson::doc! { "_id": id })
            .await
            .unwrap()
            .expect("the user exists")
    }

    #[cfg(feature = "mongodb")]
    async fn raw_guest_expiry(mongo: &crate::MongoDb, id: &str) -> bson::Bson {
        raw_user(mongo, id)
            .await
            .get_document("guest")
            .expect("guest is a document")
            .get("expires_at")
            .cloned()
            .expect("expires_at is stored")
    }

    /// Insert a guest of the home server whose expiry is stored the way
    /// `update_user` would write it: as an ISO string
    #[cfg(feature = "mongodb")]
    async fn insert_iso_guest(
        db: &crate::Database,
        mongo: &crate::MongoDb,
        expires_at: Timestamp,
    ) -> User {
        let guest = guest_of(GUEST_HOME, expires_at);
        db.insert_user(&guest).await.unwrap();

        let iso = bson::to_bson(&expires_at).unwrap();
        assert!(
            matches!(iso, bson::Bson::String(_)),
            "the control: to_bson no longer writes a string: {iso:?}"
        );
        mongo
            .col::<bson::Document>("users")
            .update_one(
                bson::doc! { "_id": &guest.id },
                bson::doc! { "$set": { "guest.expires_at": iso } },
            )
            .await
            .unwrap();
        assert!(matches!(
            raw_guest_expiry(mongo, &guest.id).await,
            bson::Bson::String(_)
        ));

        guest
    }

    /// MongoDB only: a guest written through `insert_user` stores its expiry
    /// as Int64 milliseconds, and a row whose expiry is an ISO string is
    /// counted, listed, refused an upgrade once expired, claimed and expired
    /// all the same. Every write the ops make stores Int64.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn guest_expiry_is_int64_and_an_iso_string_is_honored() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            let now = from_now(Duration::ZERO);
            let in_an_hour = from_now(Duration::hours(1));
            let an_hour_ago = from_now(Duration::hours(-1));

            let typed = guest_of(GUEST_HOME, in_an_hour);
            db.insert_user(&typed).await.unwrap();
            assert_eq!(
                raw_guest_expiry(mongo, &typed.id).await,
                unix_ms(in_an_hour),
                "insert_user must store the expiry as Int64 milliseconds"
            );

            let live_iso = insert_iso_guest(&db, mongo, in_an_hour).await;
            let lapsed_iso = insert_iso_guest(&db, mongo, an_hour_ago).await;
            let parked_iso = insert_iso_guest(&db, mongo, in_an_hour).await;
            let other_iso = insert_iso_guest(&db, mongo, in_an_hour).await;

            // Read back as what they are
            assert!(!db.fetch_user(&live_iso.id).await.unwrap().guest_expired());
            assert!(db.fetch_user(&lapsed_iso.id).await.unwrap().guest_expired());

            // Counted and listed by their real expiry
            assert_eq!(db.count_guests_in_server(GUEST_HOME).await.unwrap(), 4);
            assert_eq!(
                sorted_ids(&db.fetch_live_guests(None, 10).await.unwrap()),
                sorted_ids(&[
                    typed.clone(),
                    live_iso.clone(),
                    parked_iso.clone(),
                    other_iso.clone()
                ])
            );

            // The upgrade claim reads the string too, and writes Int64
            assert!(!db.claim_guest_upgrade(&lapsed_iso.id, now).await.unwrap());
            assert!(db.claim_guest_upgrade(&parked_iso.id, now).await.unwrap());
            assert_eq!(
                raw_user(mongo, &parked_iso.id)
                    .await
                    .get_document("guest")
                    .unwrap()
                    .get("upgrading"),
                Some(&unix_ms(now))
            );

            // The sweep claims the expired string row and nothing else, and
            // the claim leaves Int64 behind
            let claimed = db.claim_expired_guests(now, 10, false).await.unwrap();
            assert_eq!(sorted_ids(&claimed), vec![lapsed_iso.id.clone()]);
            assert_eq!(raw_guest_expiry(mongo, &lapsed_iso.id).await, unix_ms(now));
            assert_eq!(
                raw_user(mongo, &lapsed_iso.id)
                    .await
                    .get_document("guest_purge")
                    .unwrap()
                    .get("claimed_at"),
                Some(&unix_ms(now))
            );
            assert!(db.delete_guest_user(&lapsed_iso.id, now).await.unwrap());

            // Expiring replaces the string, for one guest and for a server
            assert!(db
                .expire_guest_in_server(&live_iso.id, GUEST_HOME, now)
                .await
                .unwrap());
            assert_eq!(raw_guest_expiry(mongo, &live_iso.id).await, unix_ms(now));
            assert_eq!(db.count_guests_in_server(GUEST_HOME).await.unwrap(), 3);

            assert_eq!(db.expire_guests_of_server(GUEST_HOME, now).await.unwrap(), 4);
            for id in [&typed.id, &live_iso.id, &parked_iso.id, &other_iso.id] {
                assert_eq!(raw_guest_expiry(mongo, id).await, unix_ms(now));
            }
            assert_eq!(db.count_guests_in_server(GUEST_HOME).await.unwrap(), 0);

            // A later expire never raises the Int64 either
            assert!(db
                .expire_guest_in_server(&typed.id, GUEST_HOME, in_an_hour)
                .await
                .unwrap());
            assert_eq!(raw_guest_expiry(mongo, &typed.id).await, unix_ms(now));

            // Finishing an upgrade stores `upgraded_at` as Int64
            assert!(db.finish_guest_upgrade(&parked_iso.id, now).await.unwrap());
            let raw = raw_user(mongo, &parked_iso.id).await;
            assert_eq!(raw.get("upgraded_at"), Some(&unix_ms(now)));
            assert!(raw.get("guest").is_none(), "guest was left on the row");
        });
    }

    /// MongoDB only: a row whose `guest` is stored as an explicit null reads
    /// as an ordinary user, so no guest op may treat it as a guest, even
    /// when it carries a purge claim
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn a_null_guest_field_is_not_a_guest() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            let now = from_now(Duration::ZERO);
            let hollow = User {
                guest_purge: Some(purge_claim(now)),
                ..ordinary_user()
            };
            db.insert_user(&hollow).await.unwrap();
            mongo
                .col::<bson::Document>("users")
                .update_one(
                    bson::doc! { "_id": &hollow.id },
                    bson::doc! { "$set": { "guest": bson::Bson::Null } },
                )
                .await
                .unwrap();
            assert_eq!(
                raw_user(mongo, &hollow.id).await.get("guest"),
                Some(&bson::Bson::Null),
                "the control: guest is stored as an explicit null"
            );
            assert!(!db.fetch_user(&hollow.id).await.unwrap().is_guest());

            assert!(!db.delete_guest_user(&hollow.id, now).await.unwrap());
            assert!(!db
                .add_guest_purge_progress(&hollow.id, now, 1)
                .await
                .unwrap());
            assert!(!db.record_guest_reaction(&hollow.id, "m1", 5).await.unwrap());
            assert!(!db.claim_guest_upgrade(&hollow.id, now).await.unwrap());
            assert!(db
                .claim_guest_purge(&hollow.id, None, from_now(Duration::hours(1)), "kicked", None)
                .await
                .unwrap()
                .is_none());
            assert!(db
                .claim_expired_guests(from_now(Duration::hours(1)), 10, true)
                .await
                .unwrap()
                .is_empty());
            assert!(db.fetch_user(&hollow.id).await.is_ok());
        });
    }
}
