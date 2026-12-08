//! Turning a guest into a full account, one step at a time.
//!
//! The steps, in the order the upgrade route runs them:
//!
//! 1. [`claim`]: mark the guest as being upgraded (`guest.upgrading`). It is
//!    still a guest everywhere, and the purge leaves a marked guest alone.
//! 2. [`write_account`]: give the account its first email and password in
//!    one conditional write.
//! 3. [`release`]: drop the guest details from the user, then the guest mark
//!    from its sessions, in that order. Between the two the session is
//!    refused everywhere; the other order would let a guest session through
//!    the ordinary guards while the user is still a guest.
//! 4. [`announce`]: join the welcome server and tell other clients the guest
//!    tag is gone. Best effort.
//!
//! [`rollback`] undoes step 1 when step 2 was refused. Each step can be the
//! last one a crashed request ran; [`reconcile`] finishes or undoes what was
//! left behind, and every step can be run again.
//!
//! A run that stopped inside step 3, after the user write, leaves an
//! ordinary user whose sessions still carry the guest mark. That mark is
//! what [`reconcile`] finds it by: it runs step 4 and then takes the mark
//! off, in that order, so a pass that fails part way is run again by the
//! next one and a pass that finished leaves nothing to find.
//!
//! Two rules hold throughout:
//!
//! - The guest details are only ever removed from a user whose account has a
//!   password, and never put back on one that has.
//! - The welcome server only ever sees the user read again after the guest
//!   details were removed.
//!
//! Guest state is written through the guest ops only, never through
//! `User::update`.

use std::collections::HashSet;

use iso8601_timestamp::{Duration, Timestamp};
use revolt_config::config;
use revolt_models::v0;
use revolt_result::{Error, ErrorType, Result};
use ulid::Ulid;

use crate::{
    events::client::EventV1,
    util::{
        email::{is_invalid_tld_address, normalise_email, validate_email},
        noemail_guard::{join_welcome, lacks_confirmed_email},
    },
    Database, User,
};

/// How long after a marked guest's expiry the reconciler waits before it
/// takes the mark off. No upgrade starts on an expired guest, and none that
/// started before the expiry is still between its steps this much later.
const UNPARK_GRACE: Duration = Duration::minutes(10);

/// A guest this young is not looked at by the orphan sweep: its member row
/// is the last thing its creation writes.
const ORPHAN_GRACE_MS: i64 = 10 * 60 * 1000;

/// Marked guests looked at per pass
const UPGRADE_BATCH: usize = 200;

/// Guest-marked sessions looked at per pass
const SESSION_BATCH: usize = 1000;

/// Live guests read per page of the orphan sweep, and the most pages a pass
/// reads
const ORPHAN_PAGE: usize = 200;
const ORPHAN_MAX_PAGES: usize = 100;

/// What [`claim`] found
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The guest is now marked as being upgraded
    Claimed,
    /// The guest was marked already (a retry) and has not expired
    AlreadyParked,
    /// Not a guest that can be upgraded: no such user, not a guest, expired,
    /// or being removed
    NotAGuest,
}

/// What [`write_account`] did
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountWrite {
    /// The account now holds the address and the password
    Written,
    /// The account already holds exactly this address, and a password
    AlreadyWritten,
    /// Nothing was written: the address is not acceptable or is taken, the
    /// user is not a guest being upgraded, or the account is not a bare
    /// guest account
    Refused,
}

/// Whether a failed read says "there is no such row"
fn is_missing(err: &Error) -> bool {
    matches!(
        err.error_type,
        ErrorType::NotFound | ErrorType::UnknownUser
    )
}

/// Whether the account of `user_id` has a password. No account row: false.
async fn account_has_password(db: &Database, user_id: &str) -> Result<bool> {
    match db.fetch_account(user_id).await {
        Ok(account) => Ok(!account.password_absent),
        Err(err) if is_missing(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

/// Step 1: mark the guest as being upgraded.
///
/// [`Claim::AlreadyParked`] when the mark was already there and the guest
/// has not expired at `now`, so a retry carries on where it stopped. An
/// expired guest gets [`Claim::NotAGuest`] even when it is marked: nothing
/// may start on it any more.
pub async fn claim(db: &Database, user_id: &str, now: Timestamp) -> Result<Claim> {
    if db.claim_guest_upgrade(user_id, now).await? {
        return Ok(Claim::Claimed);
    }

    let user = match db.fetch_user(user_id).await {
        Ok(user) => user,
        Err(err) if is_missing(&err) => return Ok(Claim::NotAGuest),
        Err(err) => return Err(err),
    };

    Ok(match &user.guest {
        Some(guest)
            if guest.upgrading.is_some()
                && guest.expires_at > now
                && user.guest_purge.is_none() =>
        {
            Claim::AlreadyParked
        }
        _ => Claim::NotAGuest,
    })
}

/// Step 2: give the guest's account its first email and password.
///
/// `password_hash` is the finished hash. The address is checked here
/// (everything `validate_email` refuses is refused, on the typed and on the
/// normalised form) and normalised here.
///
/// The stored user is read first and must be a guest carrying the upgrade
/// mark. The account write itself cannot tell a guest's account from an
/// ordinary account that has no email and no password yet (a passkey
/// sign-up), so this check is what keeps such an account from being written.
///
/// A refusal changes nothing. The caller then runs [`rollback`].
pub async fn write_account(
    db: &Database,
    user_id: &str,
    email: &str,
    password_hash: &str,
) -> Result<AccountWrite> {
    if password_hash.is_empty() || validate_email(email).is_err() {
        return Ok(AccountWrite::Refused);
    }

    let email_normalised = normalise_email(email.to_string());
    if is_invalid_tld_address(&email_normalised) {
        return Ok(AccountWrite::Refused);
    }

    match db.fetch_user(user_id).await {
        Ok(user) if user.guest_upgrading() => {}
        Ok(_) => return Ok(AccountWrite::Refused),
        Err(err) if is_missing(&err) => return Ok(AccountWrite::Refused),
        Err(err) => return Err(err),
    }

    if db
        .upgrade_guest_account(user_id, email, &email_normalised, password_hash)
        .await?
    {
        return Ok(AccountWrite::Written);
    }

    // A twin request, or a write whose answer was lost, has already stored
    // this address
    match db.fetch_account(user_id).await {
        Ok(account)
            if !account.email_absent && !account.password_absent && account.email == email =>
        {
            Ok(AccountWrite::AlreadyWritten)
        }
        Ok(_) => Ok(AccountWrite::Refused),
        Err(err) if is_missing(&err) => Ok(AccountWrite::Refused),
        Err(err) => Err(err),
    }
}

/// Undo step 1: take the upgrade mark off again, so the guest is a plain
/// guest. `Ok(true)` when the mark was removed.
///
/// The account is read first. If it has a password the upgrade is completed
/// instead ([`release`], then [`announce`]) and the answer is `Ok(false)`:
/// a guest marker is never restored on an account with credentials.
pub async fn rollback(db: &Database, user_id: &str, now: Timestamp) -> Result<bool> {
    if account_has_password(db, user_id).await? {
        let user = release(db, user_id, now).await?;
        announce(db, &user).await;
        return Ok(false);
    }

    db.rollback_guest_upgrade(user_id).await
}

/// Step 3: turn the marked guest into an ordinary user, then take the guest
/// mark off its sessions, in that order. Returns the user read again
/// afterwards, which is the only one [`announce`] may be given.
///
/// Refused with `InvalidOperation` unless the account has a password.
///
/// Can be run again, and that is how a run that stopped after the user
/// write is finished: when the write matches nothing because an earlier
/// run already made it (the user is no longer a guest and carries
/// `upgraded_at`), the session marks are still cleared and the call
/// succeeds with the user to hand to [`announce`]. A user that is still a
/// guest afterwards is `InvalidOperation`, and its sessions keep their
/// mark.
pub async fn release(db: &Database, user_id: &str, now: Timestamp) -> Result<User> {
    require_password(db, user_id).await?;
    let applied = db.finish_guest_upgrade(user_id, now).await?;
    settle_sessions(db, user_id, applied).await
}

/// [`release`] from under a held purge claim: for the removal of a guest
/// that finds credentials on the account. `claimed_at` is the stamp of the
/// caller's claim. Once this applied, the claim's fenced delete can no
/// longer match the user.
pub async fn release_claimed(
    db: &Database,
    user_id: &str,
    claimed_at: Timestamp,
    now: Timestamp,
) -> Result<User> {
    require_password(db, user_id).await?;
    let applied = db
        .finish_guest_upgrade_claimed(user_id, claimed_at, now)
        .await?;
    settle_sessions(db, user_id, applied).await
}

/// Refuse with `InvalidOperation` unless the account of `user_id` has a
/// password: a guest without credentials must stay a guest
async fn require_password(db: &Database, user_id: &str) -> Result<()> {
    if account_has_password(db, user_id).await? {
        Ok(())
    } else {
        Err(create_error!(InvalidOperation))
    }
}

/// The second half of [`release`]: clear the session marks of a user that is
/// no longer a guest, and return the user read again.
///
/// `applied` is whether this run's user write matched. If it did not, the
/// user is read BEFORE anything is cleared: the marks only ever come off the
/// sessions of a user that was upgraded.
async fn settle_sessions(db: &Database, user_id: &str, applied: bool) -> Result<User> {
    if !applied {
        let user = db.fetch_user(user_id).await?;
        if user.is_guest() || user.upgraded_at.is_none() {
            return Err(create_error!(InvalidOperation));
        }
    }

    db.clear_session_guest_marks(user_id).await?;

    let user = db.fetch_user(user_id).await?;
    if user.is_guest() {
        return Err(create_error!(InvalidOperation));
    }

    Ok(user)
}

/// Step 4: join the welcome server, then tell other clients the guest tag is
/// gone. Best effort, never fails.
///
/// `user` must be the user [`release`] returned. Nothing at all happens for
/// a user that is still a guest, or that was never upgraded.
pub async fn announce(db: &Database, user: &User) {
    let welcome = config().await.features.welcome_server;
    announce_with(db, user, welcome).await
}

/// [`announce`] with the configured welcome server passed in
async fn announce_with(db: &Database, user: &User, welcome: Option<String>) {
    if user.is_guest() || user.upgraded_at.is_none() {
        return;
    }

    // The welcome server takes confirmed addresses only; the upgrade stored
    // one. A failed read joins nothing.
    if matches!(lacks_confirmed_email(db, user).await, Ok(false)) {
        join_welcome(db, user, welcome).await;
    }

    EventV1::UserUpdate {
        id: user.id.clone(),
        data: v0::PartialUser::default(),
        clear: vec![v0::FieldsUser::Guest],
        event_id: Some(Ulid::new().to_string()),
    }
    .p_user(user.id.clone(), db)
    .await;
}

/// One reconciler pass. Run by crond every 10 minutes.
///
/// 1. Guests carrying the upgrade mark: when the account has a password the
///    upgrade is completed ([`release`], [`announce`]); otherwise the mark
///    is taken off, but only once the guest's expiry is `UNPARK_GRACE` in
///    the past, so an upgrade that is between its steps is never cut off.
/// 2. Guest-marked sessions whose user is no longer a guest. When the user
///    was upgraded, its upgrade stopped after the user write: it is
///    announced ([`announce`]) and then the marks are cleared. The session
///    is deleted when the user was never upgraded or is gone.
/// 3. Orphans: a live guest with no member row in its server is expired.
///
/// Each part reads a bounded batch. A failure on one row is logged and the
/// pass carries on; a batch that could not be read at all is returned as the
/// error once the other parts have run.
pub async fn reconcile(db: &Database, now: Timestamp) -> Result<()> {
    let welcome = config().await.features.welcome_server;
    reconcile_with(db, now, welcome).await
}

/// [`reconcile`] with the configured welcome server passed in
async fn reconcile_with(db: &Database, now: Timestamp, welcome: Option<String>) -> Result<()> {
    let upgrades = reconcile_upgrades(db, now, &welcome).await;
    let sessions = reconcile_sessions(db, &welcome).await;
    let orphans = reconcile_orphans(db, now).await;

    upgrades.and(sessions).and(orphans)
}

/// Part 1 of [`reconcile`]
async fn reconcile_upgrades(
    db: &Database,
    now: Timestamp,
    welcome: &Option<String>,
) -> Result<()> {
    for user in db.fetch_guests_mid_upgrade(UPGRADE_BATCH).await? {
        let Some(guest) = &user.guest else {
            continue;
        };

        let has_password = match account_has_password(db, &user.id).await {
            Ok(has_password) => has_password,
            Err(err) => {
                log::warn!(
                    "Guest upgrade of {} could not be reconciled, the account could not be read: {:?}",
                    user.id,
                    err.error_type
                );
                continue;
            }
        };

        if has_password {
            match release(db, &user.id, now).await {
                Ok(upgraded) => announce_with(db, &upgraded, welcome.clone()).await,
                Err(err) => log::warn!(
                    "Guest upgrade of {} could not be completed: {:?}",
                    user.id,
                    err.error_type
                ),
            }
        } else if guest
            .expires_at
            .checked_add(UNPARK_GRACE)
            .is_some_and(|due| due <= now)
        {
            if let Err(err) = rollback(db, &user.id, now).await {
                log::warn!(
                    "Guest upgrade of {} could not be undone: {:?}",
                    user.id,
                    err.error_type
                );
            }
        }
    }

    Ok(())
}

/// Part 2 of [`reconcile`]
async fn reconcile_sessions(db: &Database, welcome: &Option<String>) -> Result<()> {
    // Users whose upgrade was finished in this pass
    let mut finished: HashSet<String> = HashSet::new();

    for session in db.fetch_guest_marked_sessions(SESSION_BATCH).await? {
        let delete = match db.fetch_user(&session.user_id).await {
            // A guest's session: as it should be
            Ok(user) if user.is_guest() => continue,
            // Upgraded, and the mark was left behind: the upgrade stopped
            // after its user write. This is the user as read now, and it
            // is no longer a guest.
            Ok(user) if user.upgraded_at.is_some() => {
                if finished.insert(user.id.clone()) {
                    finish_stopped_release(db, &user, welcome.clone()).await;
                }
                continue;
            }
            // Never upgraded, yet not a guest: the session has no business
            // being there
            Ok(_) => true,
            Err(err) if is_missing(&err) => true,
            Err(err) => {
                log::warn!(
                    "Guest session {} could not be checked, its user could not be read: {:?}",
                    session.id,
                    err.error_type
                );
                false
            }
        };

        if delete {
            if let Err(err) = db.delete_session(&session.id).await {
                log::warn!(
                    "Stray guest session {} could not be deleted: {:?}",
                    session.id,
                    err.error_type
                );
            }
        }
    }

    Ok(())
}

/// Finish an upgrade that stopped after its user write: step 4, then the
/// session marks.
///
/// `user` is the stored user as read now. Nothing happens unless it is an
/// upgraded user that is no longer a guest. The marks come off last because
/// they are how a later pass finds this user: when anything here fails, the
/// next pass runs all of it again. Announcing twice does no harm: a member
/// of the welcome server is not joined again, and the event only repeats
/// what clients know.
async fn finish_stopped_release(db: &Database, user: &User, welcome: Option<String>) {
    if user.is_guest() || user.upgraded_at.is_none() {
        return;
    }

    announce_with(db, user, welcome).await;

    if let Err(err) = db.clear_session_guest_marks(&user.id).await {
        log::warn!(
            "Guest marks on the sessions of {} could not be cleared: {:?}",
            user.id,
            err.error_type
        );
    }
}

/// Whether the guest was created too recently for the orphan sweep. An id
/// that carries no time counts as old.
fn too_new_for_orphan_sweep(user: &User, now: Timestamp) -> bool {
    let now_ms = now
        .duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64;

    Ulid::from_string(&user.id)
        .is_ok_and(|id| id.timestamp_ms() as i64 > now_ms.saturating_sub(ORPHAN_GRACE_MS))
}

/// Part 3 of [`reconcile`]
async fn reconcile_orphans(db: &Database, now: Timestamp) -> Result<()> {
    let mut after: Option<String> = None;

    for page in 0..ORPHAN_MAX_PAGES {
        let guests = db.fetch_live_guests(after.as_deref(), ORPHAN_PAGE).await?;
        let Some(last) = guests.last() else {
            return Ok(());
        };
        after = Some(last.id.clone());
        let full_page = guests.len() == ORPHAN_PAGE;

        for user in &guests {
            let Some(guest) = &user.guest else {
                continue;
            };

            if too_new_for_orphan_sweep(user, now) {
                continue;
            }

            match db.fetch_member(&guest.server, &user.id).await {
                Ok(_) => {}
                Err(err) if matches!(err.error_type, ErrorType::NotFound) => {
                    if let Err(err) = db.expire_guest_in_server(&user.id, &guest.server, now).await
                    {
                        log::warn!(
                            "Guest {} with no membership could not be expired: {:?}",
                            user.id,
                            err.error_type
                        );
                    }
                }
                Err(err) => log::warn!(
                    "Membership of guest {} could not be read: {:?}",
                    user.id,
                    err.error_type
                ),
            }
        }

        if !full_page {
            return Ok(());
        }

        if page + 1 == ORPHAN_MAX_PAGES {
            log::warn!("Guest orphan sweep stopped at its page limit; the rest waits for a later pass");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Duration, Timestamp};
    use ulid::Ulid;

    use super::*;
    use crate::{
        Account, EmailVerification, GuestInfo, Member, MemberCompositeKey, Server, Session,
    };

    const HOME: &str = "01TEST00000000000000SERVER";
    const HASH: &str = "not-a-real-hash";

    /// A time relative to now, in whole milliseconds so that it survives the
    /// stored round trip on MongoDB
    fn from_now(offset: Duration) -> Timestamp {
        let millis = (Timestamp::now_utc() + offset)
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64;
        Timestamp::UNIX_EPOCH + Duration::milliseconds(millis)
    }

    /// A fresh user id dated `age` ago
    fn id_aged(age: Duration) -> String {
        let millis = from_now(-age)
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as u64;
        Ulid::from_parts(millis, Ulid::new().random()).to_string()
    }

    /// An ordinary user, created an hour ago
    fn human() -> User {
        let id = id_aged(Duration::hours(1));
        User {
            username: format!("u{}", &id[16..]),
            discriminator: "0001".to_string(),
            id,
            ..Default::default()
        }
    }

    /// A guest of `server`, created an hour ago
    fn guest_of(server: &str, expires_at: Timestamp) -> User {
        User {
            guest: Some(GuestInfo {
                expires_at,
                server: server.to_string(),
                upgrading: None,
            }),
            ..human()
        }
    }

    /// An account with a verified address and a password
    fn full_account(user_id: &str, email: &str) -> Account {
        Account {
            id: user_id.to_string(),
            email: email.to_string(),
            email_normalised: normalise_email(email.to_string()),
            password: HASH.to_string(),
            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        }
    }

    /// The account of a guest, and of a passkey sign-up with no email: a
    /// stand-in address and no usable password
    fn bare_account(user_id: &str) -> Account {
        let stand_in = crate::util::email::generate_placeholder_email();
        Account {
            password_absent: true,
            email_absent: true,
            ..full_account(user_id, &stand_in)
        }
    }

    fn session_of(user_id: &str, guest: bool) -> Session {
        let id = Ulid::new().to_string();
        Session {
            token: format!("token-{id}"),
            id,
            user_id: user_id.to_string(),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        }
    }

    async fn add_member(db: &Database, server: &str, user_id: &str) {
        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: server.to_string(),
                user: user_id.to_string(),
            },
            ..Default::default()
        })
        .await
        .unwrap();
    }

    /// A stored live guest of `HOME` the way its creation leaves it: user,
    /// bare account, one marked session, member row. Returns the user and
    /// the session id.
    async fn store_guest(db: &Database) -> (User, String) {
        let user = guest_of(HOME, from_now(Duration::hours(1)));
        db.insert_user(&user).await.unwrap();
        db.save_account(&bare_account(&user.id)).await.unwrap();
        let session = session_of(&user.id, true);
        db.save_session(&session).await.unwrap();
        add_member(db, HOME, &user.id).await;
        (user, session.id)
    }

    /// A stored server with id `id`, no channels and no members
    async fn store_server(db: &Database, id: &str) -> Server {
        let server: Server = serde_json::from_value(serde_json::json!({
            "_id": id,
            "owner": Ulid::new().to_string(),
            "name": "welcome",
            "channels": [],
            "default_permissions": 0,
        }))
        .unwrap();
        db.insert_server(&server).await.unwrap();
        server
    }

    fn address_for(user_id: &str) -> String {
        format!("guest{}@example.test", user_id.to_lowercase())
    }

    async fn stored(db: &Database, user_id: &str) -> User {
        db.fetch_user(user_id).await.unwrap()
    }

    async fn session_marked(db: &Database, session_id: &str) -> bool {
        db.fetch_session(session_id).await.unwrap().guest
    }

    /// Assert the account is still the bare one it started as
    async fn assert_account_bare(db: &Database, user_id: &str, case: &str) {
        let account = db.fetch_account(user_id).await.unwrap();
        assert!(
            account.email_absent && account.password_absent,
            "{case}: the account was written"
        );
        assert!(
            crate::util::email::is_no_email_address(&account.email),
            "{case}: the stand-in address was replaced"
        );
    }

    /// Fails if: any step leaves the state the next one needs different from
    /// what the module says: the guest stops being a guest before `release`,
    /// the account is not written by `write_account`, the session mark comes
    /// off before the guest details, `upgraded_at` is not stamped, a second
    /// `release` fails or moves the stamp, or a finished user can be claimed
    /// again.
    #[tokio::test]
    async fn upgrade_runs_step_by_step() {
        database_test!(|db| async move {
            let (guest, session_id) = store_guest(&db).await;
            let email = address_for(&guest.id);
            let now = from_now(Duration::ZERO);

            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                claim(&db, &guest.id, now).await.unwrap(),
                Claim::AlreadyParked,
                "a retry finds the mark"
            );

            let parked = stored(&db, &guest.id).await;
            assert!(parked.is_guest() && parked.guest_upgrading());
            assert_account_bare(&db, &guest.id, "after the claim").await;

            assert_eq!(
                write_account(&db, &guest.id, &email, HASH).await.unwrap(),
                AccountWrite::Written
            );

            let account = db.fetch_account(&guest.id).await.unwrap();
            assert_eq!(account.email, email);
            assert_eq!(account.email_normalised, normalise_email(email.clone()));
            assert_eq!(account.password, HASH);
            assert!(!account.email_absent && !account.password_absent);
            assert_eq!(account.verification, EmailVerification::Verified);
            assert!(account.has_confirmed_email());

            // Still a guest in every way until `release`
            let written = stored(&db, &guest.id).await;
            assert!(written.is_guest() && written.guest_upgrading());
            assert!(written.upgraded_at.is_none());
            assert!(session_marked(&db, &session_id).await);

            let released = release(&db, &guest.id, now).await.unwrap();
            assert!(!released.is_guest());
            assert_eq!(released.upgraded_at, Some(now));
            assert!(released.guest_purge.is_none());
            assert_eq!(released, stored(&db, &guest.id).await);
            assert!(
                !session_marked(&db, &session_id).await,
                "the session kept its guest mark"
            );

            // Again, later: succeeds and changes nothing
            let again = release(&db, &guest.id, from_now(Duration::minutes(5)))
                .await
                .unwrap();
            assert_eq!(again, released);

            announce(&db, &released).await;

            assert_eq!(
                claim(&db, &guest.id, now).await.unwrap(),
                Claim::NotAGuest,
                "an upgraded user was claimed again"
            );
            assert!(!stored(&db, &guest.id).await.is_guest());
        });
    }

    /// Fails if: `release` turns a guest without credentials into an
    /// ordinary user (marked or not), or clears a session mark while the
    /// user is still a guest (the order that would let a guest session
    /// through the ordinary guards).
    #[tokio::test]
    async fn release_needs_credentials_and_never_clears_a_guests_session() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            // Marked, account untouched
            let (parked, parked_session) = store_guest(&db).await;
            assert_eq!(claim(&db, &parked.id, now).await.unwrap(), Claim::Claimed);
            let refusal = release(&db, &parked.id, now)
                .await
                .expect_err("a marked guest without a password was released");
            assert!(matches!(refusal.error_type, ErrorType::InvalidOperation));
            let after = stored(&db, &parked.id).await;
            assert!(after.is_guest() && after.guest_upgrading());
            assert!(after.upgraded_at.is_none());
            assert!(session_marked(&db, &parked_session).await);

            // Credentials on the account, but the mark is gone: the plain
            // release has nothing it may match
            let (plain, plain_session) = store_guest(&db).await;
            assert!(db
                .upgrade_guest_account(
                    &plain.id,
                    &address_for(&plain.id),
                    &address_for(&plain.id),
                    HASH
                )
                .await
                .unwrap());
            let refusal = release(&db, &plain.id, now)
                .await
                .expect_err("an unmarked guest was released");
            assert!(matches!(refusal.error_type, ErrorType::InvalidOperation));
            assert!(stored(&db, &plain.id).await.is_guest());
            assert!(
                session_marked(&db, &plain_session).await,
                "the session mark came off while the user is still a guest"
            );
        });
    }

    /// A request that stopped after step 1.
    ///
    /// Fails if: the reconciler takes the mark off before the guest's expiry
    /// is ten minutes in the past, leaves it on after that, or changes
    /// anything else about the guest.
    #[tokio::test]
    async fn reconcile_unparks_a_claimed_guest_only_after_the_grace() {
        database_test!(|db| async move {
            let (guest, session_id) = store_guest(&db).await;
            let expires_at = guest.guest.as_ref().unwrap().expires_at;
            assert_eq!(
                claim(&db, &guest.id, from_now(Duration::ZERO)).await.unwrap(),
                Claim::Claimed
            );

            for (case, now) in [
                ("now", from_now(Duration::ZERO)),
                ("at the expiry", expires_at),
                (
                    "just inside the grace",
                    expires_at + Duration::minutes(10) - Duration::milliseconds(1),
                ),
            ] {
                reconcile(&db, now).await.unwrap();
                assert!(
                    stored(&db, &guest.id).await.guest_upgrading(),
                    "{case}: the mark was taken off early"
                );
            }

            reconcile(&db, expires_at + Duration::minutes(10))
                .await
                .unwrap();

            let after = stored(&db, &guest.id).await;
            assert!(after.is_guest(), "the guest details are gone");
            assert!(!after.guest_upgrading(), "the mark is still there");
            assert_eq!(after.guest.as_ref().unwrap().expires_at, expires_at);
            assert!(after.upgraded_at.is_none());
            assert_account_bare(&db, &guest.id, "after the unpark").await;
            assert!(session_marked(&db, &session_id).await);
        });
    }

    /// A request that stopped after step 2.
    ///
    /// Fails if: the reconciler does not complete an upgrade whose account
    /// already has its password, or waits for the expiry to do it.
    #[tokio::test]
    async fn reconcile_completes_an_upgrade_whose_account_was_written() {
        database_test!(|db| async move {
            let (guest, session_id) = store_guest(&db).await;
            let now = from_now(Duration::ZERO);
            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &guest.id, &address_for(&guest.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );

            reconcile(&db, now).await.unwrap();

            let after = stored(&db, &guest.id).await;
            assert!(!after.is_guest(), "the upgrade was not completed");
            assert_eq!(after.upgraded_at, Some(now));
            assert!(!session_marked(&db, &session_id).await);

            // Nothing left to do
            reconcile(&db, now).await.unwrap();
            assert_eq!(stored(&db, &guest.id).await, after);
        });
    }

    /// A request that stopped between the two halves of step 3.
    ///
    /// Fails if: the reconciler leaves the mark on the session of an
    /// upgraded user, or deletes that session instead.
    #[tokio::test]
    async fn reconcile_clears_the_session_mark_of_an_upgraded_user() {
        database_test!(|db| async move {
            let (guest, session_id) = store_guest(&db).await;
            let now = from_now(Duration::ZERO);
            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &guest.id, &address_for(&guest.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );
            assert!(db.finish_guest_upgrade(&guest.id, now).await.unwrap());

            assert!(!stored(&db, &guest.id).await.is_guest());
            assert!(
                session_marked(&db, &session_id).await,
                "the user write alone must leave the session marked"
            );

            reconcile(&db, now).await.unwrap();

            assert!(
                !session_marked(&db, &session_id).await,
                "the mark was left on the session of an upgraded user"
            );
        });
    }

    /// Fails if: a marked session of a user that is not a guest and was
    /// never upgraded survives, a marked session with no user survives, the
    /// session of a guest is touched, or an unmarked session is touched.
    #[tokio::test]
    async fn reconcile_deletes_marked_sessions_that_belong_to_no_guest() {
        database_test!(|db| async move {
            // An ordinary user holding a marked session it should not have
            let ordinary = human();
            db.insert_user(&ordinary).await.unwrap();
            let stray = session_of(&ordinary.id, true);
            let own = session_of(&ordinary.id, false);
            db.save_session(&stray).await.unwrap();
            db.save_session(&own).await.unwrap();
            let ordinary = stored(&db, &ordinary.id).await;

            // A marked session whose user is gone
            let orphan = session_of(&Ulid::new().to_string(), true);
            db.save_session(&orphan).await.unwrap();

            // The controls: a live guest, and one whose time is up
            let (guest, guest_session) = store_guest(&db).await;
            let lapsed = guest_of(HOME, from_now(Duration::hours(-1)));
            db.insert_user(&lapsed).await.unwrap();
            let lapsed_session = session_of(&lapsed.id, true);
            db.save_session(&lapsed_session).await.unwrap();

            reconcile(&db, from_now(Duration::ZERO)).await.unwrap();

            assert!(
                db.fetch_session(&stray.id).await.is_err(),
                "a marked session of an ordinary user survived"
            );
            assert!(
                db.fetch_session(&orphan.id).await.is_err(),
                "a marked session with no user survived"
            );
            assert!(
                !session_marked(&db, &own.id).await,
                "the ordinary session is gone or marked"
            );
            assert!(session_marked(&db, &guest_session).await);
            assert!(session_marked(&db, &lapsed_session.id).await);
            assert!(stored(&db, &guest.id).await.is_guest());
            assert_eq!(stored(&db, &ordinary.id).await, ordinary);
        });
    }

    /// Fails if: `rollback` restores a plain guest on an account that has a
    /// password instead of completing the upgrade, reports that as a
    /// rollback, or stops taking the mark off an account without one.
    #[tokio::test]
    async fn rollback_completes_instead_when_the_account_has_a_password() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            // No password: the mark comes off and the guest stays a guest
            let (plain, plain_session) = store_guest(&db).await;
            assert_eq!(claim(&db, &plain.id, now).await.unwrap(), Claim::Claimed);
            assert!(rollback(&db, &plain.id, now).await.unwrap());
            let after = stored(&db, &plain.id).await;
            assert!(after.is_guest() && !after.guest_upgrading());
            assert!(session_marked(&db, &plain_session).await);
            assert!(
                !rollback(&db, &plain.id, now).await.unwrap(),
                "there was no mark left to take off"
            );
            assert_eq!(
                claim(&db, &plain.id, now).await.unwrap(),
                Claim::Claimed,
                "the guest can start again"
            );

            // A password: completed, never restored
            let (written, written_session) = store_guest(&db).await;
            assert_eq!(claim(&db, &written.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &written.id, &address_for(&written.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );
            assert!(
                !rollback(&db, &written.id, now).await.unwrap(),
                "completing is not a rollback"
            );
            let after = stored(&db, &written.id).await;
            assert!(
                !after.is_guest(),
                "a guest marker was left on an account with a password"
            );
            assert_eq!(after.upgraded_at, Some(now));
            assert!(!session_marked(&db, &written_session).await);
        });
    }

    /// Fails if: an address another account holds (as typed, in another
    /// spelling of the same mailbox, or in another letter case) is written,
    /// an address `validate_email` refuses is written, an empty hash is
    /// written, a guest that does not carry the mark is written, or a
    /// refusal changes the account or the user.
    #[tokio::test]
    async fn write_account_refuses_and_writes_nothing() {
        database_test!(|db| async move {
            let holder = human();
            db.save_account(&full_account(&holder.id, "taken.address@example.test"))
                .await
                .unwrap();

            let (guest, _) = store_guest(&db).await;
            let now = from_now(Duration::ZERO);
            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);

            for (case, email, hash) in [
                ("taken", "taken.address@example.test", HASH),
                ("taken, other spelling", "takenaddress+tag@example.test", HASH),
                ("taken, other case", "Taken.Address@Example.Test", HASH),
                ("not an address", "not-an-address", HASH),
                ("empty", "", HASH),
                ("reserved domain", "someone@other.invalid", HASH),
                ("stand-in domain", "someone@noemail.invalid", HASH),
                ("empty hash", "free.address@example.test", ""),
            ] {
                assert_eq!(
                    write_account(&db, &guest.id, email, hash).await.unwrap(),
                    AccountWrite::Refused,
                    "{case}"
                );
                assert_account_bare(&db, &guest.id, case).await;
                let user = stored(&db, &guest.id).await;
                assert!(user.is_guest() && user.guest_upgrading(), "{case}");
            }

            // A guest that was never claimed: its account is exactly as
            // writable, and must not be written
            let (unclaimed, _) = store_guest(&db).await;
            assert_eq!(
                write_account(&db, &unclaimed.id, &address_for(&unclaimed.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Refused
            );
            assert_account_bare(&db, &unclaimed.id, "unclaimed guest").await;

            // No such user
            assert_eq!(
                write_account(&db, &Ulid::new().to_string(), "nobody@example.test", HASH)
                    .await
                    .unwrap(),
                AccountWrite::Refused
            );

            // The control: the claimed guest takes a free address
            assert_eq!(
                write_account(&db, &guest.id, "free.address@example.test", HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );
        });
    }

    /// Fails if: a twin of a write that already landed is refused (the
    /// caller would roll back an upgrade that is half done), is written a
    /// second time, or another address passes as the twin.
    #[tokio::test]
    async fn write_account_knows_its_own_twin() {
        database_test!(|db| async move {
            let (guest, _) = store_guest(&db).await;
            let email = address_for(&guest.id);
            let now = from_now(Duration::ZERO);
            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);

            assert_eq!(
                write_account(&db, &guest.id, &email, HASH).await.unwrap(),
                AccountWrite::Written
            );
            assert_eq!(
                write_account(&db, &guest.id, &email, "another-hash")
                    .await
                    .unwrap(),
                AccountWrite::AlreadyWritten
            );
            assert_eq!(
                write_account(&db, &guest.id, "another.address@example.test", HASH)
                    .await
                    .unwrap(),
                AccountWrite::Refused
            );

            let account = db.fetch_account(&guest.id).await.unwrap();
            assert_eq!(account.email, email);
            assert_eq!(account.password, HASH, "the twin replaced the password");
        });
    }

    /// An ordinary account with no email and no password (a passkey
    /// sign-up) looks exactly like a guest's account.
    ///
    /// Fails if: any function here writes that account, marks or changes its
    /// user, or touches its session.
    #[tokio::test]
    async fn an_ordinary_passkey_only_account_is_never_touched() {
        database_test!(|db| async move {
            let user = human();
            db.insert_user(&user).await.unwrap();
            db.save_account(&bare_account(&user.id)).await.unwrap();
            let session = session_of(&user.id, false);
            db.save_session(&session).await.unwrap();

            // As stored, to compare against afterwards
            let user = stored(&db, &user.id).await;
            let account = db.fetch_account(&user.id).await.unwrap();

            let now = from_now(Duration::ZERO);

            assert_eq!(claim(&db, &user.id, now).await.unwrap(), Claim::NotAGuest);
            assert_eq!(
                write_account(&db, &user.id, "passkey.user@example.test", HASH)
                    .await
                    .unwrap(),
                AccountWrite::Refused
            );
            assert!(!rollback(&db, &user.id, now).await.unwrap());
            assert!(release(&db, &user.id, now).await.is_err());
            assert!(release_claimed(&db, &user.id, now, now).await.is_err());
            announce_with(&db, &user, None).await;
            reconcile(&db, now).await.unwrap();
            reconcile(&db, from_now(Duration::days(30))).await.unwrap();

            assert_eq!(db.fetch_account(&user.id).await.unwrap(), account);
            assert_eq!(stored(&db, &user.id).await, user);
            assert!(!session_marked(&db, &session.id).await);

            // An ordinary account WITH a password, holding a marked session
            // it should not have: `release` must not turn that into a full
            // session
            let other = human();
            db.insert_user(&other).await.unwrap();
            db.save_account(&full_account(&other.id, &address_for(&other.id)))
                .await
                .unwrap();
            let stray = session_of(&other.id, true);
            db.save_session(&stray).await.unwrap();
            let other = stored(&db, &other.id).await;

            assert!(release(&db, &other.id, now).await.is_err());
            assert!(release_claimed(&db, &other.id, now, now).await.is_err());
            assert!(
                session_marked(&db, &stray.id).await,
                "a marked session of a user that was never upgraded was opened up"
            );
            assert_eq!(stored(&db, &other.id).await, other);
        });
    }

    /// The removal of a guest finds credentials on the account.
    ///
    /// Fails if: `release_claimed` works without the claim's own stamp or
    /// without a password on the account, leaves the user a guest or under
    /// the claim, leaves the session marked, or the claim's delete can still
    /// remove the user afterwards.
    #[tokio::test]
    async fn release_claimed_completes_under_a_purge_claim() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            // Credentials on the account and no upgrade mark on the user
            let (guest, session_id) = store_guest(&db).await;
            let email = address_for(&guest.id);
            assert!(db
                .upgrade_guest_account(&guest.id, &email, &email, HASH)
                .await
                .unwrap());

            let claimed = db
                .claim_guest_purge(&guest.id, None, now, "expired", None)
                .await
                .unwrap()
                .expect("the purge claims an unmarked guest");
            let stamp = claimed.guest_purge.as_ref().unwrap().claimed_at;

            // Another runner's stamp
            let other = stamp - Duration::minutes(1);
            assert!(release_claimed(&db, &guest.id, other, now).await.is_err());
            assert!(stored(&db, &guest.id).await.is_guest());
            assert!(session_marked(&db, &session_id).await);

            let released = release_claimed(&db, &guest.id, stamp, now).await.unwrap();
            assert!(!released.is_guest());
            assert!(released.guest_purge.is_none());
            assert_eq!(released.upgraded_at, Some(now));
            assert!(!session_marked(&db, &session_id).await);

            assert!(
                !db.delete_guest_user(&guest.id, stamp).await.unwrap(),
                "the claim's delete removed an upgraded user"
            );
            assert_eq!(stored(&db, &guest.id).await, released);

            // Again: nothing to do, and it says so by succeeding
            assert_eq!(
                release_claimed(&db, &guest.id, stamp, now).await.unwrap(),
                released
            );

            // A claimed guest WITHOUT credentials stays a guest
            let (bare, bare_session) = store_guest(&db).await;
            let claimed = db
                .claim_guest_purge(&bare.id, None, now, "expired", None)
                .await
                .unwrap()
                .expect("claimed");
            let stamp = claimed.guest_purge.as_ref().unwrap().claimed_at;
            let refusal = release_claimed(&db, &bare.id, stamp, now)
                .await
                .expect_err("a guest without a password was released");
            assert!(matches!(refusal.error_type, ErrorType::InvalidOperation));
            assert!(stored(&db, &bare.id).await.is_guest());
            assert!(session_marked(&db, &bare_session).await);
        });
    }

    /// Fails if: an expired guest, a guest claimed for removal, a marked
    /// guest whose time ran out, an ordinary user or a missing user can
    /// start an upgrade.
    #[tokio::test]
    async fn claim_refuses_everything_but_a_live_unclaimed_guest() {
        database_test!(|db| async move {
            let now = from_now(Duration::ZERO);

            let lapsed = guest_of(HOME, from_now(Duration::hours(-1)));
            db.insert_user(&lapsed).await.unwrap();
            assert_eq!(claim(&db, &lapsed.id, now).await.unwrap(), Claim::NotAGuest);
            assert!(!stored(&db, &lapsed.id).await.guest_upgrading());

            let (purged, _) = store_guest(&db).await;
            db.claim_guest_purge(&purged.id, None, now, "kicked", None)
                .await
                .unwrap()
                .expect("claimed");
            assert_eq!(claim(&db, &purged.id, now).await.unwrap(), Claim::NotAGuest);
            assert!(!stored(&db, &purged.id).await.guest_upgrading());

            // Marked while live, then removed from its server: a retry must
            // not carry on
            let (kicked, _) = store_guest(&db).await;
            assert_eq!(claim(&db, &kicked.id, now).await.unwrap(), Claim::Claimed);
            assert!(db
                .expire_guest_in_server(&kicked.id, HOME, now)
                .await
                .unwrap());
            assert_eq!(
                claim(&db, &kicked.id, from_now(Duration::seconds(1)))
                    .await
                    .unwrap(),
                Claim::NotAGuest
            );

            let ordinary = human();
            db.insert_user(&ordinary).await.unwrap();
            let ordinary = stored(&db, &ordinary.id).await;
            assert_eq!(
                claim(&db, &ordinary.id, now).await.unwrap(),
                Claim::NotAGuest
            );
            assert_eq!(stored(&db, &ordinary.id).await, ordinary);

            assert_eq!(
                claim(&db, &Ulid::new().to_string(), now).await.unwrap(),
                Claim::NotAGuest
            );
        });
    }

    /// Fails if: a live guest with no member row in its server stays live,
    /// one with a member row is expired, a member row in another server
    /// counts, or a guest created a moment ago (whose member row is still
    /// to be written) is expired.
    #[tokio::test]
    async fn reconcile_expires_a_live_guest_with_no_membership() {
        database_test!(|db| async move {
            let expires_at = from_now(Duration::hours(1));

            let orphan = guest_of(HOME, expires_at);
            db.insert_user(&orphan).await.unwrap();

            let elsewhere = guest_of(HOME, expires_at);
            db.insert_user(&elsewhere).await.unwrap();
            add_member(&db, "01TEST0000000000000SERVER2", &elsewhere.id).await;

            // Marked for an upgrade: still expired, and still marked
            let parked = guest_of(HOME, expires_at);
            db.insert_user(&parked).await.unwrap();
            assert_eq!(
                claim(&db, &parked.id, from_now(Duration::ZERO)).await.unwrap(),
                Claim::Claimed
            );

            let (member, _) = store_guest(&db).await;
            let member_expiry = member.guest.as_ref().unwrap().expires_at;

            let fresh = User {
                id: Ulid::new().to_string(),
                ..guest_of(HOME, expires_at)
            };
            db.insert_user(&fresh).await.unwrap();

            let now = from_now(Duration::ZERO);
            reconcile(&db, now).await.unwrap();

            for (case, id) in [
                ("no member row", &orphan.id),
                ("member of another server only", &elsewhere.id),
                ("no member row, mid-upgrade", &parked.id),
            ] {
                let user = stored(&db, id).await;
                assert_eq!(
                    user.guest.as_ref().unwrap().expires_at,
                    now,
                    "{case}: not expired"
                );
                assert!(user.guest_expired(), "{case}");
            }
            assert!(stored(&db, &parked.id).await.guest_upgrading());

            let kept = stored(&db, &member.id).await;
            assert_eq!(
                kept.guest.as_ref().unwrap().expires_at,
                member_expiry,
                "a guest with a member row was expired"
            );

            let kept = stored(&db, &fresh.id).await;
            assert_eq!(
                kept.guest.as_ref().unwrap().expires_at,
                expires_at,
                "a guest created a moment ago was expired"
            );
        });
    }

    /// The welcome server is passed in: this crate's tests cannot set
    /// `features.welcome_server`. The guest's own server is the welcome
    /// server on purpose, so only the checks in `announce_with` and in the
    /// join keep it out.
    ///
    /// Fails if: `announce` joins the welcome server for a user that still
    /// carries the guest details (the copy read before `release`, with the
    /// confirmed address already on the account), joins a user that was
    /// never upgraded, or does not join the user `release` returned.
    #[tokio::test]
    async fn announce_joins_the_welcome_server_only_for_the_released_user() {
        database_test!(|db| async move {
            let welcome_id = Ulid::new().to_string();
            let server = store_server(&db, &welcome_id).await;

            let guest = guest_of(&welcome_id, from_now(Duration::hours(1)));
            db.insert_user(&guest).await.unwrap();
            db.save_account(&bare_account(&guest.id)).await.unwrap();

            let now = from_now(Duration::ZERO);
            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &guest.id, &address_for(&guest.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );

            // The copy read before the release: still a guest
            let stale = stored(&db, &guest.id).await;
            assert!(stale.is_guest());

            let released = release(&db, &guest.id, now).await.unwrap();

            announce_with(&db, &guest, Some(welcome_id.clone())).await;
            announce_with(&db, &stale, Some(welcome_id.clone())).await;
            assert!(
                db.fetch_member(&server.id, &guest.id).await.is_err(),
                "a user object that is still a guest was joined to the welcome server"
            );

            // An ordinary account that was never a guest is not this
            // function's to join
            let ordinary = human();
            db.insert_user(&ordinary).await.unwrap();
            db.save_account(&full_account(&ordinary.id, &address_for(&ordinary.id)))
                .await
                .unwrap();
            announce_with(&db, &ordinary, Some(welcome_id.clone())).await;
            assert!(db.fetch_member(&server.id, &ordinary.id).await.is_err());

            // No welcome server configured: nothing to join
            announce_with(&db, &released, None).await;
            assert!(db.fetch_member(&server.id, &guest.id).await.is_err());

            announce_with(&db, &released, Some(welcome_id)).await;
            assert!(
                db.fetch_member(&server.id, &guest.id).await.is_ok(),
                "the released user was not joined to the welcome server"
            );
        });
    }

    /// Needs Redis, like the other event tests of this crate.
    ///
    /// Fails if: `announce` sends nothing for the released user, sends
    /// anything but a `UserUpdate` that clears `Guest` and carries no data,
    /// or sends one for a user that is still a guest.
    #[tokio::test]
    async fn announce_tells_clients_the_guest_tag_is_gone() {
        database_test!(|db| async move {
            use futures::StreamExt;

            let (guest, _) = store_guest(&db).await;
            let now = from_now(Duration::ZERO);
            assert_eq!(claim(&db, &guest.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &guest.id, &address_for(&guest.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );
            let stale = stored(&db, &guest.id).await;
            let released = release(&db, &guest.id, now).await.unwrap();

            // A user id is its own topic, and nothing else publishes to it
            let mut pubsub = redis_kiss::open_pubsub_connection()
                .await
                .expect("pubsub connection");
            pubsub.subscribe(&guest.id).await.expect("subscribe");
            let mut stream = pubsub.on_message();

            // Still a guest: nothing. Then the released user: one event.
            announce_with(&db, &stale, None).await;
            announce_with(&db, &released, None).await;

            let mut updates = 0;
            loop {
                let wait = std::time::Duration::from_secs(if updates == 0 { 5 } else { 1 });
                let msg = match tokio::time::timeout(wait, stream.next()).await {
                    Ok(Some(msg)) => msg,
                    Ok(None) => break,
                    Err(_) if updates > 0 => break,
                    Err(_) => panic!("no UserUpdate received (is Redis at REDIS_URI up?)"),
                };

                match redis_kiss::decode_payload::<EventV1>(&msg)
                    .expect("undecodable payload on the user topic")
                {
                    EventV1::UserUpdate {
                        id, data, clear, ..
                    } => {
                        assert_eq!(id, guest.id);
                        assert_eq!(data, v0::PartialUser::default());
                        assert_eq!(clear, vec![v0::FieldsUser::Guest]);
                        updates += 1;
                    }
                    other => panic!("unexpected event on the user topic: {other:?}"),
                }
            }

            assert_eq!(updates, 1, "one announcement, for the released user only");
        });
    }

    /// An upgrade that stopped between the two halves of step 3, on the
    /// route's path and on the removal's path, with a welcome server set
    /// (passed in: this crate's tests cannot set it).
    ///
    /// Fails if: the reconciler leaves the mark on the session, does not
    /// join the upgraded user to the welcome server, changes the user,
    /// joins a guest that holds a marked session, or does any of it a
    /// second time on a later pass (the user has left the welcome server in
    /// between and must not be brought back).
    #[tokio::test]
    async fn reconcile_finishes_an_upgrade_stopped_after_the_user_write() {
        database_test!(|db| async move {
            let welcome_id = Ulid::new().to_string();
            let server = store_server(&db, &welcome_id).await;
            let now = from_now(Duration::ZERO);

            // The route's path: steps 1 and 2, then the user write alone
            let (routed, routed_session) = store_guest(&db).await;
            assert_eq!(claim(&db, &routed.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &routed.id, &address_for(&routed.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );
            assert!(db.finish_guest_upgrade(&routed.id, now).await.unwrap());

            // The removal's path: credentials, a purge claim, then the user
            // write alone
            let (removed, removed_session) = store_guest(&db).await;
            let email = address_for(&removed.id);
            assert!(db
                .upgrade_guest_account(&removed.id, &email, &email, HASH)
                .await
                .unwrap());
            let claimed = db
                .claim_guest_purge(&removed.id, None, now, "expired", None)
                .await
                .unwrap()
                .expect("the purge claims an unmarked guest");
            let stamp = claimed.guest_purge.as_ref().unwrap().claimed_at;
            assert!(db
                .finish_guest_upgrade_claimed(&removed.id, stamp, now)
                .await
                .unwrap());

            // A guest of the welcome server itself, holding a marked
            // session: never joined
            let guest = guest_of(&welcome_id, from_now(Duration::hours(1)));
            db.insert_user(&guest).await.unwrap();
            db.save_account(&bare_account(&guest.id)).await.unwrap();
            let guest_session = session_of(&guest.id, true);
            db.save_session(&guest_session).await.unwrap();

            let stopped = [
                (routed.id.clone(), routed_session),
                (removed.id.clone(), removed_session),
            ];

            // The controls: what the stop left behind
            let mut before = vec![];
            for (id, session) in &stopped {
                let user = stored(&db, id).await;
                assert!(!user.is_guest() && user.upgraded_at.is_some());
                assert!(
                    session_marked(&db, session).await,
                    "the user write alone must leave the session marked"
                );
                assert!(db.fetch_member(&server.id, id).await.is_err());
                before.push(user);
            }

            reconcile_with(&db, now, Some(welcome_id.clone()))
                .await
                .unwrap();

            for ((id, session), user) in stopped.iter().zip(&before) {
                assert!(
                    !session_marked(&db, session).await,
                    "the mark was left on the session of an upgraded user"
                );
                assert!(
                    db.fetch_member(&server.id, id).await.is_ok(),
                    "the upgraded user was not joined to the welcome server"
                );
                assert_eq!(&stored(&db, id).await, user);
            }

            assert!(stored(&db, &guest.id).await.is_guest());
            assert!(session_marked(&db, &guest_session.id).await);
            assert!(
                db.fetch_member(&server.id, &guest.id).await.is_err(),
                "a guest was joined to the welcome server"
            );

            // Both leave the welcome server. Nothing is left for a later
            // pass to find them by, so they stay out.
            for (id, _) in &stopped {
                db.force_delete_member(&MemberCompositeKey {
                    server: server.id.clone(),
                    user: id.clone(),
                })
                .await
                .unwrap();
            }

            reconcile_with(
                &db,
                from_now(Duration::minutes(10)),
                Some(welcome_id.clone()),
            )
            .await
            .unwrap();

            for ((id, session), user) in stopped.iter().zip(&before) {
                assert!(
                    db.fetch_member(&server.id, id).await.is_err(),
                    "a finished upgrade was announced again"
                );
                assert!(!session_marked(&db, session).await);
                assert_eq!(&stored(&db, id).await, user);
            }
            assert!(db.fetch_member(&server.id, &guest.id).await.is_err());
        });
    }

    /// Fails if: `release` or `release_claimed`, called again after a run
    /// that stopped after the user write, fails, leaves the session marked,
    /// moves `upgraded_at`, or hands back a user that `announce` does not
    /// join to the welcome server.
    #[tokio::test]
    async fn release_called_again_finishes_a_stopped_release() {
        database_test!(|db| async move {
            let welcome_id = Ulid::new().to_string();
            let server = store_server(&db, &welcome_id).await;
            let now = from_now(Duration::ZERO);
            let later = from_now(Duration::minutes(5));

            // `release`
            let (routed, routed_session) = store_guest(&db).await;
            assert_eq!(claim(&db, &routed.id, now).await.unwrap(), Claim::Claimed);
            assert_eq!(
                write_account(&db, &routed.id, &address_for(&routed.id), HASH)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );
            assert!(db.finish_guest_upgrade(&routed.id, now).await.unwrap());
            assert!(session_marked(&db, &routed_session).await);

            let released = release(&db, &routed.id, later)
                .await
                .expect("a stopped release could not be finished");
            assert!(!released.is_guest());
            assert_eq!(released.upgraded_at, Some(now), "the stamp moved");
            assert_eq!(released, stored(&db, &routed.id).await);
            assert!(!session_marked(&db, &routed_session).await);

            announce_with(&db, &released, Some(welcome_id.clone())).await;
            assert!(db.fetch_member(&server.id, &routed.id).await.is_ok());

            // `release_claimed`
            let (removed, removed_session) = store_guest(&db).await;
            let email = address_for(&removed.id);
            assert!(db
                .upgrade_guest_account(&removed.id, &email, &email, HASH)
                .await
                .unwrap());
            let claimed = db
                .claim_guest_purge(&removed.id, None, now, "expired", None)
                .await
                .unwrap()
                .expect("the purge claims an unmarked guest");
            let stamp = claimed.guest_purge.as_ref().unwrap().claimed_at;
            assert!(db
                .finish_guest_upgrade_claimed(&removed.id, stamp, now)
                .await
                .unwrap());
            assert!(session_marked(&db, &removed_session).await);

            let released = release_claimed(&db, &removed.id, stamp, later)
                .await
                .expect("a stopped release could not be finished");
            assert!(!released.is_guest());
            assert_eq!(released.upgraded_at, Some(now), "the stamp moved");
            assert_eq!(released, stored(&db, &removed.id).await);
            assert!(!session_marked(&db, &removed_session).await);

            announce_with(&db, &released, Some(welcome_id)).await;
            assert!(db.fetch_member(&server.id, &removed.id).await.is_ok());
        });
    }
}
