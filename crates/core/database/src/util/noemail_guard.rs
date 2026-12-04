//! Guards for accounts without a confirmed email.
//!
//! An account can be made without an email address (passkey sign-up), and
//! one with an address may not have confirmed it yet. "A confirmed email"
//! is [`Account::has_confirmed_email`](crate::Account::has_confirmed_email):
//! a real address (not `email_absent`, not a stand-in, not a deleted
//! account) that is `Verified`, or `Moving` away from a verified one. A
//! human with no account row at all counts as having none.
//!
//! Two rules use it:
//!
//! - New accounts: for its first `[features.passkeys] noemail_guard_days`
//!   (default 7, at most 365, 0 switches it off) an account without a
//!   confirmed email is "guarded" ([`is_guarded_new_account`]). The
//!   copy-paste DM detector pauses it at `dm_dupe_noemail_threshold`
//!   strangers instead of `dm_dupe_threshold` (see
//!   [`observe_dm_message`](crate::util::antispam::observe_dm_message)), and
//!   it cannot attach a note to a friend request to someone it shares no
//!   server or group with. The age is read from the user id (a ULID), so an
//!   old account costs no read; an id that is not a ULID counts as new.
//! - The welcome server (`[features] welcome_server`): an account without a
//!   confirmed email cannot join it ([`welcome_join_allowed`], refused with
//!   `EmailRequired { action: "join_server" }`) and is joined to it once it
//!   confirms one ([`join_welcome_after_email`]). This rule does not depend
//!   on the account's age or on `noemail_guard_days`.
//!
//! Bots and privileged (staff) users are never guarded: both checks answer
//! "has an email" for them before anything is read.
//!
//! Guests (`User::is_guest`) are stricter than both rules. A guest never has
//! a confirmed email, whatever its account row says, and it never enters the
//! welcome server: [`welcome_join_allowed`] refuses it with
//! `GuestNotAllowed` (not `EmailRequired`: adding an email is not what a
//! guest is missing) and [`join_welcome_after_email`] does nothing for it.
//! `Member::create` refuses the same join for every caller; the checks here
//! are a second layer in front of it. Once a guest has upgraded to a full
//! account the guest marker is gone and it is treated as any other account,
//! welcome server included.

use revolt_config::config;
use revolt_result::{ErrorType, Result};
use ulid::Ulid;

use crate::{Database, Member, User};

const DAY_MS: i64 = 86_400_000;

/// The `action` of the `EmailRequired` refusal from [`welcome_join_allowed`]
const ACTION_JOIN_SERVER: &str = "join_server";

/// Whether `user_id` was created less than `days` days before `now_ms`, read
/// from the time in the id. `days == 0` is always false (the rule is off). An
/// id that is not a ULID counts as new.
pub fn within_guard_days(user_id: &str, days: u32, now_ms: i64) -> bool {
    if days == 0 {
        return false;
    }

    match Ulid::from_string(user_id) {
        Ok(id) => (id.timestamp_ms() as i64) > now_ms.saturating_sub(i64::from(days) * DAY_MS),
        Err(_) => true,
    }
}

/// Whether `user` has no confirmed email.
///
/// A guest: `Ok(true)` with no read, asked first, so nothing else about the
/// user or its account row can answer for it. Bots and privileged users:
/// `Ok(false)` with no read. Otherwise one read of
/// the account (an account's id is its user's): no account row counts as no
/// email; any other failed read is returned, never guessed.
pub async fn lacks_confirmed_email(db: &Database, user: &User) -> Result<bool> {
    if user.is_guest() {
        return Ok(true);
    }

    if user.bot.is_some() || user.privileged {
        return Ok(false);
    }

    match db.fetch_account(&user.id).await {
        Ok(account) => Ok(!account.has_confirmed_email()),
        // Both drivers answer a missing account with `UnknownUser`
        Err(err) if matches!(err.error_type, ErrorType::UnknownUser | ErrorType::NotFound) => {
            Ok(true)
        }
        Err(err) => Err(err),
    }
}

/// Whether `user` is a new account without a confirmed email: younger than
/// `[features.passkeys] noemail_guard_days` and [`lacks_confirmed_email`].
/// The age is checked first, so an older account (or a bot, or a privileged
/// user) costs no read.
pub async fn is_guarded_new_account(db: &Database, user: &User, now_ms: i64) -> Result<bool> {
    if user.bot.is_some() || user.privileged {
        return Ok(false);
    }

    let days = config().await.features.passkeys.noemail_guard_days();
    if !within_guard_days(&user.id, days, now_ms) {
        return Ok(false);
    }

    lacks_confirmed_email(db, user).await
}

/// Whether `server_id` is the configured welcome server. An unset or empty
/// `welcome` matches nothing.
pub fn is_welcome_server(server_id: &str, welcome: Option<&str>) -> bool {
    matches!(welcome, Some(welcome) if !welcome.is_empty() && welcome == server_id)
}

/// Refuse `user` joining the welcome server without a confirmed email, with
/// `EmailRequired { action: "join_server" }`. Every other server, and every
/// account with a confirmed email (or a bot, or a privileged user), passes
/// with no read.
///
/// A guest is refused the welcome server with `GuestNotAllowed`, before the
/// email is looked at and with no read: nothing about its account can let it
/// in. This function says nothing about any other server; which server a
/// guest may be in is `Member::create`'s rule.
pub async fn welcome_join_allowed(db: &Database, user: &User, server_id: &str) -> Result<()> {
    let welcome = config().await.features.welcome_server;
    welcome_join_check(db, user, server_id, welcome.as_deref()).await
}

/// [`welcome_join_allowed`] with the configured welcome server passed in
async fn welcome_join_check(
    db: &Database,
    user: &User,
    server_id: &str,
    welcome: Option<&str>,
) -> Result<()> {
    if !is_welcome_server(server_id, welcome) {
        return Ok(());
    }

    // A guest first: its answer must not depend on the email test below
    if user.is_guest() {
        return Err(create_error!(GuestNotAllowed));
    }

    if lacks_confirmed_email(db, user).await? {
        return Err(create_error!(EmailRequired {
            action: ACTION_JOIN_SERVER.to_string()
        }));
    }

    Ok(())
}

/// Join `user` to the welcome server, once it has confirmed an email.
///
/// Best effort, never fails: nothing happens when no welcome server is set.
/// A user already in it (checked before the server limit), or banned from
/// it, is left alone silently. Any other
/// failure (the server is missing, the user is at its server limit, a
/// database error) is logged with the user id and server id only.
///
/// Nothing happens for a guest, and nothing is logged: a guest never enters
/// the welcome server, so a call for one is an expected no-op, not a failed
/// join. A guest that has upgraded to a full account no longer carries the
/// guest marker, so the call made at the end of the upgrade joins it like
/// any other account.
pub async fn join_welcome_after_email(db: &Database, user: &User) {
    let welcome = config().await.features.welcome_server;
    join_welcome(db, user, welcome).await
}

/// [`join_welcome_after_email`] with the configured welcome server passed in
async fn join_welcome(db: &Database, user: &User, welcome: Option<String>) {
    // Before anything is read or written
    if user.is_guest() {
        return;
    }

    let Some(welcome_id) = welcome.filter(|id| !id.is_empty()) else {
        return;
    };

    let server = match db.fetch_server(&welcome_id).await {
        Ok(server) => server,
        Err(err) => {
            log::warn!(
                "Could not join user {} to the welcome server {welcome_id}, the server could not be fetched: {:?}",
                user.id,
                err.error_type
            );
            return;
        }
    };

    // Already in it: nothing to do. Checked before the server limit, so a
    // member who is at the limit is not logged as a failed join
    if db.fetch_member(&server.id, &user.id).await.is_ok() {
        return;
    }

    let joined = match user.can_acquire_server(db).await {
        Ok(()) => Member::create(db, &server, user, None).await.map(|_| ()),
        Err(err) => Err(err),
    };

    if let Err(err) = joined {
        if !matches!(
            err.error_type,
            ErrorType::AlreadyInServer | ErrorType::Banned
        ) {
            log::warn!(
                "Could not join user {} to the welcome server {welcome_id}: {:?}",
                user.id,
                err.error_type
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Duration, Timestamp};

    use super::*;
    use crate::{Account, BotInformation, EmailVerification, GuestInfo, Server};

    fn now_ms() -> i64 {
        Timestamp::now_utc()
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64
    }

    /// A user id created `age_ms` before `now_ms`
    fn id_aged(now_ms: i64, age_ms: i64) -> String {
        Ulid::from_parts((now_ms - age_ms) as u64, Ulid::new().random()).to_string()
    }

    fn human() -> User {
        let id = Ulid::new().to_string();
        User {
            username: format!("u{}", &id[16..]),
            discriminator: "0001".to_string(),
            id,
            ..Default::default()
        }
    }

    /// An account for `user_id` with a verified email address
    fn verified_account(user_id: &str) -> Account {
        let email = format!("{}@example.test", user_id.to_lowercase());
        Account {
            id: user_id.to_string(),
            email: email.clone(),
            email_normalised: email,
            password: "not-a-real-hash".to_string(),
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

    /// A live guest whose one server is `server_id`
    fn guest_of(server_id: &str) -> User {
        User {
            guest: Some(GuestInfo {
                expires_at: Timestamp::now_utc()
                    .checked_add(Duration::days(7))
                    .unwrap(),
                server: server_id.to_string(),
            }),
            ..human()
        }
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

    /// Fails if: a young id is not guarded, an old one is, the boundary is
    /// inclusive, `days == 0` does not switch the rule off, or an id that is
    /// not a ULID passes as an old account.
    #[test]
    fn within_guard_days_reads_the_age_from_the_id() {
        let now = now_ms();

        assert!(within_guard_days(&id_aged(now, 0), 7, now), "brand new");
        assert!(within_guard_days(&id_aged(now, DAY_MS), 7, now), "a day old");
        assert!(
            within_guard_days(&id_aged(now, 7 * DAY_MS - 1), 7, now),
            "just under seven days"
        );
        assert!(
            !within_guard_days(&id_aged(now, 7 * DAY_MS), 7, now),
            "exactly seven days is past the guard"
        );
        assert!(!within_guard_days(&id_aged(now, 8 * DAY_MS), 7, now), "eight days");
        assert!(!within_guard_days(&id_aged(now, 400 * DAY_MS), 365, now));

        // 0 days: off, even for a brand-new or unreadable id
        assert!(!within_guard_days(&id_aged(now, 0), 0, now));
        assert!(!within_guard_days("not-a-ulid", 0, now));

        // Not a ULID: new
        assert!(within_guard_days("not-a-ulid", 7, now));
        assert!(within_guard_days("", 7, now));
    }

    /// Fails if: an unset or empty welcome server matches anything (an empty
    /// server id included), the configured one does not match, or another
    /// server matches.
    #[test]
    fn is_welcome_server_needs_a_configured_match() {
        assert!(!is_welcome_server("01WELCOME", None));
        assert!(!is_welcome_server("01WELCOME", Some("")));
        assert!(!is_welcome_server("", Some("")));
        assert!(!is_welcome_server("", None));
        assert!(is_welcome_server("01WELCOME", Some("01WELCOME")));
        assert!(!is_welcome_server("01OTHER", Some("01WELCOME")));
        assert!(!is_welcome_server("", Some("01WELCOME")));
    }

    /// Fails if: a bot or a privileged user is guarded (or read), a human
    /// with no account, no email, or an email still waiting for its first
    /// confirmation passes as confirmed, or a verified (or moving) email
    /// does not.
    #[tokio::test]
    async fn lacks_confirmed_email_cases() {
        database_test!(|db| async move {
            // A bot, with no account behind it: never guarded
            let mut bot = human();
            bot.bot = Some(BotInformation {
                owner: Ulid::new().to_string(),
            });
            assert!(!lacks_confirmed_email(&db, &bot).await.unwrap(), "bot");

            // A privileged user, with no account behind it: never guarded
            let mut staff = human();
            staff.privileged = true;
            assert!(!lacks_confirmed_email(&db, &staff).await.unwrap(), "privileged");

            // A human with no account row: no email
            let orphan = human();
            assert!(
                lacks_confirmed_email(&db, &orphan).await.unwrap(),
                "no account counts as no email"
            );

            // Signed up without an email
            let no_email = human();
            let stand_in = crate::util::email::generate_placeholder_email();
            db.save_account(&Account {
                email: stand_in.clone(),
                email_normalised: stand_in,
                password_absent: true,
                email_absent: true,
                ..verified_account(&no_email.id)
            })
            .await
            .unwrap();
            assert!(
                lacks_confirmed_email(&db, &no_email).await.unwrap(),
                "email_absent"
            );

            // An address that was never confirmed
            let pending = human();
            db.save_account(&Account {
                verification: EmailVerification::Pending {
                    token: "token".to_string(),
                    expiry: Timestamp::now_utc(),
                },
                ..verified_account(&pending.id)
            })
            .await
            .unwrap();
            assert!(lacks_confirmed_email(&db, &pending).await.unwrap(), "Pending");

            // Confirmed
            let verified = human();
            db.save_account(&verified_account(&verified.id))
                .await
                .unwrap();
            assert!(
                !lacks_confirmed_email(&db, &verified).await.unwrap(),
                "Verified"
            );

            // Moving away from a confirmed address
            let moving = human();
            db.save_account(&Account {
                verification: EmailVerification::Moving {
                    new_email: "new@example.test".to_string(),
                    token: "token".to_string(),
                    expiry: Timestamp::now_utc(),
                },
                ..verified_account(&moving.id)
            })
            .await
            .unwrap();
            assert!(!lacks_confirmed_email(&db, &moving).await.unwrap(), "Moving");
        });
    }

    /// Fails if: a guest passes as having a confirmed email because its
    /// account row has a verified address, or because the user is marked
    /// privileged.
    #[tokio::test]
    async fn lacks_confirmed_email_is_true_for_every_guest() {
        database_test!(|db| async move {
            // No account row
            let bare = guest_of("01OWN");
            assert!(lacks_confirmed_email(&db, &bare).await.unwrap(), "no account");

            // A verified address on the account row does not count
            let with_email = guest_of("01OWN");
            db.save_account(&verified_account(&with_email.id))
                .await
                .unwrap();
            assert!(
                lacks_confirmed_email(&db, &with_email).await.unwrap(),
                "a guest with a verified address"
            );

            // The guest answer comes before the privileged one
            let mut staff = guest_of("01OWN");
            staff.privileged = true;
            assert!(
                lacks_confirmed_email(&db, &staff).await.unwrap(),
                "a privileged guest"
            );

            // The control: the same verified account, without the marker
            let upgraded = User {
                guest: None,
                ..with_email
            };
            assert!(
                !lacks_confirmed_email(&db, &upgraded).await.unwrap(),
                "the marker is gone"
            );
        });
    }

    /// The welcome server is passed in: this crate's tests cannot set
    /// `features.welcome_server`, so the config read in
    /// `welcome_join_allowed` itself is covered by the route tests only.
    ///
    /// Fails if: a guest is let into the welcome server (with no account,
    /// with a verified address, marked privileged, or with the welcome
    /// server as its own server), is refused it with anything but
    /// `GuestNotAllowed`, or is refused another server or an unset welcome
    /// server here; or an account that is not a guest stops getting
    /// `EmailRequired` / `join_server` without a confirmed email, or stops
    /// passing with one.
    #[tokio::test]
    async fn welcome_join_check_refuses_a_guest_as_a_guest() {
        database_test!(|db| async move {
            const WELCOME: &str = "01WELCOME";
            const OWN: &str = "01OWN";

            // No account row: the email test would say `EmailRequired`
            let bare = guest_of(OWN);

            // A verified address: the email test would let it in
            let with_email = guest_of(OWN);
            db.save_account(&verified_account(&with_email.id))
                .await
                .unwrap();

            // Privileged: the email test would let it in with no read
            let mut staff = guest_of(OWN);
            staff.privileged = true;

            // The welcome server recorded as the guest's own server
            let of_welcome = guest_of(WELCOME);

            for (case, guest) in [
                ("no account", &bare),
                ("verified address", &with_email),
                ("privileged", &staff),
                ("guest of the welcome server", &of_welcome),
            ] {
                let refusal = welcome_join_check(&db, guest, WELCOME, Some(WELCOME))
                    .await
                    .expect_err(case);
                assert!(
                    matches!(refusal.error_type, ErrorType::GuestNotAllowed),
                    "{case}: expected GuestNotAllowed, got {:?}",
                    refusal.error_type
                );
            }

            // Its own server is not this function's business
            for guest in [&bare, &with_email, &staff] {
                welcome_join_check(&db, guest, OWN, Some(WELCOME))
                    .await
                    .expect("a guest's own server passes");
            }

            // No welcome server configured: nothing to refuse
            for welcome in [None, Some("")] {
                welcome_join_check(&db, &bare, WELCOME, welcome)
                    .await
                    .expect("no welcome server is set");
            }

            // The controls: accounts that are not guests keep today's answers
            let no_email = human();
            let refusal = welcome_join_check(&db, &no_email, WELCOME, Some(WELCOME))
                .await
                .expect_err("no confirmed email");
            assert!(
                matches!(
                    &refusal.error_type,
                    ErrorType::EmailRequired { action } if action == ACTION_JOIN_SERVER
                ),
                "expected EmailRequired / join_server, got {:?}",
                refusal.error_type
            );
            welcome_join_check(&db, &no_email, OWN, Some(WELCOME))
                .await
                .expect("another server passes");

            let verified = human();
            db.save_account(&verified_account(&verified.id))
                .await
                .unwrap();
            welcome_join_check(&db, &verified, WELCOME, Some(WELCOME))
                .await
                .expect("a confirmed email passes");
        });
    }

    /// The welcome server is passed in, as above.
    ///
    /// The guest's own server is set to the welcome server on purpose, and
    /// no welcome server is configured in this crate's tests, so
    /// `Member::create` has no reason of its own to refuse: only the early
    /// return in `join_welcome` keeps the guest out.
    ///
    /// Fails if: a guest becomes a member of the welcome server, an account
    /// that is not a guest no longer does, or a former guest (the marker
    /// gone) is still left out.
    #[tokio::test]
    async fn join_welcome_leaves_a_guest_out() {
        database_test!(|db| async move {
            let welcome_id = Ulid::new().to_string();
            let server = store_server(&db, &welcome_id).await;

            let guest = guest_of(&welcome_id);
            db.insert_user(&guest).await.unwrap();
            db.save_account(&verified_account(&guest.id))
                .await
                .unwrap();

            join_welcome(&db, &guest, Some(welcome_id.clone())).await;
            assert!(
                db.fetch_member(&server.id, &guest.id).await.is_err(),
                "a guest was joined to the welcome server"
            );

            // The control: the same call joins an account that is not a guest
            let member = human();
            db.insert_user(&member).await.unwrap();
            join_welcome(&db, &member, Some(welcome_id.clone())).await;
            assert!(
                db.fetch_member(&server.id, &member.id).await.is_ok(),
                "the control account was not joined"
            );

            // After the upgrade the marker is gone and the join runs
            let upgraded = User {
                guest: None,
                ..guest
            };
            join_welcome(&db, &upgraded, Some(welcome_id)).await;
            assert!(
                db.fetch_member(&server.id, &upgraded.id).await.is_ok(),
                "a former guest was not joined"
            );
        });
    }
}
