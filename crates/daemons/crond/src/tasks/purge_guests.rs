//! Removing guest accounts whose time is up
//!
//! Every removal of a guest (a kick, a ban, a leave, a logout, the server
//! turning guests off or being deleted) lowers the guest's expiry to "now"
//! and tries the removal at once. This task is what makes sure it happens:
//! it claims the guests whose expiry has passed, a batch at a time, and
//! runs the removal for each. A removal that stopped part way keeps its
//! claim, and is claimed here again once the claim's lease is over.
//!
//! The task runs whether guest access is on or off: a guest made while it
//! was on still expires, and with no guests the claim matches nothing. The
//! one setting it reads is the rollback switch, which makes the claim take
//! every guest, expired or not.
//!
//! Several crond replicas can run this at once. Each guest is claimed with
//! one conditional write, so only one of them removes it.
//!
//! Every ten minutes the same loop runs the upgrade reconciler, which
//! finishes or undoes a guest upgrade that stopped between its steps,
//! tidies guest-marked sessions and expires guests that have no membership.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use revolt_config::capture_error;
use revolt_database::{
    iso8601_timestamp::Timestamp,
    util::{
        guest_teardown::{self, GuestTeardownOutcome},
        guest_upgrade,
    },
    voice::VoiceClient,
    Database, User, AMQP,
};
use revolt_result::Result;
use tokio::time::sleep;

/// How long the task sleeps between two passes
const PURGE_TICK: Duration = Duration::from_secs(60);

/// How many guests one claim takes. They are removed one after another
/// under claims stamped at the same instant, so the batch is kept well
/// inside what the claim's lease allows for.
const PURGE_BATCH: usize = 25;

/// The most batches one pass claims: 500 guests a minute for each replica.
/// A larger backlog is carried on by the next pass.
const MAX_BATCHES_PER_TICK: usize = 20;

/// How often the upgrade reconciler runs
const RECONCILE_EVERY: Duration = Duration::from_secs(10 * 60);

/// What one pass did
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PurgeSummary {
    /// Claims made, the empty one that ends a pass included
    batches: usize,
    /// Guests claimed
    claimed: usize,
    /// Guests removed for good
    removed: usize,
    /// Claimed rows that turned out to be full accounts in all but the
    /// last step of their upgrade; that step was run and nothing deleted
    upgraded: usize,
    /// Claimed rows somebody else holds by now
    skipped: usize,
    /// Removals that stopped with an error. Their claims stay in place and
    /// are taken again once the lease is over.
    failed: usize,
    /// The pass stopped at its batch limit with guests still due
    capped: bool,
}

pub async fn task(db: Database, _: AMQP) -> Result<()> {
    let voice_client = VoiceClient::from_revolt_config().await;
    let db = &db;
    let voice_client = &voice_client;

    let mut reconciled_at: Option<Instant> = None;
    let mut purge_all_logged = false;

    loop {
        // Nothing in this loop returns: `cron_task_wrapper` sleeps 60 s
        // before it restarts a task that does, and one failure must not
        // hold up the guests behind it.
        let purge_all = revolt_config::config().await.features.guests.purge_all;
        if purge_all && !purge_all_logged {
            log::warn!("guest purge: purge_all is set; every guest account is being removed");
            purge_all_logged = true;
        }

        let summary = purge_tick(
            db,
            purge_all,
            PURGE_BATCH,
            MAX_BATCHES_PER_TICK,
            move |guest| guest_teardown::resume_guest_teardown(db, voice_client, guest),
        )
        .await;

        if summary.claimed > 0 {
            log::info!(
                "guest purge: claimed {}, removed {}, upgraded {}, skipped {}, failed {}",
                summary.claimed,
                summary.removed,
                summary.upgraded,
                summary.skipped,
                summary.failed
            );
        }
        if summary.capped {
            log::warn!("guest purge: stopped at its batch limit; the next pass carries on");
        }

        let now = Instant::now();
        if reconcile_due(reconciled_at, now) {
            reconciled_at = Some(now);
            reconcile_pass(db, Timestamp::now_utc()).await;
        }

        sleep(PURGE_TICK).await;
    }
}

/// One pass: claim a batch of guests that are due and remove each, again
/// for as long as a claim comes back full, up to `max_batches` claims
///
/// `purge_all` makes the claim take every guest, expired or not. `resume`
/// removes one claimed guest. An error, from the claim or from a removal,
/// is logged and reported and never returned: a failed claim ends the pass,
/// a failed removal only that guest's.
async fn purge_tick<R, Fut>(
    db: &Database,
    purge_all: bool,
    batch: usize,
    max_batches: usize,
    resume: R,
) -> PurgeSummary
where
    R: Fn(User) -> Fut,
    Fut: Future<Output = Result<GuestTeardownOutcome>>,
{
    let mut summary = PurgeSummary::default();

    while summary.batches < max_batches {
        // The time is read for every claim: it becomes the stamp the lease
        // is counted from
        let claimed = match db
            .claim_expired_guests(Timestamp::now_utc(), batch, purge_all)
            .await
        {
            Ok(claimed) => claimed,
            Err(error) => {
                log::error!("guest purge: the claim failed: {error:?}");
                capture_error(&error);
                return summary;
            }
        };

        summary.batches += 1;
        summary.claimed += claimed.len();
        let full = !claimed.is_empty() && claimed.len() >= batch;

        for guest in claimed {
            let user_id = guest.id.clone();
            match resume(guest).await {
                Ok(GuestTeardownOutcome::Done(report)) => {
                    summary.removed += 1;
                    log::info!(
                        "guest purge: removed {user_id} ({} messages, {} reactions)",
                        report.messages_deleted,
                        report.reactions_removed
                    );
                }
                Ok(GuestTeardownOutcome::Upgraded) => summary.upgraded += 1,
                Ok(GuestTeardownOutcome::Busy | GuestTeardownOutcome::NotAGuest) => {
                    summary.skipped += 1
                }
                Err(error) => {
                    // The claim stays on the row, so no later claim of this
                    // pass takes the guest again
                    summary.failed += 1;
                    log::error!("guest purge: removing {user_id} stopped: {error:?}");
                    capture_error(&error);
                }
            }
        }

        if !full {
            return summary;
        }
    }

    summary.capped = true;
    summary
}

/// Whether the reconciler should run at `now`, having last run at `last`
fn reconcile_due(last: Option<Instant>, now: Instant) -> bool {
    match last {
        Some(last) => now.saturating_duration_since(last) >= RECONCILE_EVERY,
        None => true,
    }
}

/// One run of the upgrade reconciler. An error is logged and reported.
async fn reconcile_pass(db: &Database, now: Timestamp) {
    if let Err(error) = guest_upgrade::reconcile(db, now).await {
        log::error!("guest purge: the upgrade reconciler failed: {error:?}");
        capture_error(&error);
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // fixtures are stored directly
mod tests {
    //! Database tests run on the driver `TEST_DB` names, REFERENCE and
    //! MONGODB (never without it). None needs Redis: an event that cannot
    //! be published is only logged.

    use std::{
        future::ready,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use revolt_database::{
        iso8601_timestamp::Duration as Span, test_teardown::TestDatabaseGuard, Account,
        DatabaseInfo, GuestInfo, Member, MemberCompositeKey, Message, Server, Session,
    };
    use revolt_models::v0::DataCreateServer;
    use revolt_result::ErrorType;

    use super::*;

    /// A fresh test database on the driver `TEST_DB` names, in the harness
    /// name shape the guard drops when the test ends
    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    fn fresh_id() -> String {
        ulid::Ulid::new().to_string()
    }

    /// The time `span` from now (negative: in the past)
    fn from_now(span: Span) -> Timestamp {
        Timestamp::now_utc()
            .checked_add(span)
            .expect("a representable time")
    }

    /// An id made twenty minutes ago, for a guest the orphan sweep no
    /// longer takes for one that is still being created
    fn old_id() -> String {
        let made = ulid::Ulid::new().timestamp_ms() - 20 * 60 * 1000;
        ulid::Ulid::from_parts(made, ulid::Ulid::new().random()).to_string()
    }

    /// A server with one text channel
    struct Scene {
        server: Server,
        channel: String,
    }

    /// A user with a membership, an account, a session and messages
    struct Resident {
        user: User,
        messages: Vec<String>,
    }

    async fn scene(db: &Database) -> Scene {
        let owner = User::create(db, "Purge Owner".to_string(), None, None)
            .await
            .expect("owner");
        let (server, channels) = Server::create(
            db,
            DataCreateServer {
                name: "Purge Server".to_string(),
                description: None,
                nsfw: None,
                protected_mode: None,
            },
            &owner,
            true,
        )
        .await
        .expect("server");
        let channel = channels[0].id().to_string();

        Scene { server, channel }
    }

    /// A membership, an account with no email and no password, a session
    /// and `messages` messages for the stored user `user_id`
    async fn settle(
        db: &Database,
        scene: &Scene,
        user_id: &str,
        guest: bool,
        messages: usize,
    ) -> Resident {
        db.save_account(&Account {
            id: user_id.to_string(),
            ..Account::new_passkey_signup(None).expect("account")
        })
        .await
        .expect("account row");

        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: scene.server.id.clone(),
                user: user_id.to_string(),
            },
            ..Default::default()
        })
        .await
        .expect("member row");

        let session_id = fresh_id();
        db.save_session(&Session {
            token: format!("token-{session_id}"),
            id: session_id,
            user_id: user_id.to_string(),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        })
        .await
        .expect("session row");

        let mut ids = vec![];
        for _ in 0..messages {
            let id = fresh_id();
            db.insert_message(&Message {
                id: id.clone(),
                channel: scene.channel.clone(),
                author: user_id.to_string(),
                content: Some("hello".to_string()),
                ..Default::default()
            })
            .await
            .expect("message");
            ids.push(id);
        }

        Resident {
            // The stored row, so it compares equal to a later read
            user: db.fetch_user(user_id).await.expect("user row"),
            messages: ids,
        }
    }

    /// A guest of the scene's server whose expiry is `expires_in` from now
    /// (negative: already past), with two messages
    async fn guest_with_id(
        db: &Database,
        scene: &Scene,
        id: String,
        expires_in: Span,
    ) -> Resident {
        db.insert_user(&User {
            username: format!("guest_{}", id[14..].to_lowercase()),
            discriminator: "0001".to_string(),
            display_name: Some("Visitor".to_string()),
            guest: Some(GuestInfo {
                expires_at: from_now(expires_in),
                server: scene.server.id.clone(),
                upgrading: None,
            }),
            id: id.clone(),
            ..Default::default()
        })
        .await
        .expect("guest row");

        settle(db, scene, &id, true, 2).await
    }

    async fn guest(db: &Database, scene: &Scene, expires_in: Span) -> Resident {
        guest_with_id(db, scene, fresh_id(), expires_in).await
    }

    /// An ordinary member of the scene's server. Its account has no email
    /// and no password, the nearest an ordinary account comes to a guest's.
    async fn ordinary(db: &Database, scene: &Scene, name: &str) -> Resident {
        let user = User::create(db, name.to_string(), None, None)
            .await
            .expect("user");
        settle(db, scene, &user.id, false, 2).await
    }

    fn missing<T>(read: Result<T>) -> bool {
        matches!(
            read.map(|_| ()).map_err(|error| error.error_type),
            Err(ErrorType::NotFound | ErrorType::UnknownUser)
        )
    }

    /// The user row is exactly as stored and everything else is there
    async fn assert_untouched(db: &Database, scene: &Scene, resident: &Resident, case: &str) {
        let id = &resident.user.id;
        assert_eq!(
            db.fetch_user(id).await.expect("user row"),
            resident.user,
            "{case}: user row"
        );
        assert!(db.fetch_account(id).await.is_ok(), "{case}: account row");
        assert_eq!(
            db.fetch_sessions(id).await.expect("sessions").len(),
            1,
            "{case}: session"
        );
        assert!(
            db.fetch_member(&scene.server.id, id).await.is_ok(),
            "{case}: member row"
        );
        for message in &resident.messages {
            assert!(
                db.fetch_message(message).await.is_ok(),
                "{case}: message {message}"
            );
        }
    }

    /// Nothing of `resident` is left
    async fn assert_gone(db: &Database, scene: &Scene, resident: &Resident, case: &str) {
        let id = &resident.user.id;
        assert!(missing(db.fetch_user(id).await), "{case}: user row");
        assert!(missing(db.fetch_account(id).await), "{case}: account row");
        assert!(
            db.fetch_sessions(id).await.expect("sessions").is_empty(),
            "{case}: sessions"
        );
        assert!(
            missing(db.fetch_member(&scene.server.id, id).await),
            "{case}: member row"
        );
        for message in &resident.messages {
            assert!(
                missing(db.fetch_message(message).await),
                "{case}: message {message}"
            );
        }
    }

    /// One pass with the real removal and a stand-in for the voice
    /// eviction that counts how often it was asked
    async fn tick(
        db: &Database,
        purge_all: bool,
        batch: usize,
        max_batches: usize,
        evictions: &AtomicUsize,
    ) -> PurgeSummary {
        purge_tick(db, purge_all, batch, max_batches, move |guest| {
            guest_teardown::resume_guest_teardown_with(db, guest, move |_user_id: String| {
                evictions.fetch_add(1, Ordering::SeqCst);
                ready(Ok(()))
            })
        })
        .await
    }

    /// `tick` with the batch sizes the task uses
    async fn full_tick(db: &Database, purge_all: bool, evictions: &AtomicUsize) -> PurgeSummary {
        tick(db, purge_all, PURGE_BATCH, MAX_BATCHES_PER_TICK, evictions).await
    }

    /// An expired guest goes with its account, session, membership and
    /// messages; a guest with time left and an ordinary member stay
    #[tokio::test]
    async fn an_expired_guest_is_purged_with_its_messages_and_a_live_one_is_not() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);

        let expired = guest(&db, &scene, Span::hours(-1)).await;
        let live = guest(&db, &scene, Span::hours(1)).await;
        let member = ordinary(&db, &scene, "Purge Member").await;

        let summary = full_tick(&db, false, &evictions).await;

        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                claimed: 1,
                removed: 1,
                ..Default::default()
            }
        );
        assert_eq!(evictions.load(Ordering::SeqCst), 1);
        assert_gone(&db, &scene, &expired, "expired").await;
        assert_untouched(&db, &scene, &live, "live").await;
        assert_untouched(&db, &scene, &member, "member").await;

        // Nothing is left to do
        let again = full_tick(&db, false, &evictions).await;
        assert_eq!(
            again,
            PurgeSummary {
                batches: 1,
                ..Default::default()
            }
        );
        assert_untouched(&db, &scene, &live, "live, second pass").await;
    }

    /// With the rollback switch a guest with time left goes too, and still
    /// nobody who is not a guest
    #[tokio::test]
    async fn purge_all_purges_a_live_guest() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);

        let live = guest(&db, &scene, Span::hours(1)).await;
        let expired = guest(&db, &scene, Span::hours(-1)).await;
        let member = ordinary(&db, &scene, "Purge Member").await;

        let summary = full_tick(&db, true, &evictions).await;

        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                claimed: 2,
                removed: 2,
                ..Default::default()
            }
        );
        assert_gone(&db, &scene, &live, "live").await;
        assert_gone(&db, &scene, &expired, "expired").await;
        assert_untouched(&db, &scene, &member, "member").await;
    }

    /// A guest being turned into a full account is never claimed: not with
    /// time left, not expired, not under the rollback switch
    #[tokio::test]
    async fn a_guest_being_upgraded_is_not_purged() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);

        // Marked through the real claim while it has time left
        let mut live = guest(&db, &scene, Span::hours(1)).await;
        assert!(db
            .claim_guest_upgrade(&live.user.id, Timestamp::now_utc())
            .await
            .expect("upgrade claim"));
        live.user = db.fetch_user(&live.user.id).await.expect("user row");
        assert!(live.user.guest_upgrading());

        // Marked and past its expiry: stored as such, no upgrade starts on
        // an expired guest
        let lapsed_id = fresh_id();
        db.insert_user(&User {
            username: format!("guest_{}", lapsed_id[14..].to_lowercase()),
            discriminator: "0001".to_string(),
            guest: Some(GuestInfo {
                expires_at: from_now(Span::hours(-1)),
                server: scene.server.id.clone(),
                upgrading: Some(from_now(Span::hours(-2))),
            }),
            id: lapsed_id.clone(),
            ..Default::default()
        })
        .await
        .expect("guest row");
        let lapsed = settle(&db, &scene, &lapsed_id, true, 2).await;
        assert!(lapsed.user.guest_upgrading() && lapsed.user.guest_expired());

        for purge_all in [false, true] {
            let summary = full_tick(&db, purge_all, &evictions).await;
            assert_eq!(
                summary,
                PurgeSummary {
                    batches: 1,
                    ..Default::default()
                },
                "purge_all {purge_all}"
            );
            assert_untouched(&db, &scene, &live, "upgrading, live").await;
            assert_untouched(&db, &scene, &lapsed, "upgrading, expired").await;
        }
        assert_eq!(evictions.load(Ordering::SeqCst), 0);
    }

    /// With no guest at all a pass claims nothing and changes nothing, with
    /// and without the rollback switch
    #[tokio::test]
    async fn an_ordinary_user_is_never_touched() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);

        let member = ordinary(&db, &scene, "Purge Member").await;
        let owner = db.fetch_user(&scene.server.owner).await.expect("owner");

        for purge_all in [false, true] {
            let summary = full_tick(&db, purge_all, &evictions).await;
            assert_eq!(
                summary,
                PurgeSummary {
                    batches: 1,
                    ..Default::default()
                },
                "purge_all {purge_all}"
            );
            assert_untouched(&db, &scene, &member, "member").await;
            assert_eq!(
                db.fetch_user(&owner.id).await.expect("owner"),
                owner,
                "purge_all {purge_all}: owner"
            );
        }
        assert_eq!(evictions.load(Ordering::SeqCst), 0);
    }

    /// More guests than one claim takes are removed by the claims that
    /// follow in the same pass; a pass stops at its batch limit, oldest
    /// expiry first, and the next one carries on
    #[tokio::test]
    async fn a_backlog_larger_than_a_batch_drains_over_the_loop() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);
        let live = guest(&db, &scene, Span::hours(1)).await;

        // Seven due, three to a claim: 3 + 3 + 1
        let mut due = vec![];
        for _ in 0..7 {
            due.push(guest(&db, &scene, Span::hours(-1)).await);
        }

        let summary = tick(&db, false, 3, 10, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 3,
                claimed: 7,
                removed: 7,
                ..Default::default()
            }
        );
        assert_eq!(evictions.load(Ordering::SeqCst), 7);
        for guest in &due {
            assert_gone(&db, &scene, guest, "backlog").await;
        }

        // Seven due again, the pass limited to one claim of three: the
        // three that expired first go, the rest wait
        let mut due = vec![];
        for hours_ago in 1..=7 {
            due.push(guest(&db, &scene, Span::hours(-hours_ago)).await);
        }

        let summary = tick(&db, false, 3, 1, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                claimed: 3,
                removed: 3,
                capped: true,
                ..Default::default()
            }
        );
        for guest in &due[4..] {
            assert_gone(&db, &scene, guest, "oldest three").await;
        }
        for guest in &due[..4] {
            assert_untouched(&db, &scene, guest, "left for the next pass").await;
        }

        // The next pass: 3 + 1
        let summary = tick(&db, false, 3, 10, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 2,
                claimed: 4,
                removed: 4,
                ..Default::default()
            }
        );
        for guest in &due {
            assert_gone(&db, &scene, guest, "second pass").await;
        }

        // A backlog that is an exact number of claims ends on an empty one
        let mut due = vec![];
        for _ in 0..3 {
            due.push(guest(&db, &scene, Span::hours(-1)).await);
        }
        let summary = tick(&db, false, 3, 10, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 2,
                claimed: 3,
                removed: 3,
                ..Default::default()
            }
        );

        // A claim of nothing never loops
        let summary = tick(&db, false, 0, 10, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                ..Default::default()
            }
        );

        assert_untouched(&db, &scene, &live, "live").await;
    }

    /// A guest whose removal fails keeps its rows and its claim, and the
    /// guests claimed with it are removed all the same
    #[tokio::test]
    async fn one_failing_guest_does_not_stop_the_rest() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);

        // Claimed first (oldest expiry). An account with an email and no
        // password is one no guest flow writes; the removal refuses it.
        let odd = guest(&db, &scene, Span::hours(-3)).await;
        assert!(db
            .set_account_email_if_absent(&odd.user.id, "odd@example.test", "odd@example.test")
            .await
            .expect("email write"));
        let second = guest(&db, &scene, Span::hours(-2)).await;
        let third = guest(&db, &scene, Span::hours(-1)).await;

        let summary = full_tick(&db, false, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                claimed: 3,
                removed: 2,
                failed: 1,
                ..Default::default()
            }
        );
        assert_gone(&db, &scene, &second, "second").await;
        assert_gone(&db, &scene, &third, "third").await;

        let kept = db.fetch_user(&odd.user.id).await.expect("the odd guest");
        assert!(kept.is_guest());
        assert!(kept.guest_purge.is_some(), "the claim stays for a later pass");
        assert!(db.fetch_account(&odd.user.id).await.is_ok());
        for message in &odd.messages {
            assert!(db.fetch_message(message).await.is_ok(), "{message}");
        }

        // Under its fresh claim the guest is not taken again, so a failing
        // guest cannot spin a pass
        let again = tick(&db, false, 1, 10, &evictions).await;
        assert_eq!(
            again,
            PurgeSummary {
                batches: 1,
                ..Default::default()
            }
        );
    }

    /// A removal that answers with an error, or that somebody else holds,
    /// is counted and the pass goes on to the next guest
    #[tokio::test]
    async fn every_outcome_is_counted_and_none_ends_the_pass() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;

        for hours_ago in 1..=5 {
            guest(&db, &scene, Span::hours(-hours_ago)).await;
        }

        let calls = AtomicUsize::new(0);
        let summary = purge_tick(&db, false, PURGE_BATCH, MAX_BATCHES_PER_TICK, |_guest| {
            let outcome = match calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err(revolt_result::create_error!(InternalError)),
                1 => Ok(GuestTeardownOutcome::Busy),
                2 => Ok(GuestTeardownOutcome::NotAGuest),
                3 => Ok(GuestTeardownOutcome::Upgraded),
                _ => Ok(GuestTeardownOutcome::Done(Default::default())),
            };
            ready(outcome)
        })
        .await;

        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                claimed: 5,
                removed: 1,
                upgraded: 1,
                skipped: 2,
                failed: 1,
                capped: false,
            }
        );
    }

    /// The reconciler and the purge work together: a guest with time left
    /// and no membership is expired by a reconciler run, and the next pass
    /// removes it
    #[tokio::test]
    async fn a_guest_with_no_membership_is_expired_then_purged() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let evictions = AtomicUsize::new(0);

        let housed = guest_with_id(&db, &scene, old_id(), Span::hours(1)).await;
        let orphan = guest_with_id(&db, &scene, old_id(), Span::hours(1)).await;
        db.force_delete_member(&MemberCompositeKey {
            server: scene.server.id.clone(),
            user: orphan.user.id.clone(),
        })
        .await
        .expect("member row removed");

        // With time left neither is due
        let summary = full_tick(&db, false, &evictions).await;
        assert_eq!(summary.claimed, 0);

        reconcile_pass(&db, Timestamp::now_utc()).await;
        assert!(db
            .fetch_user(&orphan.user.id)
            .await
            .expect("orphan")
            .guest_expired());

        let summary = full_tick(&db, false, &evictions).await;
        assert_eq!(
            summary,
            PurgeSummary {
                batches: 1,
                claimed: 1,
                removed: 1,
                ..Default::default()
            }
        );
        assert!(missing(db.fetch_user(&orphan.user.id).await));
        for message in &orphan.messages {
            assert!(missing(db.fetch_message(message).await), "{message}");
        }
        assert_untouched(&db, &scene, &housed, "guest with a membership").await;
    }

    /// The reconciler runs at once after a start, then every ten minutes
    #[test]
    fn the_reconciler_runs_at_start_and_every_ten_minutes() {
        let start = Instant::now();
        assert!(reconcile_due(None, start));
        assert!(!reconcile_due(Some(start), start));
        assert!(!reconcile_due(
            Some(start),
            start + RECONCILE_EVERY - Duration::from_secs(1)
        ));
        assert!(reconcile_due(Some(start), start + RECONCILE_EVERY));
        assert!(reconcile_due(
            Some(start),
            start + RECONCILE_EVERY + PURGE_TICK
        ));

        // The pass is the shorter of the two, so the reconciler is checked
        // for often enough
        assert_eq!(PURGE_TICK, Duration::from_secs(60));
        assert_eq!(RECONCILE_EVERY, Duration::from_secs(600));
        assert!(PURGE_BATCH > 0 && MAX_BATCHES_PER_TICK > 0);
    }

    // ---- Pinned on the text -------------------------------------------------
    //
    // No test here can flip config, and the loop of `task` never ends, so
    // what `task` reads and calls is pinned on its text.

    /// This file without its tests
    fn shipped() -> &'static str {
        const SOURCE: &str = include_str!("purge_guests.rs");
        &SOURCE[..SOURCE.find("#[cfg(test)]").expect("the tests")]
    }

    /// The purge reads the rollback switch and no other guest setting, so
    /// it runs whether guest access is on or off
    #[test]
    fn the_only_setting_read_is_the_rollback_switch() {
        let shipped = shipped();
        assert_eq!(shipped.matches("::config()").count(), 1, "one config read");
        assert_eq!(
            shipped
                .matches("revolt_config::config().await.features.guests.purge_all;")
                .count(),
            1
        );
        assert_eq!(shipped.matches("features.").count(), 1);
        assert!(!shipped.contains("guests.enabled"));
    }

    /// Nothing in the task returns early, the removal is the one that
    /// evicts from calls, and the reconciler is wired in
    #[test]
    fn the_task_never_returns_and_calls_the_real_removal() {
        let shipped = shipped();
        assert!(!shipped.contains("await?"), "an error must not end the task");
        assert!(!shipped.contains(")?;"), "an error must not end the task");
        assert_eq!(
            shipped
                .matches("guest_teardown::resume_guest_teardown(db, voice_client, guest)")
                .count(),
            1
        );
        assert_eq!(
            shipped
                .matches("guest_upgrade::reconcile(db, now).await")
                .count(),
            1
        );
        assert_eq!(
            shipped
                .matches("reconcile_pass(db, Timestamp::now_utc()).await;")
                .count(),
            1
        );
        assert_eq!(
            shipped
                .matches(".claim_expired_guests(Timestamp::now_utc(), batch, purge_all)")
                .count(),
            1
        );
    }
}
