//! Removing guests from calls while guest access is off
//!
//! Turning `[features.guests].enabled` off stops new guests and refuses
//! every guest account and session, but a guest already seated in a call
//! stays connected to it. The owner decided (Q2, 2026-12-10) that those
//! guests are removed from calls too. While this process reads guest access
//! as off, this task finds every guest still seated in a call and removes
//! them, within about a minute. While guest access is on it does nothing.
//!
//! It is a backstop. What keeps a removed guest out is delta and
//! voice-ingress refusing guests while the setting is off. When turning
//! guest access off, restart delta and voice-ingress with the setting off
//! first, then crond. If crond goes first, a guest it removes can rejoin or
//! reconnect until the other two have restarted. This task only removes the
//! guests who were seated before that.
//!
//! Each tick (30 s), while guest access is off:
//! - Pass A pages through the live guests (expiry still ahead, lowest id
//!   first) and removes each one from every call their recorded voice
//!   state names. A guest in the middle of an upgrade is still a guest and
//!   is removed the same way.
//! - Pass B, on every second tick, walks the servers those guests belong
//!   to (a guest can be a member of one server only). For every channel
//!   there with a call running (a LiveKit node pinned) it removes every
//!   guest the roster or one SFU listing names. That reaches a guest whose
//!   join webhook was lost: in the SFU room, with no recorded state.
//!
//! On a Pass B tick, Pass B runs first, over the servers Pass A saw on
//! earlier ticks, and may use at most the first half of the tick's budget;
//! Pass A then runs within the rest. Neither pass can starve the other.
//! While Pass B's share holds out, a server is swept on the first Pass B
//! tick after its guest is seen, so within about a minute. When the share
//! runs out, the servers left wait for the next Pass B tick, in turn.
//!
//! Neither pass looks at `features.voice_e2ee_mode` or at any channel's
//! stored call mode: a guest is removed from a call whatever its mode.
//!
//! What a removal does: the guest's connection leaves the SFU room, their
//! voice state is cleared, the others in the call get the leave event, a
//! watch-together session the guest hosted ends, and remote-control grants
//! involving the guest are released. What it does not do: no call ends and
//! no MLS group closes (guests are only admitted to Open calls, which have
//! no call group), and nothing is deleted, expired or edited. The guest
//! account, its session, its membership and its expiry stay as they are;
//! expiring and removing the account is still the guest purge's job. The
//! call mode setting (`voice_e2ee_mode`) is not touched.
//!
//! Nothing here exits early. A failure is counted and the walk goes on.
//! Each tick has a budget: once it is spent, no new page, guest, server or
//! channel is started, and the next tick carries on from where this one
//! stopped. Pass A keeps the last guest it reached. Pass B keeps the last
//! server it reached and goes round the pending servers from there, so a
//! server Pass A sees again does not go ahead of one not yet swept. A
//! server cut short part way through its channels stays pending and is
//! tried again, from its first channel, once the other pending servers
//! have had their turn.
//!
//! One summary line is logged per tick, and only when a guest was removed,
//! something failed, or the tick stopped early. Single failures are logged
//! at debug, with the first one's text in the summary.
//!
//! Several crond replicas can run this at once with no claim: every removal
//! used here is safe to run again. At worst a guest gets a second leave
//! event (a no-op on clients) and a call is listed twice.
//!
//! The setting is read once, when the task starts. Config is frozen at
//! first access, so turning guest access on or off takes a restart of
//! crond, the same as for delta and voice-ingress.
//!
//! Known gaps:
//! - A call whose LiveKit node is not pinned is not seen by Pass B, the
//!   same as for kick and ban. Pass A still covers a guest recorded there.
//! - Pass B cannot tell how many guests it removed, only how many calls it
//!   swept and which of them failed.
//! - Expired guests are not in the walk. The guest purge removes them,
//!   voice state included, whether guest access is on or off.
//! - The cost lasts while live guests remain: one Redis read per live guest
//!   per tick, plus Pass B's node reads and listings. A guest lives at most
//!   7 days, so it ends on its own once guest access is off.
//! - A server cut short is swept again from its first channel, not from
//!   where it stopped, after one round of the other pending servers. If a
//!   server's channels always take longer than Pass B's share of the
//!   budget, its last channels are never reached: an SFU that answers each
//!   listing just inside its timeout is enough. It holds up no other
//!   server, and Pass A still covers its recorded guests.

use std::{
    collections::BTreeSet,
    future::Future,
    ops::Bound::{Excluded, Included, Unbounded},
    time::{Duration, Instant},
};

use revolt_database::{
    voice::{
        get_channel_node, get_user_voice_channels, remove_guests_from_voice_channel,
        remove_user_from_voice_channels, UserVoiceChannel, VoiceClient,
    },
    Database, AMQP,
};
use revolt_result::{ErrorType, Result};
use tokio::time::sleep;

/// How long the task sleeps between two ticks
const TICK: Duration = Duration::from_secs(30);

/// How long one tick keeps starting new work. Work already started runs to
/// its end; the SFU calls have their own timeout.
const TICK_BUDGET: Duration = Duration::from_secs(25);

/// The part of the budget Pass B may use on its ticks, from the start of
/// the tick. Pass A has the rest.
const PASS_B_BUDGET: Duration = Duration::from_secs(12);

/// Live guests read at a time
const PAGE: usize = 500;

/// The most pages one tick reads: 20 000 guests. Guest creation is capped
/// at 1000 a day and a guest lives 7 days, so this covers every live guest.
const MAX_PAGES: usize = 40;

/// Pass B runs on one tick in this many
const PASS_B_EVERY: u64 = 2;

/// Where the walk stands between two ticks
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SweepCursor {
    /// The last guest Pass A reached; the next tick starts after it. `None`
    /// starts from the lowest id.
    after: Option<String>,
    /// Servers of guests Pass A has seen that Pass B has not swept since
    servers: BTreeSet<String>,
    /// The last server Pass B reached, finished or cut short; the next Pass
    /// B starts with the pending server after it and goes round. `None` starts from the
    /// lowest id.
    servers_after: Option<String>,
}

/// The limits one tick works within
#[derive(Debug, Clone, Copy)]
struct TickPlan {
    /// Live guests read at a time
    page: usize,
    /// The most pages read
    max_pages: usize,
    /// Whether Pass B runs on this tick
    run_pass_b: bool,
    /// Pass B starts no new server or channel from this time on
    pass_b_deadline: Instant,
    /// Nothing new is started from this time on
    deadline: Instant,
}

/// What one tick did
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SweepSummary {
    /// Pages of live guests read
    pages: usize,
    /// Live guests Pass A was run for
    guests: usize,
    /// Guests who had recorded voice state and were removed
    recorded: usize,
    /// Servers Pass B walked
    servers: usize,
    /// Calls Pass B swept for guests
    calls: usize,
    /// Reads and removals that failed, in both passes
    failed: usize,
    /// The text of the first failure
    first_error: Option<String>,
    /// The tick stopped at its page limit with guests still to read
    capped: bool,
    /// Pass A stopped at the tick's budget with guests still to start
    out_of_time: bool,
    /// Pass B stopped at its part of the budget with servers or channels
    /// still to start
    pass_b_out_of_time: bool,
}

/// What Pass B did in one server
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ServerSweep {
    /// The server was there; a missing one is skipped, not failed
    found: bool,
    /// Channels with a call running, swept for guests
    calls: usize,
    /// Node reads and removals that failed
    failed: usize,
    /// The text of the first failure
    first_error: Option<String>,
    /// The deadline passed with channels still to start
    cut_short: bool,
}

/// Count a failure, keeping the first one's text
fn note_failure(failed: &mut usize, first_error: &mut Option<String>, error: String) {
    *failed += 1;
    if first_error.is_none() {
        *first_error = Some(error);
    }
}

/// Whether the tick's budget is spent
fn out_of_time(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

/// Whether Pass B runs on the tick numbered `tick`, counting from 0. Not on
/// the first: Pass B sweeps the servers earlier ticks found.
fn pass_b_due(tick: u64) -> bool {
    (tick + 1).is_multiple_of(PASS_B_EVERY)
}

/// The order Pass B walks the pending servers in: the ones after `after`,
/// then from the lowest id round to `after` itself
fn pass_b_order(servers: &BTreeSet<String>, after: Option<&str>) -> Vec<String> {
    match after {
        Some(after) => servers
            .range::<str, _>((Excluded(after), Unbounded))
            .chain(servers.range::<str, _>((Unbounded, Included(after))))
            .cloned()
            .collect(),
        None => servers.iter().cloned().collect(),
    }
}

pub async fn task(db: Database, _: AMQP) -> Result<()> {
    let voice_client = VoiceClient::from_revolt_config().await;
    let db = &db;
    let voice_client = &voice_client;

    let enabled = revolt_config::config().await.features.guests.enabled;
    if enabled {
        log::info!("guests off sweep: guests on, sweep idle");
    } else {
        log::info!("guests off sweep: guests off, sweeping seated guests out of calls");
    }

    let mut cursor = SweepCursor::default();
    let mut ticks: u64 = 0;

    loop {
        // Nothing in this loop returns: `cron_task_wrapper` sleeps 60 s
        // before it restarts a task that does.
        let started = Instant::now();
        let plan = TickPlan {
            page: PAGE,
            max_pages: MAX_PAGES,
            run_pass_b: pass_b_due(ticks),
            pass_b_deadline: started + PASS_B_BUDGET,
            deadline: started + TICK_BUDGET,
        };
        ticks = ticks.wrapping_add(1);

        let summary = sweep_tick(
            db,
            enabled,
            &mut cursor,
            plan,
            move |guest_id| remove_recorded(db, voice_client, guest_id),
            move |server_id, deadline| sweep_server(db, voice_client, server_id, deadline),
        )
        .await;

        if let Some(line) = summary_line(&summary) {
            if summary.failed > 0
                || summary.capped
                || summary.out_of_time
                || summary.pass_b_out_of_time
            {
                log::warn!("{line}");
            } else {
                log::info!("{line}");
            }
        }

        sleep(TICK).await;
    }
}

/// One tick. With guest access on it does nothing at all.
///
/// Pass B, when the plan says so, runs first: `sweep_server` once for each
/// server pending in `cursor`, going round from the last one it reached,
/// until its deadline. Pass A then reads the live guests a page at a time
/// from `cursor`, and runs `remove_recorded` for each; it answers whether
/// the guest had recorded voice state. A failure is counted and the walk
/// goes on; a failed page read ends Pass A for this tick, with the cursor
/// left where it was.
async fn sweep_tick<A, AFut, B, BFut>(
    db: &Database,
    enabled: bool,
    cursor: &mut SweepCursor,
    plan: TickPlan,
    remove_recorded: A,
    sweep_server: B,
) -> SweepSummary
where
    A: Fn(String) -> AFut,
    AFut: Future<Output = Result<bool>>,
    B: Fn(String, Instant) -> BFut,
    BFut: Future<Output = ServerSweep>,
{
    let mut summary = SweepSummary::default();
    if enabled {
        return summary;
    }

    // Pass B
    if plan.run_pass_b {
        let deadline = plan.pass_b_deadline.min(plan.deadline);
        for server_id in pass_b_order(&cursor.servers, cursor.servers_after.as_deref()) {
            if out_of_time(deadline) {
                summary.pass_b_out_of_time = true;
                break;
            }

            let swept = sweep_server(server_id.clone(), deadline).await;
            if swept.found {
                summary.servers += 1;
            }
            summary.calls += swept.calls;
            summary.failed += swept.failed;
            if summary.first_error.is_none() {
                summary.first_error = swept.first_error;
            }

            if swept.cut_short {
                // It stays pending, but the cursor moves past it: the next
                // Pass B starts with the server after it and comes back to
                // it after one round, so a slow server holds up no other
                summary.pass_b_out_of_time = true;
                cursor.servers_after = Some(server_id);
                break;
            }
            cursor.servers.remove(&server_id);
            cursor.servers_after = Some(server_id);
        }
    }

    let page = plan.page.max(1);

    // Pass A
    'pages: loop {
        if summary.pages >= plan.max_pages {
            summary.capped = true;
            break;
        }
        if out_of_time(plan.deadline) {
            summary.out_of_time = true;
            break;
        }

        let guests = match db.fetch_live_guests(cursor.after.as_deref(), page).await {
            Ok(guests) => guests,
            Err(error) => {
                log::debug!("guests off sweep: reading live guests failed: {error:?}");
                note_failure(
                    &mut summary.failed,
                    &mut summary.first_error,
                    format!("{error:?}"),
                );
                break;
            }
        };
        summary.pages += 1;
        let last_page = guests.len() < page;

        for guest in guests {
            if out_of_time(plan.deadline) {
                summary.out_of_time = true;
                break 'pages;
            }

            summary.guests += 1;
            if let Some(info) = &guest.guest {
                cursor.servers.insert(info.server.clone());
            }

            match remove_recorded(guest.id.clone()).await {
                Ok(true) => summary.recorded += 1,
                Ok(false) => {}
                Err(error) => {
                    log::debug!(
                        "guests off sweep: removing {} from calls failed: {error:?}",
                        guest.id
                    );
                    note_failure(
                        &mut summary.failed,
                        &mut summary.first_error,
                        format!("{error:?}"),
                    );
                }
            }

            cursor.after = Some(guest.id);
        }

        if last_page {
            cursor.after = None;
            break;
        }
    }

    summary
}

/// Pass A for one guest: remove them from every call their recorded voice
/// state names. Answers whether there was any.
async fn remove_recorded(
    db: &Database,
    voice_client: &VoiceClient,
    guest_id: String,
) -> Result<bool> {
    match get_user_voice_channels(&guest_id).await {
        Ok(channels) if channels.is_empty() => Ok(false),
        Ok(_) => remove_user_from_voice_channels(db, voice_client, &guest_id)
            .await
            .map(|()| true),
        Err(error) => Err(error),
    }
}

/// Pass B for one server, with the real node read and removal
async fn sweep_server(
    db: &Database,
    voice_client: &VoiceClient,
    server_id: String,
    deadline: Instant,
) -> ServerSweep {
    sweep_server_with(
        db,
        &server_id,
        deadline,
        |channel_id: String| async move { get_channel_node(&channel_id).await },
        move |channel: UserVoiceChannel| async move {
            remove_guests_from_voice_channel(db, voice_client, &channel).await
        },
    )
    .await
}

/// Pass B for one server: for every channel of the server with a call
/// running (`node_of` answers a node), `remove_guests` on that channel
///
/// A missing server is skipped. A failed node read or removal is counted
/// and the walk goes on to the next channel. Once `deadline` has passed no
/// new channel is started, and the sweep says it was cut short.
async fn sweep_server_with<N, NFut, R, RFut>(
    db: &Database,
    server_id: &str,
    deadline: Instant,
    node_of: N,
    remove_guests: R,
) -> ServerSweep
where
    N: Fn(String) -> NFut,
    NFut: Future<Output = Result<Option<String>>>,
    R: Fn(UserVoiceChannel) -> RFut,
    RFut: Future<Output = Result<()>>,
{
    let mut sweep = ServerSweep::default();

    let server = match db.fetch_server(server_id).await {
        Ok(server) => server,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            log::debug!("guests off sweep: server {server_id} is gone, skipped");
            return sweep;
        }
        Err(error) => {
            log::debug!("guests off sweep: reading server {server_id} failed: {error:?}");
            note_failure(
                &mut sweep.failed,
                &mut sweep.first_error,
                format!("{error:?}"),
            );
            return sweep;
        }
    };
    sweep.found = true;

    for channel_id in server.channels {
        if out_of_time(deadline) {
            sweep.cut_short = true;
            break;
        }

        match node_of(channel_id.clone()).await {
            Ok(Some(_)) => {}
            Ok(None) => continue,
            Err(error) => {
                log::debug!("guests off sweep: reading the node of {channel_id} failed: {error:?}");
                note_failure(
                    &mut sweep.failed,
                    &mut sweep.first_error,
                    format!("{error:?}"),
                );
                continue;
            }
        }

        sweep.calls += 1;
        let channel = UserVoiceChannel {
            id: channel_id,
            server_id: Some(server.id.clone()),
        };
        if let Err(error) = remove_guests(channel).await {
            log::debug!(
                "guests off sweep: removing guests from a call in {} failed: {error:?}",
                server.id
            );
            note_failure(
                &mut sweep.failed,
                &mut sweep.first_error,
                format!("{error:?}"),
            );
        }
    }

    sweep
}

/// The tick's summary line, when it removed anybody, failed somewhere or
/// stopped early; otherwise nothing
fn summary_line(summary: &SweepSummary) -> Option<String> {
    if summary.recorded == 0
        && summary.failed == 0
        && !summary.capped
        && !summary.out_of_time
        && !summary.pass_b_out_of_time
    {
        return None;
    }

    let mut line = format!(
        "guests off sweep: guests {}, recorded removals {}, servers {}, calls {}, failed {}",
        summary.guests, summary.recorded, summary.servers, summary.calls, summary.failed
    );
    if summary.capped {
        line.push_str(", stopped at the page limit");
    }
    if summary.out_of_time {
        line.push_str(", stopped at the tick budget");
    }
    if summary.pass_b_out_of_time {
        line.push_str(", servers left for the next pass");
    }
    if let Some(error) = &summary.first_error {
        line.push_str(&format!(", first error: {error}"));
    }
    Some(line)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // fixtures are stored directly
mod tests {
    //! Database tests run on the driver `TEST_DB` names, REFERENCE and
    //! MONGODB (never without it). None needs Redis or LiveKit: the
    //! removals are stand-ins that record what they were asked.

    use std::{
        collections::HashMap,
        future::ready,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
    };

    use revolt_database::{
        iso8601_timestamp::{Duration as Span, Timestamp},
        test_teardown::TestDatabaseGuard,
        Channel, DatabaseInfo, GuestInfo, Server, User, VoiceE2eeMode, VoiceInformation,
    };
    use revolt_models::v0::DataCreateServer;
    use revolt_result::create_error;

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

    /// A time well after any test ends
    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// A tick plan with time to spare
    fn plan(page: usize, max_pages: usize, run_pass_b: bool) -> TickPlan {
        TickPlan {
            page,
            max_pages,
            run_pass_b,
            pass_b_deadline: far(),
            deadline: far(),
        }
    }

    /// A server with its default channels, as stored
    async fn server(db: &Database, name: &str) -> Server {
        let owner = User::create(db, "Sweep Owner".to_string(), None, None)
            .await
            .expect("owner");
        let (server, _) = Server::create(
            db,
            DataCreateServer {
                name: name.to_string(),
                description: None,
                nsfw: None,
                protected_mode: None,
            },
            &owner,
            true,
        )
        .await
        .expect("server");
        db.fetch_server(&server.id).await.expect("server row")
    }

    /// A stored server whose channel list is `channels`
    async fn server_with_channels(db: &Database, channels: &[&str]) -> Server {
        let mut server = server(db, "Sweep Channels").await;
        server.id = fresh_id();
        server.channels = channels.iter().map(|id| id.to_string()).collect();
        db.insert_server(&server).await.expect("server row");
        db.fetch_server(&server.id).await.expect("server row")
    }

    /// A guest of `server` whose expiry is `expires_in` from now (negative:
    /// already past), as stored
    async fn guest(db: &Database, server: &str, expires_in: Span, upgrading: bool) -> User {
        let id = fresh_id();
        db.insert_user(&User {
            username: format!("guest_{}", id[14..].to_lowercase()),
            discriminator: "0001".to_string(),
            display_name: Some("Visitor".to_string()),
            guest: Some(GuestInfo {
                expires_at: from_now(expires_in),
                server: server.to_string(),
                upgrading: upgrading.then(|| from_now(Span::hours(-1))),
            }),
            id: id.clone(),
            ..Default::default()
        })
        .await
        .expect("guest row");
        db.fetch_user(&id).await.expect("guest row")
    }

    /// Two servers; three live guests across them (one in the middle of an
    /// upgrade), an expired guest and a full account
    struct Scene {
        a: Server,
        b: Server,
        /// Lowest id first
        live: Vec<User>,
        expired: User,
        full: User,
    }

    async fn scene(db: &Database) -> Scene {
        let a = server(db, "Sweep A").await;
        let b = server(db, "Sweep B").await;
        let mut live = vec![
            guest(db, &a.id, Span::hours(1), false).await,
            guest(db, &a.id, Span::hours(1), true).await,
            guest(db, &b.id, Span::hours(1), false).await,
        ];
        live.sort_by(|x, y| x.id.cmp(&y.id));
        let expired = guest(db, &a.id, Span::hours(-1), false).await;
        let full = User::create(db, "Sweep Member".to_string(), None, None)
            .await
            .expect("member");
        let full = db.fetch_user(&full.id).await.expect("member row");

        Scene {
            a,
            b,
            live,
            expired,
            full,
        }
    }

    fn ids(users: &[User]) -> Vec<String> {
        users.iter().map(|user| user.id.clone()).collect()
    }

    /// What the stand-in passes were asked
    #[derive(Default)]
    struct Calls {
        recorded: Mutex<Vec<String>>,
        servers: Mutex<Vec<String>>,
    }

    impl Calls {
        fn recorded(&self) -> Vec<String> {
            self.recorded.lock().expect("lock").clone()
        }

        fn servers(&self) -> Vec<String> {
            self.servers.lock().expect("lock").clone()
        }
    }

    /// One tick with stand-ins for both passes that record what they were
    /// asked and succeed
    async fn tick(
        db: &Database,
        enabled: bool,
        cursor: &mut SweepCursor,
        plan: TickPlan,
        calls: &Calls,
    ) -> SweepSummary {
        sweep_tick(
            db,
            enabled,
            cursor,
            plan,
            |guest_id: String| {
                calls.recorded.lock().expect("lock").push(guest_id);
                ready(Ok(false))
            },
            |server_id: String, _deadline: Instant| {
                calls.servers.lock().expect("lock").push(server_id);
                ready(ServerSweep {
                    found: true,
                    ..Default::default()
                })
            },
        )
        .await
    }

    /// The scene's two servers, lowest id first
    fn both(scene: &Scene) -> BTreeSet<String> {
        BTreeSet::from([scene.a.id.clone(), scene.b.id.clone()])
    }

    /// The higher of the scene's two server ids
    fn last_of_both(scene: &Scene) -> Option<String> {
        both(scene).last().cloned()
    }

    /// With guest access on, neither pass is asked anything and the cursor
    /// does not move
    #[tokio::test]
    async fn with_guests_on_the_tick_makes_no_calls() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let calls = Calls::default();

        let mut cursor = SweepCursor::default();
        let summary = tick(&db, true, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(summary, SweepSummary::default());
        assert_eq!(cursor, SweepCursor::default());

        // A cursor left from earlier stays as it is too
        let mut cursor = SweepCursor {
            after: Some(scene.live[0].id.clone()),
            servers: BTreeSet::from([scene.a.id.clone()]),
            servers_after: Some(scene.b.id.clone()),
        };
        let before = cursor.clone();
        let summary = tick(&db, true, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(summary, SweepSummary::default());
        assert_eq!(cursor, before);

        assert!(calls.recorded().is_empty(), "Pass A ran");
        assert!(calls.servers().is_empty(), "Pass B ran");
    }

    /// Pass A is asked once for each live guest, lowest id first: not for
    /// the expired guest, not for the full account. Pass B is asked once
    /// for each server those guests belong to.
    #[tokio::test]
    async fn only_live_guests_reach_pass_a_and_pass_b_runs_once_per_server() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let calls = Calls::default();

        // A Pass B tick with nothing pending yet: Pass B has nothing to do
        // and Pass A finds the servers
        let mut cursor = SweepCursor::default();
        let summary = tick(&db, false, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;

        let recorded = calls.recorded();
        assert_eq!(recorded, ids(&scene.live));
        assert!(!recorded.contains(&scene.expired.id));
        assert!(!recorded.contains(&scene.full.id));
        assert!(calls.servers().is_empty());
        assert_eq!(
            summary,
            SweepSummary {
                pages: 1,
                guests: 3,
                ..Default::default()
            }
        );

        // The next Pass B sweeps each of them once
        let calls = Calls::default();
        let summary = tick(&db, false, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(calls.recorded(), ids(&scene.live));
        assert_eq!(calls.servers(), Vec::from_iter(both(&scene)));
        assert_eq!(
            summary,
            SweepSummary {
                pages: 1,
                guests: 3,
                servers: 2,
                ..Default::default()
            }
        );
        assert_eq!(
            cursor,
            SweepCursor {
                after: None,
                servers: both(&scene),
                servers_after: last_of_both(&scene),
            },
            "a full walk starts over, and Pass A has seen both servers again"
        );
    }

    /// Pass B runs on every second tick, starting with the second, and the
    /// servers Pass A saw on a tick without it wait for the next one
    #[tokio::test]
    async fn pass_b_runs_every_second_tick_and_keeps_its_servers() {
        assert!(!pass_b_due(0));
        assert!(pass_b_due(1));
        assert!(!pass_b_due(2));
        assert!(pass_b_due(3));

        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let calls = Calls::default();
        let mut cursor = SweepCursor::default();

        let summary = tick(
            &db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, false),
            &calls,
        )
        .await;
        assert_eq!(summary.guests, 3);
        assert_eq!(summary.servers, 0);
        assert!(calls.servers().is_empty());
        assert_eq!(
            cursor.servers,
            BTreeSet::from([scene.a.id.clone(), scene.b.id.clone()])
        );

        let summary = tick(&db, false, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(summary.servers, 2);
        assert_eq!(calls.servers().len(), 2);
        assert_eq!(cursor.servers_after, last_of_both(&scene));
    }

    /// A guest whose removal fails, and a server whose sweep fails, are
    /// counted; every other guest and server is still tried
    #[tokio::test]
    async fn a_failing_guest_or_server_does_not_stop_the_walk() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let calls = Calls::default();
        let failing_guest = scene.live[0].id.clone();
        let failing_server = scene.a.id.clone();

        let remove_recorded = |guest_id: String| {
            let fails = guest_id == failing_guest;
            calls.recorded.lock().expect("lock").push(guest_id);
            ready(if fails {
                Err(create_error!(InternalError))
            } else {
                Ok(true)
            })
        };
        let sweep_server = |server_id: String, _deadline: Instant| {
            let fails = server_id == failing_server;
            calls.servers.lock().expect("lock").push(server_id);
            ready(ServerSweep {
                found: true,
                calls: 1,
                failed: usize::from(fails),
                first_error: fails.then(|| "server sweep failed".to_string()),
                cut_short: false,
            })
        };

        // Pass A alone
        let mut cursor = SweepCursor::default();
        let summary = sweep_tick(
            &db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, false),
            remove_recorded,
            sweep_server,
        )
        .await;
        assert_eq!(calls.recorded(), ids(&scene.live), "every guest tried");
        assert_eq!((summary.guests, summary.recorded), (3, 2));
        assert_eq!(summary.failed, 1);
        assert!(
            summary
                .first_error
                .as_deref()
                .is_some_and(|error| error.contains("InternalError")),
            "the first failure's text: {:?}",
            summary.first_error
        );

        // Both passes: Pass B runs first, so its failure is the first one
        let summary = sweep_tick(
            &db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, true),
            remove_recorded,
            sweep_server,
        )
        .await;
        assert_eq!(calls.servers().len(), 2, "every server tried");
        assert_eq!(calls.recorded().len(), 6, "every guest tried again");
        assert_eq!(summary.guests, 3);
        assert_eq!(summary.recorded, 2);
        assert_eq!(summary.servers, 2);
        assert_eq!(summary.calls, 2);
        assert_eq!(summary.failed, 2);
        assert_eq!(summary.first_error.as_deref(), Some("server sweep failed"));
        assert!(!summary.capped && !summary.out_of_time && !summary.pass_b_out_of_time);
    }

    /// Pages are read until a short one; a tick stopped at its page limit
    /// leaves the cursor where it got to, the next tick carries on from
    /// there, and a short page starts the walk over
    #[tokio::test]
    async fn paging_crosses_page_boundaries_and_the_cursor_carries_over() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        guest(&db, &scene.b.id, Span::hours(1), false).await;
        guest(&db, &scene.b.id, Span::hours(1), false).await;
        let mut live = db.fetch_live_guests(None, 100).await.expect("live guests");
        live.sort_by(|x, y| x.id.cmp(&y.id));
        let live = ids(&live);
        assert_eq!(live.len(), 5);

        // Two to a page: 2 + 2 + 1, all in one tick
        let calls = Calls::default();
        let mut cursor = SweepCursor::default();
        let summary = tick(&db, false, &mut cursor, plan(2, MAX_PAGES, false), &calls).await;
        assert_eq!(calls.recorded(), live);
        assert_eq!(
            (summary.pages, summary.guests, summary.capped),
            (3, 5, false)
        );
        assert_eq!(cursor.after, None);

        // Five to a page: a full page, then an empty one ends the walk
        let calls = Calls::default();
        let summary = tick(&db, false, &mut cursor, plan(5, MAX_PAGES, false), &calls).await;
        assert_eq!(calls.recorded(), live);
        assert_eq!(
            (summary.pages, summary.guests, summary.capped),
            (2, 5, false)
        );
        assert_eq!(cursor.after, None);

        // One page of two per tick: the cursor carries the walk across
        // ticks and goes back to the start after the short page
        let mut cursor = SweepCursor::default();
        let expected: [(&[String], Option<&String>, bool); 4] = [
            (&live[0..2], Some(&live[1]), true),
            (&live[2..4], Some(&live[3]), true),
            (&live[4..5], None, false),
            (&live[0..2], Some(&live[1]), true),
        ];
        for (n, (walked, after, capped)) in expected.into_iter().enumerate() {
            let calls = Calls::default();
            let summary = tick(&db, false, &mut cursor, plan(2, 1, false), &calls).await;
            assert_eq!(calls.recorded(), walked, "tick {n}");
            assert_eq!(cursor.after.as_ref(), after, "tick {n}");
            assert_eq!(summary.capped, capped, "tick {n}");
            assert_eq!(summary.pages, 1, "tick {n}");
        }
    }

    /// Once the budget is spent no new guest or server is started, the
    /// counts so far are kept, and the next tick carries on after the last
    /// guest started
    #[tokio::test]
    async fn the_deadline_stops_new_work_and_keeps_the_counts() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let calls = Calls::default();
        let started = AtomicUsize::new(0);

        // The first removal runs past the deadline
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut cursor = SweepCursor::default();
        let summary = sweep_tick(
            &db,
            false,
            &mut cursor,
            TickPlan {
                pass_b_deadline: deadline,
                deadline,
                ..plan(PAGE, MAX_PAGES, true)
            },
            |guest_id: String| {
                let first = started.fetch_add(1, Ordering::SeqCst) == 0;
                calls.recorded.lock().expect("lock").push(guest_id);
                async move {
                    if first {
                        let past =
                            tokio::time::Instant::from_std(deadline) + Duration::from_millis(50);
                        tokio::time::sleep_until(past).await;
                    }
                    Ok(true)
                }
            },
            |server_id: String, _deadline: Instant| {
                calls.servers.lock().expect("lock").push(server_id);
                ready(ServerSweep {
                    found: true,
                    ..Default::default()
                })
            },
        )
        .await;

        assert_eq!(calls.recorded(), vec![scene.live[0].id.clone()]);
        assert!(calls.servers().is_empty(), "no server started");
        assert_eq!(
            summary,
            SweepSummary {
                pages: 1,
                guests: 1,
                recorded: 1,
                out_of_time: true,
                ..Default::default()
            }
        );
        assert_eq!(cursor.after.as_ref(), Some(&scene.live[0].id));
        let first_server = scene.live[0]
            .guest
            .as_ref()
            .expect("a guest")
            .server
            .clone();
        assert_eq!(cursor.servers, BTreeSet::from([first_server.clone()]));
        assert!(summary_line(&summary).is_some(), "an early stop is logged");

        // The next tick: Pass B sweeps the server found so far, and Pass A
        // carries on with the rest
        let calls = Calls::default();
        let summary = tick(&db, false, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(calls.servers(), vec![first_server.clone()]);
        assert_eq!(calls.recorded(), ids(&scene.live[1..]));
        assert_eq!((summary.guests, summary.out_of_time), (2, false));
        let rest: BTreeSet<String> = scene.live[1..]
            .iter()
            .map(|user| user.guest.as_ref().expect("a guest").server.clone())
            .collect();
        assert_eq!(
            cursor,
            SweepCursor {
                after: None,
                servers: rest,
                servers_after: Some(first_server),
            }
        );

        // A budget already spent starts nothing, not even a page read
        let calls = Calls::default();
        let now = Instant::now();
        let summary = tick(
            &db,
            false,
            &mut cursor,
            TickPlan {
                pass_b_deadline: now,
                deadline: now,
                ..plan(PAGE, MAX_PAGES, true)
            },
            &calls,
        )
        .await;
        assert!(calls.recorded().is_empty() && calls.servers().is_empty());
        assert_eq!(
            summary,
            SweepSummary {
                out_of_time: true,
                pass_b_out_of_time: true,
                ..Default::default()
            }
        );
    }

    /// Pass B stopped by its deadline part way through the servers carries
    /// on with the first one it did not sweep, even though Pass A has seen
    /// the swept ones again
    #[tokio::test]
    async fn pass_b_carries_on_with_the_first_server_it_did_not_sweep() {
        let (db, _guard) = test_db().await;
        let mut servers: Vec<String> = (0..4).map(|_| fresh_id()).collect();
        servers.sort();
        for server in &servers {
            guest(&db, server, Span::hours(1), false).await;
        }

        // Pass A finds all four
        let calls = Calls::default();
        let mut cursor = SweepCursor::default();
        tick(
            &db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, false),
            &calls,
        )
        .await;
        assert_eq!(cursor.servers, BTreeSet::from_iter(servers.clone()));

        // Pass B sweeps two, the second running past its deadline; Pass A
        // then sees all four again
        let calls = Calls::default();
        let swept = AtomicUsize::new(0);
        let pass_b_deadline = Instant::now() + Duration::from_secs(3);
        let summary = sweep_tick(
            &db,
            false,
            &mut cursor,
            TickPlan {
                pass_b_deadline,
                ..plan(PAGE, MAX_PAGES, true)
            },
            |_guest_id: String| ready(Ok(false)),
            |server_id: String, _deadline: Instant| {
                let second = swept.fetch_add(1, Ordering::SeqCst) == 1;
                calls.servers.lock().expect("lock").push(server_id);
                async move {
                    if second {
                        let past = tokio::time::Instant::from_std(pass_b_deadline)
                            + Duration::from_millis(50);
                        tokio::time::sleep_until(past).await;
                    }
                    ServerSweep {
                        found: true,
                        ..Default::default()
                    }
                }
            },
        )
        .await;
        assert_eq!(calls.servers(), servers[0..2]);
        assert_eq!((summary.servers, summary.guests), (2, 4));
        assert!(summary.pass_b_out_of_time && !summary.out_of_time);
        assert_eq!(cursor.servers, BTreeSet::from_iter(servers.clone()));
        assert_eq!(cursor.servers_after.as_ref(), Some(&servers[1]));

        // The next Pass B starts with the third, and comes round to the
        // two it swept last time
        let calls = Calls::default();
        tick(&db, false, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(
            calls.servers(),
            [&servers[2..], &servers[0..2]].concat(),
            "the walk goes round from the first server not swept"
        );
    }

    /// The order Pass B goes round in
    #[test]
    fn pass_b_goes_round_from_the_last_server_it_finished() {
        let set = BTreeSet::from(["a", "b", "c", "d"].map(String::from));
        assert_eq!(pass_b_order(&set, None), ["a", "b", "c", "d"]);
        assert_eq!(pass_b_order(&set, Some("b")), ["c", "d", "a", "b"]);
        assert_eq!(pass_b_order(&set, Some("d")), ["a", "b", "c", "d"]);
        // A last server that is no longer pending
        assert_eq!(pass_b_order(&set, Some("bb")), ["c", "d", "a", "b"]);
        assert_eq!(pass_b_order(&set, Some("z")), ["a", "b", "c", "d"]);
        assert!(pass_b_order(&BTreeSet::new(), Some("a")).is_empty());
    }

    /// A server cut short part way through its channels stays pending, and
    /// the next Pass B comes back to it after the server behind it
    #[tokio::test]
    async fn a_server_cut_short_stays_pending_and_waits_one_round() {
        let (db, _guard) = test_db().await;
        let calls = Calls::default();
        let mut servers: Vec<String> = (0..2).map(|_| fresh_id()).collect();
        servers.sort();
        let mut cursor = SweepCursor {
            servers: BTreeSet::from_iter(servers.clone()),
            ..Default::default()
        };

        let summary = sweep_tick(
            &db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, true),
            |_guest_id: String| ready(Ok(false)),
            |server_id: String, _deadline: Instant| {
                calls.servers.lock().expect("lock").push(server_id);
                ready(ServerSweep {
                    found: true,
                    calls: 1,
                    cut_short: true,
                    ..Default::default()
                })
            },
        )
        .await;
        assert_eq!(calls.servers(), servers[0..1], "nothing after it started");
        assert_eq!((summary.servers, summary.calls), (1, 1));
        assert!(summary.pass_b_out_of_time);
        assert!(summary_line(&summary).is_some(), "an early stop is logged");
        assert_eq!(cursor.servers, BTreeSet::from_iter(servers.clone()));
        assert_eq!(
            cursor.servers_after.as_ref(),
            Some(&servers[0]),
            "the cursor moves past it"
        );

        let calls = Calls::default();
        tick(&db, false, &mut cursor, plan(PAGE, MAX_PAGES, true), &calls).await;
        assert_eq!(
            calls.servers(),
            [servers[1].clone(), servers[0].clone()],
            "the server behind it first, then it again"
        );
        assert!(cursor.servers.is_empty());
    }

    /// A server that is cut short every time holds up no other: the server
    /// behind it is swept on the next Pass B tick, and it stays pending
    #[tokio::test]
    async fn a_server_always_cut_short_does_not_block_the_next() {
        let (db, _guard) = test_db().await;
        let mut servers: Vec<String> = (0..2).map(|_| fresh_id()).collect();
        servers.sort();
        let slow = servers[0].clone();
        let mut cursor = SweepCursor {
            servers: BTreeSet::from_iter(servers.clone()),
            ..Default::default()
        };

        let mut walked = vec![];
        for _ in 0..3 {
            let calls = Calls::default();
            sweep_tick(
                &db,
                false,
                &mut cursor,
                plan(PAGE, MAX_PAGES, true),
                |_guest_id: String| ready(Ok(false)),
                |server_id: String, _deadline: Instant| {
                    let cut_short = server_id == slow;
                    calls.servers.lock().expect("lock").push(server_id);
                    ready(ServerSweep {
                        found: true,
                        calls: 1,
                        cut_short,
                        ..Default::default()
                    })
                },
            )
            .await;
            walked.push(calls.servers());
        }

        assert_eq!(walked[0], std::slice::from_ref(&slow));
        assert_eq!(
            walked[1],
            [servers[1].clone(), slow.clone()],
            "the second server is swept on the next tick"
        );
        assert_eq!(walked[2], std::slice::from_ref(&slow));
        assert_eq!(cursor.servers, BTreeSet::from([slow.clone()]));
        assert_eq!(cursor.servers_after, Some(slow));
    }

    /// With the real Pass B walk (stand-ins for Redis and LiveKit only),
    /// every user and server is exactly as stored after a tick
    #[tokio::test]
    async fn guests_are_unchanged_after_a_tick() {
        let (db, _guard) = test_db().await;
        let scene = scene(&db).await;
        let db = &db;
        let removals = AtomicUsize::new(0);

        let remove_recorded = |_guest_id: String| ready(Ok(true));
        let sweep_server = |server_id: String, deadline: Instant| {
            let removals = &removals;
            async move {
                sweep_server_with(
                    db,
                    &server_id,
                    deadline,
                    |_channel_id: String| ready(Ok(Some("node".to_string()))),
                    |_channel: UserVoiceChannel| {
                        removals.fetch_add(1, Ordering::SeqCst);
                        ready(Ok(()))
                    },
                )
                .await
            }
        };

        // Pass A finds the servers, the next tick's Pass B walks them
        let mut cursor = SweepCursor::default();
        sweep_tick(
            db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, false),
            remove_recorded,
            sweep_server,
        )
        .await;
        let summary = sweep_tick(
            db,
            false,
            &mut cursor,
            plan(PAGE, MAX_PAGES, true),
            remove_recorded,
            sweep_server,
        )
        .await;

        let channels = scene.a.channels.len() + scene.b.channels.len();
        assert!(channels > 0);
        assert_eq!(removals.load(Ordering::SeqCst), channels);
        assert_eq!(
            summary,
            SweepSummary {
                pages: 1,
                guests: 3,
                recorded: 3,
                servers: 2,
                calls: channels,
                ..Default::default()
            }
        );

        for user in scene.live.iter().chain([&scene.expired, &scene.full]) {
            assert_eq!(&db.fetch_user(&user.id).await.expect("user row"), user);
        }
        for server in [&scene.a, &scene.b] {
            assert_eq!(
                &db.fetch_server(&server.id).await.expect("server row"),
                server
            );
        }
    }

    /// What `sweep_server_with` was asked
    #[derive(Default)]
    struct Walk {
        nodes: Mutex<Vec<String>>,
        removals: Mutex<Vec<UserVoiceChannel>>,
    }

    impl Walk {
        fn nodes(&self) -> Vec<String> {
            self.nodes.lock().expect("lock").clone()
        }

        fn removals(&self) -> Vec<UserVoiceChannel> {
            self.removals.lock().expect("lock").clone()
        }
    }

    /// `sweep_server_with` with stand-ins: the node read fails for
    /// `node_fails`, answers no call for `no_call`, and the removal fails
    /// for `removal_fails`. No deadline.
    async fn walk_server(
        db: &Database,
        server_id: &str,
        walk: &Walk,
        node_fails: &str,
        no_call: &str,
        removal_fails: &str,
    ) -> ServerSweep {
        sweep_server_with(
            db,
            server_id,
            far(),
            |channel_id: String| {
                walk.nodes.lock().expect("lock").push(channel_id.clone());
                ready(if channel_id == node_fails {
                    Err(create_error!(InternalError))
                } else if channel_id == no_call {
                    Ok(None)
                } else {
                    Ok(Some("node".to_string()))
                })
            },
            |channel: UserVoiceChannel| {
                let fails = channel.id == removal_fails;
                walk.removals.lock().expect("lock").push(channel);
                ready(if fails {
                    Err(create_error!(InternalError))
                } else {
                    Ok(())
                })
            },
        )
        .await
    }

    fn in_server(server: &Server, ids: &[&str]) -> Vec<UserVoiceChannel> {
        ids.iter()
            .map(|id| UserVoiceChannel {
                id: id.to_string(),
                server_id: Some(server.id.clone()),
            })
            .collect()
    }

    /// A server that is gone is skipped: no failure, nothing asked
    #[tokio::test]
    async fn a_missing_server_is_skipped_not_failed() {
        let (db, _guard) = test_db().await;
        let walk = Walk::default();

        let sweep = walk_server(&db, &fresh_id(), &walk, "", "", "").await;
        assert_eq!(sweep, ServerSweep::default());
        assert!(walk.nodes().is_empty() && walk.removals().is_empty());
    }

    /// Only channels with a call running are swept, each named with its
    /// server
    #[tokio::test]
    async fn channels_with_no_call_are_skipped_and_each_carries_its_server() {
        let (db, _guard) = test_db().await;
        let server = server_with_channels(&db, &["c1", "c2", "c3"]).await;
        let walk = Walk::default();

        let sweep = walk_server(&db, &server.id, &walk, "", "c2", "").await;
        assert_eq!(walk.nodes(), vec!["c1", "c2", "c3"]);
        assert_eq!(walk.removals(), in_server(&server, &["c1", "c3"]));
        assert!(walk
            .removals()
            .iter()
            .all(|channel| channel.server_id.as_deref() == Some(server.id.as_str())));
        assert_eq!(
            sweep,
            ServerSweep {
                found: true,
                calls: 2,
                ..Default::default()
            }
        );
    }

    /// A node read that fails is counted and the next channel is still
    /// looked at
    #[tokio::test]
    async fn a_failing_node_read_is_counted_and_the_walk_goes_on() {
        let (db, _guard) = test_db().await;
        let server = server_with_channels(&db, &["c1", "c2", "c3"]).await;
        let walk = Walk::default();

        let sweep = walk_server(&db, &server.id, &walk, "c1", "", "").await;
        assert_eq!(walk.nodes(), vec!["c1", "c2", "c3"]);
        assert_eq!(walk.removals(), in_server(&server, &["c2", "c3"]));
        assert_eq!((sweep.found, sweep.calls), (true, 2));
        assert_eq!(sweep.failed, 1);
        assert!(sweep
            .first_error
            .as_deref()
            .is_some_and(|error| error.contains("InternalError")));
    }

    /// A removal that fails is counted and the next channel is still swept
    #[tokio::test]
    async fn a_failing_removal_is_counted_and_the_walk_goes_on() {
        let (db, _guard) = test_db().await;
        let server = server_with_channels(&db, &["c1", "c2", "c3"]).await;
        let walk = Walk::default();

        let sweep = walk_server(&db, &server.id, &walk, "", "", "c1").await;
        assert_eq!(walk.removals(), in_server(&server, &["c1", "c2", "c3"]));
        assert_eq!((sweep.found, sweep.calls), (true, 3));
        assert_eq!(sweep.failed, 1);
        assert!(sweep.first_error.is_some());
    }

    /// Once the deadline passes inside a server, no further channel is
    /// started and the sweep says it was cut short; a deadline already
    /// passed starts no channel at all
    #[tokio::test]
    async fn a_deadline_inside_a_server_cuts_it_short() {
        let (db, _guard) = test_db().await;
        let server = server_with_channels(&db, &["c1", "c2", "c3"]).await;
        let walk = Walk::default();

        let deadline = Instant::now() + Duration::from_secs(3);
        let sweep = sweep_server_with(
            &db,
            &server.id,
            deadline,
            |channel_id: String| {
                walk.nodes.lock().expect("lock").push(channel_id);
                ready(Ok(Some("node".to_string())))
            },
            |channel: UserVoiceChannel| {
                walk.removals.lock().expect("lock").push(channel);
                async move {
                    let past = tokio::time::Instant::from_std(deadline) + Duration::from_millis(50);
                    tokio::time::sleep_until(past).await;
                    Ok(())
                }
            },
        )
        .await;
        assert_eq!(walk.nodes(), vec!["c1"]);
        assert_eq!(walk.removals(), in_server(&server, &["c1"]));
        assert_eq!(
            sweep,
            ServerSweep {
                found: true,
                calls: 1,
                cut_short: true,
                ..Default::default()
            }
        );

        let walk = Walk::default();
        let sweep = sweep_server_with(
            &db,
            &server.id,
            Instant::now(),
            |channel_id: String| {
                walk.nodes.lock().expect("lock").push(channel_id);
                ready(Ok(Some("node".to_string())))
            },
            |_channel: UserVoiceChannel| ready(Ok(())),
        )
        .await;
        assert!(walk.nodes().is_empty());
        assert_eq!(
            sweep,
            ServerSweep {
                found: true,
                cut_short: true,
                ..Default::default()
            }
        );
    }

    /// The walk does not look at a channel's stored call mode: with calls
    /// running in an Open, an EncryptedOnly and an Automatic (stored as
    /// absent) channel, every one is swept for guests
    #[tokio::test]
    async fn every_call_mode_is_swept() {
        let (db, _guard) = test_db().await;
        let base = server(&db, "Sweep Modes").await;
        let modes = [
            Some(VoiceE2eeMode::Open),
            Some(VoiceE2eeMode::EncryptedOnly),
            None,
        ];

        let mut ids = vec![];
        for mode in modes {
            let id = fresh_id();
            db.insert_channel(&Channel::TextChannel {
                id: id.clone(),
                server: base.id.clone(),
                name: "Call".to_string(),
                description: None,
                icon: None,
                last_message_id: None,
                default_permissions: None,
                role_permissions: HashMap::new(),
                nsfw: false,
                spoiler: false,
                voice: Some(VoiceInformation {
                    e2ee_mode: mode,
                    ..Default::default()
                }),
                slowmode: None,
                announcement: None,
                protected: false,
                protected_history: None,
                no_text: false,
            })
            .await
            .expect("channel row");

            // Stored as meant
            match db.fetch_channel(&id).await.expect("channel row") {
                Channel::TextChannel {
                    voice: Some(voice), ..
                } => assert_eq!(voice.e2ee_mode, mode),
                other => panic!("not a voice channel: {other:?}"),
            }
            ids.push(id);
        }
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let server = server_with_channels(&db, &ids).await;

        let walk = Walk::default();
        let sweep = walk_server(&db, &server.id, &walk, "", "", "").await;
        assert_eq!(walk.removals(), in_server(&server, &ids));
        assert_eq!(
            sweep,
            ServerSweep {
                found: true,
                calls: 3,
                ..Default::default()
            }
        );
    }

    /// A tick with nothing removed and nothing failed logs nothing; any
    /// other logs one line
    #[test]
    fn a_quiet_tick_logs_nothing_and_a_busy_one_logs_one_line() {
        assert_eq!(
            summary_line(&SweepSummary {
                pages: 1,
                guests: 3,
                servers: 2,
                calls: 4,
                ..Default::default()
            }),
            None
        );
        assert_eq!(
            summary_line(&SweepSummary {
                pages: 1,
                guests: 3,
                recorded: 1,
                servers: 2,
                calls: 4,
                failed: 2,
                first_error: Some("boom".to_string()),
                ..Default::default()
            })
            .as_deref(),
            Some(
                "guests off sweep: guests 3, recorded removals 1, servers 2, calls 4, \
                 failed 2, first error: boom"
            )
        );
        let capped = summary_line(&SweepSummary {
            capped: true,
            ..Default::default()
        });
        assert!(capped.is_some_and(|line| line.contains("page limit")));
        let late = summary_line(&SweepSummary {
            out_of_time: true,
            ..Default::default()
        });
        assert!(late.is_some_and(|line| line.contains("tick budget")));
        let left = summary_line(&SweepSummary {
            pass_b_out_of_time: true,
            ..Default::default()
        });
        assert!(left.is_some_and(|line| line.contains("servers left for the next pass")));
    }

    /// Pass B has under half the budget, so Pass A always has the rest
    #[test]
    fn the_tick_its_budget_and_the_page_limits() {
        assert_eq!(TICK, Duration::from_secs(30));
        assert_eq!(TICK_BUDGET, Duration::from_secs(25));
        assert_eq!(PASS_B_BUDGET, Duration::from_secs(12));
        assert_eq!((PAGE, MAX_PAGES, PASS_B_EVERY), (500, 40, 2));
    }

    // ---- Pinned on the text -------------------------------------------------
    //
    // No test here can flip config, and the loop of `task` never ends, so
    // what `task` reads and calls is pinned on its text. Comment lines are
    // left out: prose may name anything, only call sites count.

    const SOURCE: &str = include_str!("guests_off_voice_sweep.rs");

    /// This file without its tests
    fn shipped_with_comments() -> &'static str {
        &SOURCE[..SOURCE.find("#[cfg(test)]").expect("the tests")]
    }

    /// This file without its tests and without its comment lines
    fn shipped() -> String {
        shipped_with_comments()
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The one setting read is the guest access switch
    #[test]
    fn the_only_setting_read_is_guests_enabled() {
        let shipped = shipped();
        assert_eq!(shipped.matches("::config()").count(), 1, "one config read");
        assert_eq!(
            shipped
                .matches("revolt_config::config().await.features.guests.enabled;")
                .count(),
            1
        );
        assert_eq!(shipped.matches("features.").count(), 1);
        assert!(!shipped.contains("purge_all"));
    }

    /// Nothing is deleted, expired or edited, and the call mode setting is
    /// not touched. The prose names some of these, which is allowed.
    #[test]
    fn nothing_is_deleted_expired_or_edited() {
        assert!(
            shipped_with_comments().contains("voice_e2ee_mode"),
            "the module doc names the call mode setting; the pin below must see past it"
        );

        let shipped = shipped();
        for forbidden in [
            ".delete_",
            "delete_",
            ".delete(",
            ".update(",
            ".update_user(",
            "remove_member",
            "end_voice_channel_call(",
            "close_mls_group(",
            "claim_guest_purge(",
            "expire_guest",
            ".purge",
            "voice_e2ee_mode",
        ] {
            assert!(!shipped.contains(forbidden), "{forbidden}");
        }
    }

    /// The production passes are the shared voice removals, wired into the
    /// task
    #[test]
    fn the_production_removals_are_the_shared_voice_helpers() {
        let shipped = shipped();
        for call in [
            "VoiceClient::from_revolt_config().await",
            "fetch_live_guests(",
            "get_user_voice_channels(&guest_id).await",
            "remove_user_from_voice_channels(db, voice_client, &guest_id)",
            "get_channel_node(&channel_id).await",
            "remove_guests_from_voice_channel(db, voice_client, &channel).await",
            "move |guest_id| remove_recorded(db, voice_client, guest_id)",
            "move |server_id, deadline| sweep_server(db, voice_client, server_id, deadline)",
            "sweep_server_with(",
            "run_pass_b: pass_b_due(ticks)",
            "pass_b_deadline: started + PASS_B_BUDGET",
            "deadline: started + TICK_BUDGET",
            "let deadline = plan.pass_b_deadline.min(plan.deadline);",
            "sweep_server(server_id.clone(), deadline).await",
            "sleep(TICK).await",
        ] {
            assert_eq!(shipped.matches(call).count(), 1, "{call}");
        }
    }

    /// No error ends the task or a walk
    #[test]
    fn the_task_never_exits_early() {
        let shipped = shipped();
        assert!(!shipped.contains("await?"), "an error must not end a walk");
        assert!(!shipped.contains(")?"), "an error must not end a walk");
        assert!(!shipped.contains("panic!"));
        assert!(!shipped.contains(".unwrap()"));
        assert!(!shipped.contains(".expect("));
    }
}
