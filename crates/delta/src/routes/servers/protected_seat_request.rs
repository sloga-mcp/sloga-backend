use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex as StdMutex, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use iso8601_timestamp::Timestamp;
use revolt_database::{
    events::rabbit::{InternalProtectedSeatRequestPayload, ProtectedSeatRequestPayload},
    util::protected_access::barred_privileged,
    Database, RatelimitEvent, RatelimitEventType, User, AMQP,
};
use revolt_result::{create_error, Result};
use rocket::tokio::{sync::Mutex, time::timeout};
use rocket::State;
use rocket_empty::EmptyResponse;

use super::protected_state::{has_seat, server_as_member};

/// How often one person may ask in one server
const ASK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// How often the owner of one server is notified, however many ask
const NOTIFY_EVERY: Duration = Duration::from_secs(60 * 60);

/// How long handing over the notification may take. Only the request that
/// sends it waits for it.
const SEND_WITHIN: Duration = Duration::from_secs(5);

/// One lock for each server someone is asking in right now, held from
/// reading a person's limit until it is recorded, so that two requests at the
/// same moment count as two. Never held while a notification is sent.
static LOCKS: LazyLock<StdMutex<HashMap<String, Weak<Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// The lock of `server_id`, the same one for as long as anyone holds it
fn lock_of(server_id: &str) -> Arc<Mutex<()>> {
    let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    // Those nobody holds any more
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(server_id).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(server_id.to_string(), Arc::downgrade(&lock));
    lock
}

/// The servers whose owner is being notified right now
static SENDING: LazyLock<StdMutex<HashSet<String>>> = LazyLock::new(Default::default);

/// The turn to notify the owner of one server, until it is dropped
struct Sending<'a>(&'a str);

impl Sending<'_> {
    /// `None` while someone else has it
    fn start(server_id: &str) -> Option<Sending<'_>> {
        SENDING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(server_id.to_string())
            .then(|| Sending(server_id))
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        SENDING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.0);
    }
}

/// # Request Protected Server Seat
///
/// Ask the owner of a Protected server for a seat, at most once a day: a
/// second request that day is refused with the time left. The owner reads
/// who asked, and gets at most one notification an hour.
///
/// Members only: a missing server and one the caller is not in get the same
/// 404. Refused for an ordinary server, for someone who has a seat, and for
/// an account that can't be given one (a bot, and staff but for the owner).
#[openapi(tag = "E2EE")]
#[post("/<target>/seat_request")]
pub async fn request_seat(
    db: &State<Database>,
    amqp: &State<AMQP>,
    user: User,
    target: String,
) -> Result<EmptyResponse> {
    let (server, _) = server_as_member(db, &user, &target).await?;
    if !server.protected_mode {
        return Err(create_error!(InvalidOperation));
    }
    // The owner seats themselves
    if user.id == server.owner {
        return Err(create_error!(InvalidOperation));
    }
    // No list can seat these, so the owner isn't asked and no limit is used
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }
    if barred_privileged(&user, &server) {
        return Err(create_error!(InvalidOperation));
    }
    if has_seat(db, &user, &server).await? {
        return Err(create_error!(InvalidOperation));
    }

    let payload = InternalProtectedSeatRequestPayload {
        payload: ProtectedSeatRequestPayload {
            server_id: server.id.clone(),
        },
        user: server.owner.clone(),
    };
    let send = amqp.protected_seat_request_notify(&payload);
    ask_owner(db, &server.id, &user.id, send).await?;

    Ok(EmptyResponse)
}

/// Store the request of `user_id` and then notify the owner with `send`.
/// The server's lock is given back in between, so a notification that takes
/// long holds up nobody else.
async fn ask_owner<E: Debug>(
    db: &Database,
    server_id: &str,
    user_id: &str,
    send: impl Future<Output = std::result::Result<(), E>>,
) -> Result<()> {
    {
        let lock = lock_of(server_id);
        let _held = lock.lock().await;
        store_request(db, server_id, user_id).await?;
    }
    notify_owner(db, server_id, send).await;
    Ok(())
}

/// Store the request of `user_id` within their limit, which is kept apart
/// from it: the request goes when the person leaves. The caller holds the
/// server's lock.
async fn store_request(db: &Database, server_id: &str, user_id: &str) -> Result<()> {
    let asked = format!("{server_id}:{user_id}");
    let kind = RatelimitEventType::ServerSeatRequest;
    if let Some(last) = db
        .fetch_last_limited_at(&asked, kind.clone(), ASK_EVERY)
        .await?
    {
        return Err(create_error!(InSlowmode {
            retry_after: seconds_left(last, SystemTime::now())
        }));
    }
    // Decides again that they are a member without a seat. It comes before
    // the limit is used up: a request that failed may be sent again.
    db.put_server_seat_request(server_id, user_id, Timestamp::now_utc())
        .await?;
    RatelimitEvent::create(db, asked, kind).await
}

/// How long someone who last asked at `last` has to wait, in whole seconds
/// and never too short
fn seconds_left(last: SystemTime, now: SystemTime) -> u64 {
    let left = ASK_EVERY.saturating_sub(now.duration_since(last).unwrap_or_default());
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

/// Notify the owner of `server_id` with `send`, unless they were within the
/// hour or are being notified right now. One that was refused doesn't count,
/// so the next request makes up for it. One that took too long does: it was
/// already queued and still arrives. Nothing here fails the request: it is
/// stored, and the owner finds it in the app.
async fn notify_owner<E: Debug>(
    db: &Database,
    server_id: &str,
    send: impl Future<Output = std::result::Result<(), E>>,
) {
    // Kept until the limit is recorded, so whoever is next finds it
    let Some(_sending) = Sending::start(server_id) else {
        return;
    };
    let kind = RatelimitEventType::ServerSeatRequestNotice;
    match db
        .fetch_last_limited_at(server_id, kind.clone(), NOTIFY_EVERY)
        .await
    {
        Ok(None) => {}
        Ok(Some(_)) => return,
        Err(error) => {
            log::error!(
                "seat request notification not sent: server={} error={:?}",
                server_id,
                error
            );
            return;
        }
    }

    match timeout(SEND_WITHIN, send).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            log::error!(
                "seat request notification not sent: server={} error={:?}",
                server_id,
                error
            );
            return;
        }
        Err(_) => log::error!(
            "seat request notification took too long: server={}",
            server_id
        ),
    }
    if let Err(error) = RatelimitEvent::create(db, server_id.to_string(), kind).await {
        log::error!(
            "seat request notification not counted: server={} error={:?}",
            server_id,
            error
        );
    }
}

#[cfg(test)]
mod tests {
    //! On whichever driver `TEST_DB` names. "Control" says what has to be
    //! taken out of the code for the test to fail.

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    use revolt_database::{
        BotInformation, Database, PartialUser, RatelimitEvent, RatelimitEventType,
    };
    use rocket::http::{Method, Status};
    use rocket::tokio::time::timeout;
    use serde_json::Value;
    use ulid::Ulid;

    use super::{ask_owner, lock_of, notify_owner, seconds_left, ASK_EVERY, NOTIFY_EVERY};
    use crate::routes::servers::protected_state::fixture::{
        assert_refused, store_server, world, Lists, Person, World,
    };
    use crate::util::test::rt;

    async fn ask(world: &World, person: &Person, server_id: &str) -> (Status, Value) {
        let path = format!("/servers/{}/seat_request", server_id);
        world.ask(person, Method::Post, &path, &Value::Null).await
    }

    /// Declare the exchange as pushd declares it. Without it the broker
    /// closes the channel after the first notification, and the ones after
    /// that can't be sent.
    async fn declare_exchange() {
        use lapin::{
            options::ExchangeDeclareOptions, types::FieldTable, Connection, ConnectionProperties,
            ExchangeKind,
        };

        let config = revolt_config::config().await;
        let connection = Connection::connect(
            &format!(
                "amqp://{}:{}@{}:{}",
                config.rabbit.username,
                config.rabbit.password,
                config.rabbit.host,
                config.rabbit.port,
            ),
            ConnectionProperties::default(),
        )
        .await
        .expect("rabbit");
        let channel = connection.create_channel().await.expect("channel");
        channel
            .exchange_declare(
                config.pushd.exchange.clone().into(),
                ExchangeKind::Direct,
                ExchangeDeclareOptions {
                    durable: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .expect("exchange");
    }

    /// Who is asking, as the owner reads it
    async fn asking(world: &World, server_id: &str) -> Vec<String> {
        world
            .db()
            .fetch_server_seat_requests(server_id)
            .await
            .expect("the requests")
            .into_iter()
            .map(|request| request.user_id)
            .collect()
    }

    /// How often the owner of `server_id` was to be notified
    async fn notices(world: &World, server_id: &str) -> usize {
        let kind = RatelimitEventType::ServerSeatRequestNotice;
        match world.db() {
            Database::Reference(reference) => reference
                .ratelimit_events
                .lock()
                .await
                .values()
                .filter(|event| event.target_id == server_id && event.event_type == kind)
                .count(),
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::doc;

                mongo
                    .col::<RatelimitEvent>("ratelimit_events")
                    .count_documents(
                        doc! { "target_id": server_id, "event_type": kind.to_string() },
                    )
                    .await
                    .expect("a count") as usize
            }
        }
    }

    /// Whether a request of `person` counted against their limit
    async fn counted(world: &World, person: &Person, server_id: &str) -> bool {
        let asked = format!("{}:{}", server_id, person.user.id);
        world
            .db()
            .fetch_last_limited_at(&asked, RatelimitEventType::ServerSeatRequest, ASK_EVERY)
            .await
            .expect("read")
            .is_some()
    }

    /// Two members ask: both are stored, the owner is notified once, and in
    /// another server once more. Asking again the same day is refused, also
    /// after leaving, which deletes the request, and coming back; whoever has
    /// left is no member any more.
    ///
    /// Controls: `ASK_EVERY` limit not asked (the second request of the day
    /// is taken); the limit read from the stored request instead (it is
    /// taken after coming back); the `NOTIFY_EVERY` limit not asked (two
    /// notices); the server left out of either target.
    #[test]
    fn a_member_asks_once_a_day_and_the_owner_is_notified_once_an_hour() {
        rt().block_on(Box::pin(a_member_asks_once_a_day_case()))
    }

    async fn a_member_asks_once_a_day_case() {
        declare_exchange().await;
        let world = world(Lists::First).await;
        let id = &world.server.id;
        let other = world.new_member().await;
        for person in [&world.member, &other] {
            let answer = ask(&world, person, id).await;
            assert_eq!(answer.0, Status::NoContent, "{:?}", answer);
        }
        let mut both = vec![world.member.user.id.clone(), other.user.id.clone()];
        both.sort();
        let mut stored = asking(&world, id).await;
        stored.sort();
        assert_eq!(stored, both);
        assert_eq!(notices(&world, id).await, 1);

        let again = ask(&world, &world.member, id).await;
        assert_refused(&again, "InSlowmode", "twice on one day");
        assert_eq!(again.0, Status::TooManyRequests);

        let left = world
            .ask(
                &world.member,
                Method::Delete,
                &format!("/servers/{}", id),
                &Value::Null,
            )
            .await;
        assert_eq!(left.0, Status::NoContent, "{:?}", left);
        assert_eq!(asking(&world, id).await, [other.user.id.clone()]);
        let again = ask(&world, &world.member, id).await;
        assert_refused(&again, "NotFound", "after leaving");

        world
            .harness
            .join_server(&world.server, &world.member.user)
            .await;
        let again = ask(&world, &world.member, id).await;
        assert_refused(&again, "InSlowmode", "after coming back");
        assert_eq!(asking(&world, id).await, [other.user.id.clone()]);

        let (second, _) = store_server(&world.harness, &world.owner.user).await;
        world.harness.join_server(&second, &world.member.user).await;
        let answer = ask(&world, &world.member, &second.id).await;
        assert_eq!(answer.0, Status::NoContent, "{:?}", answer);
        assert_eq!(notices(&world, &second.id).await, 1);
    }

    /// What the two limits read is still stored for as long as they look
    /// back.
    ///
    /// Control: an hour as the time `keep_for` keeps a request
    #[test]
    fn a_request_is_kept_for_longer_than_its_limit() {
        for (kind, looks_back) in [
            (RatelimitEventType::ServerSeatRequest, ASK_EVERY),
            (RatelimitEventType::ServerSeatRequestNotice, NOTIFY_EVERY),
        ] {
            let kept = kind.keep_for().expect("it goes one day");
            assert!(kept > looks_back, "{}", kind);
        }
    }

    /// Whoever asks too early is told how long to wait: what is left of the
    /// day, not a day.
    ///
    /// Controls: `ASK_EVERY` answered instead of what is left; the limit
    /// read over a longer time than `ASK_EVERY` (the last request is
    /// refused).
    #[test]
    fn a_refusal_says_how_long_is_left() {
        rt().block_on(Box::pin(a_refusal_says_how_long_is_left_case()))
    }

    async fn a_refusal_says_how_long_is_left_case() {
        const HOUR: u64 = 60 * 60;
        let now = SystemTime::now();
        let ago = |millis| now - Duration::from_millis(millis);
        assert_eq!(seconds_left(now, now), 24 * HOUR);
        assert_eq!(seconds_left(ago(1), now), 24 * HOUR);
        assert_eq!(seconds_left(ago(1_000), now), 24 * HOUR - 1);
        assert_eq!(seconds_left(ago(25 * HOUR * 1_000), now), 0);
        assert_eq!(seconds_left(now + Duration::from_secs(9), now), 24 * HOUR);

        let world = world(Lists::First).await;
        let id = &world.server.id;
        let asked_ago = |person: &Person, hours: u64| RatelimitEvent {
            id: Ulid::from_datetime(now - Duration::from_secs(hours * HOUR)).to_string(),
            target_id: format!("{}:{}", id, person.user.id),
            event_type: RatelimitEventType::ServerSeatRequest,
        };
        for hours in [30, 20] {
            world
                .db()
                .insert_ratelimit_event(&asked_ago(&world.member, hours))
                .await
                .expect("the event");
        }
        let answer = ask(&world, &world.member, id).await;
        assert_refused(&answer, "InSlowmode", "twenty hours later");
        let left = answer.1["retry_after"].as_u64().expect("a time");
        assert!(
            left <= 4 * HOUR && left > 4 * HOUR - 300,
            "{} seconds",
            left
        );

        let other = world.new_member().await;
        world
            .db()
            .insert_ratelimit_event(&asked_ago(&other, 25))
            .await
            .expect("the event");
        let answer = ask(&world, &other, id).await;
        assert_eq!(answer.0, Status::NoContent, "a day later: {:?}", answer);
    }

    /// A request waits for another one in the same server, and not for one
    /// in a different server.
    ///
    /// Controls: the lock not taken in `ask_owner` (the first request is
    /// answered while it is held); one lock for all servers (the other
    /// server's request is not answered).
    #[test]
    fn requests_wait_only_for_their_own_server() {
        rt().block_on(Box::pin(requests_wait_only_for_their_own_server_case()))
    }

    async fn requests_wait_only_for_their_own_server_case() {
        let world = world(Lists::First).await;
        let id = &world.server.id;
        let (second, _) = store_server(&world.harness, &world.owner.user).await;
        world.harness.join_server(&second, &world.member.user).await;

        let lock = lock_of(id);
        let held = lock.lock().await;
        let elsewhere = ask(&world, &world.member, &second.id);
        let answer = timeout(Duration::from_secs(30), elsewhere)
            .await
            .expect("an answer in the other server");
        assert_eq!(answer.0, Status::NoContent, "{:?}", answer);

        let mut here = Box::pin(ask(&world, &world.member, id));
        let early = timeout(Duration::from_secs(1), &mut here).await;
        assert!(early.is_err(), "{:?}", early);
        assert!(asking(&world, id).await.is_empty());
        drop(held);
        let answer = here.await;
        assert_eq!(answer.0, Status::NoContent, "{:?}", answer);
        assert_eq!(asking(&world, id).await, [world.member.user.id.clone()]);
    }

    /// A notification that could not be sent does not use up the hour: the
    /// next request sends one, and only the one after that does not.
    ///
    /// Controls: the notice recorded before sending (the second one is not
    /// sent); recorded whatever `send` answers; not recorded at all (the
    /// third one is sent).
    #[test]
    fn a_notification_that_failed_does_not_count() {
        rt().block_on(Box::pin(a_notification_that_failed_does_not_count_case()))
    }

    async fn a_notification_that_failed_does_not_count_case() {
        let world = world(Lists::First).await;
        let id = &world.server.id;
        let sent = AtomicUsize::new(0);
        let send = |answer: Result<(), &'static str>| {
            let sent = &sent;
            async move {
                sent.fetch_add(1, Ordering::SeqCst);
                answer
            }
        };
        for (answer, tried, counted) in
            [(Err("no connection"), 1, 0), (Ok(()), 2, 1), (Ok(()), 2, 1)]
        {
            notify_owner(world.db(), id, send(answer)).await;
            assert_eq!(sent.load(Ordering::SeqCst), tried);
            assert_eq!(notices(&world, id).await, counted);
        }
    }

    /// While a notification is stuck, everyone else in the server asks as
    /// always, and none of them sends another one. Neither does the next one
    /// after it was given up: what is stuck arrives late, but it arrives.
    ///
    /// Controls: the server's lock kept in `ask_owner` until the
    /// notification is sent (the next request gets no answer); the turn of
    /// `Sending` not taken (each request sends one); a notification that
    /// took too long not counted (the last request sends another one).
    #[test]
    fn a_stuck_notification_holds_up_nobody_and_stays_the_only_one() {
        rt().block_on(Box::pin(a_stuck_notification_case()))
    }

    async fn a_stuck_notification_case() {
        let world = world(Lists::First).await;
        let id = &world.server.id;
        let sent = AtomicUsize::new(0);
        let stuck = || {
            let sent = &sent;
            async move {
                sent.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Result<(), &'static str>>().await
            }
        };

        let first = &world.member.user.id;
        let mut first = Box::pin(ask_owner(world.db(), id, first, stuck()));
        while sent.load(Ordering::SeqCst) == 0 {
            let early = timeout(Duration::from_millis(50), &mut first).await;
            assert!(early.is_err(), "{:?}", early);
        }

        // Through the route, whose own notification would go to the broker
        let other = world.new_member().await;
        let answer = timeout(Duration::from_secs(30), ask(&world, &other, id))
            .await
            .expect("an answer meanwhile");
        assert_eq!(answer.0, Status::NoContent, "{:?}", answer);
        for _ in 0..5 {
            let person = world.new_member().await;
            let asked = ask_owner(world.db(), id, &person.user.id, stuck());
            timeout(Duration::from_secs(30), asked)
                .await
                .expect("an answer meanwhile")
                .expect("a stored request");
        }
        assert_eq!(asking(&world, id).await.len(), 7);
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        assert_eq!(notices(&world, id).await, 0);

        first.await.expect("a stored request");
        assert_eq!(notices(&world, id).await, 1);
        let last = world.new_member().await;
        ask_owner(world.db(), id, &last.user.id, stuck())
            .await
            .expect("a stored request");
        assert_eq!(sent.load(Ordering::SeqCst), 1);
    }

    /// Two people send five requests each at the same moment: one of each is
    /// taken, and the owner is notified once.
    ///
    /// Control, on MongoDB only: the lock not taken in `ask_owner`. Each
    /// request then reads the limits before another one has recorded its own,
    /// and several are taken. The in-memory driver never lets go in between,
    /// so there the requests run one after another and this passes without
    /// the lock too; `requests_wait_only_for_their_own_server` is what
    /// notices it there.
    #[test]
    fn requests_at_the_same_moment_count_each() {
        rt().block_on(Box::pin(requests_at_the_same_moment_count_each_case()))
    }

    async fn requests_at_the_same_moment_count_each_case() {
        declare_exchange().await;
        let world = world(Lists::First).await;
        let id = &world.server.id;
        let other = world.new_member().await;
        // The logins first, so that nothing but the requests takes time
        let mut sessions = Vec::new();
        for _ in 0..5 {
            for person in [&world.member, &other] {
                let session = person.account.create_session(world.db(), String::new());
                sessions.push(session.await.expect("`Session`"));
            }
        }

        let path = format!("/servers/{}/seat_request", id);
        let tries = sessions
            .iter()
            .map(|session| world.ask_as(session, Method::Post, &path, &Value::Null));
        let answers = futures::future::join_all(tries).await;
        for who in 0..2 {
            let theirs: Vec<_> = answers.iter().skip(who).step_by(2).collect();
            let taken = theirs.iter().filter(|answer| answer.0 == Status::NoContent);
            assert_eq!(taken.count(), 1, "{:?}", theirs);
            let refused = theirs
                .iter()
                .filter(|answer| answer.1["type"] == "InSlowmode");
            assert_eq!(refused.count(), 4, "{:?}", theirs);
        }
        assert_eq!(asking(&world, id).await.len(), 2);
        assert_eq!(notices(&world, id).await, 1);
    }

    /// An account that can't be given a seat asks for none: a bot, and staff
    /// who don't own the server. Nothing is stored, no limit is used and the
    /// owner is not notified.
    ///
    /// Controls: the bot check dropped; the staff check dropped (each is then
    /// stored).
    #[test]
    fn an_account_that_cannot_be_seated_does_not_ask() {
        rt().block_on(Box::pin(an_account_that_cannot_be_seated_case()))
    }

    async fn an_account_that_cannot_be_seated_case() {
        let world = world(Lists::First).await;
        let id = &world.server.id;
        let bot = world.new_member().await;
        let partial = PartialUser {
            bot: Some(BotInformation {
                owner: world.owner.user.id.clone(),
            }),
            ..Default::default()
        };
        world
            .db()
            .update_user(&bot.user.id, &partial, vec![])
            .await
            .expect("a bot");

        for (person, error) in [(&bot, "IsBot"), (&world.staff, "InvalidOperation")] {
            let answer = ask(&world, person, id).await;
            assert_refused(&answer, error, error);
            assert!(!counted(&world, person, id).await, "{}", error);
        }
        assert!(asking(&world, id).await.is_empty());
        assert_eq!(notices(&world, id).await, 0);
    }

    /// Someone with a seat and the owner are refused, and it costs them
    /// nothing: no request, no limit used, no notice.
    ///
    /// Control: the check of the caller's seats dropped. The driver then
    /// still refuses with the same error, so the scan of the slots there has
    /// to go too.
    #[test]
    fn someone_with_a_seat_does_not_ask() {
        rt().block_on(Box::pin(someone_with_a_seat_does_not_ask_case()))
    }

    async fn someone_with_a_seat_does_not_ask_case() {
        let world = world(Lists::First).await;
        let id = &world.server.id;
        for (person, case) in [(&world.seated, "seated"), (&world.owner, "the owner")] {
            let answer = ask(&world, person, id).await;
            assert_refused(&answer, "InvalidOperation", case);
            assert!(!counted(&world, person, id).await, "{}", case);
        }
        assert!(asking(&world, id).await.is_empty());
        assert_eq!(notices(&world, id).await, 0);
    }
}
