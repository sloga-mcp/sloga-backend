//! Deletes timed (disappearing) DM messages once they are due.
//!
//! Every tick claims the due expiry rows (`claim_due_message_expiries`) and
//! runs each one through the order pinned on `MessageExpiry`:
//!
//! 1. The claim. Its returned `claimed_at` is the fence, passed back
//!    unchanged to every fenced call.
//! 2. Fetch the message. Missing: the row is deleted only once `now` is past
//!    `expires_at + GRACE` (the send path keeps a row whose message insert
//!    failed without proving it absent), else it is left. Present but not a
//!    timed message in the row's channel with the row's `expires_at`: the
//!    row is deleted and the message left alone.
//! 3. `confirm_message_expiry_claim`.
//! 4. Files: the message's attachments and its forward snapshot's copies.
//!    A row claimed in `Releasing` (a run crashed after the release began)
//!    goes straight to marking them deleted; otherwise `begin_file_release`
//!    must answer true first. A held row (`keep_files`) hides them instead
//!    (`hide_attachments`: `deleted` and `reported`), so the upload server
//!    stops serving them like any expired file, while the file deletion
//!    task, which skips reported files, keeps the stored objects as the
//!    report's evidence. Skipping a held row's files would leave its media
//!    URL answering after the message is gone, which tells the sender their
//!    message was reported. Marking or hiding twice is harmless.
//! 5. The message's unread mentions are removed, before the message, as
//!    `history_wipes` does: a crash between the two leaves a message the
//!    next run deletes, never a mention of a message that is gone.
//! 6. `Message::delete_keeping_files`. It publishes the same
//!    `MessageDelete { id, channel }` on the channel topic as the delete
//!    route (whose `Message::delete` is the same path), so open apps drop
//!    the message. The route does nothing else for a DM: it writes no audit
//!    entry outside a server and does not move the channel's
//!    `last_message_id`, so neither does this task.
//! 7. `finish_message_expiry`.
//!
//! Any fenced call answering false means a hold or a newer claim voided
//! this one: the row is left as it is. An error is logged and the row left
//! for the stale reclaim (`MESSAGE_EXPIRY_RECLAIM_AFTER`); one bad row never
//! stops the others.
//!
//! Multi-replica safety: crond has no leader election, so the per-row
//! atomic claim is what keeps two replicas from deleting the same message.
//!
//! The task runs whatever the timed-messages kill switch says: a message
//! already sent with a timer still disappears on schedule while the switch
//! is off.

use iso8601_timestamp::{Duration, Timestamp};
use log::{error, info, warn};
use revolt_database::{Database, Message, MessageExpiry, MessageExpiryState, AMQP};
use revolt_result::{create_error, ErrorType, Result};
use tokio::time::sleep;

/// Time between two ticks
const TICK: std::time::Duration = std::time::Duration::from_secs(5);

/// Rows claimed per page
const PAGE: usize = 100;

/// Pages one tick takes at most; a backlog beyond this waits a tick
const MAX_PAGES: usize = 10;

/// How long a row whose message is missing is kept past its deadline. The
/// send path writes the row before the message and keeps it when the insert
/// failed without proving the message absent, so a young row may still get
/// its message.
pub const GRACE: Duration = Duration::minutes(10);

/// The fenced step at which a claim turned out to be void
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `confirm_message_expiry_claim` answered false; nothing was changed
    Confirm,
    /// `begin_file_release` answered false; nothing was changed
    FileRelease,
    /// `finish_message_expiry` answered false after the message was
    /// deleted; the row is left, and a later run finds the message gone
    Finish,
}

/// What happened to the message's files
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Files {
    /// Marked deleted
    Released,
    /// Hidden but kept for a report (`keep_files`): `deleted` and
    /// `reported` both set
    Hidden,
}

/// What one run did with one claimed row
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The message is deleted, its delete event published, the row finished
    Expired { files: Files },
    /// The message is missing and the row is still inside `GRACE`: left
    MissingKept,
    /// The message is missing and the row is past `GRACE`: row deleted
    MissingDropped,
    /// The id names a message that is not this row's timed message: row
    /// deleted, message left alone
    Mismatch,
    /// A fenced call answered false: stopped, row left
    ClaimLost(Step),
}

/// Expire due timed messages every tick, for as long as crond runs
pub async fn task(db: Database, _: AMQP) -> Result<()> {
    loop {
        let outcomes = run_once(&db, Timestamp::now_utc()).await;

        let expired = outcomes
            .iter()
            .filter(|(_, outcome)| matches!(outcome, Ok(Outcome::Expired { .. })))
            .count();
        if expired > 0 {
            info!("expired {expired} timed message(s)");
        }

        sleep(TICK).await
    }
}

/// One tick at `now`: claim due rows a page at a time (another page only
/// when a full one came back, up to `MAX_PAGES`) and run each. Returns
/// every row's id and outcome, in claim order.
pub async fn run_once(db: &Database, now: Timestamp) -> Vec<(String, Result<Outcome>)> {
    run_pages(db, now, PAGE, MAX_PAGES).await
}

/// `run_once` with the page size and the page cap given
pub async fn run_pages(
    db: &Database,
    now: Timestamp,
    page: usize,
    max_pages: usize,
) -> Vec<(String, Result<Outcome>)> {
    let mut outcomes = Vec::new();

    for _ in 0..max_pages {
        let rows = match db.claim_due_message_expiries(now, page).await {
            Ok(rows) => rows,
            Err(error) => {
                error!(
                    "MESSAGE_EXPIRY_CLAIM_FAILED: {:?} at {}",
                    error.error_type, error.location
                );
                break;
            }
        };
        let full = rows.len() >= page;

        for row in rows {
            let outcome = expire_one(db, &row, now).await;

            match &outcome {
                Ok(Outcome::Mismatch) => warn!(
                    "MESSAGE_EXPIRY_MISMATCH id={}: not the row's timed message; row dropped, \
                     message kept",
                    row.id
                ),
                Ok(Outcome::ClaimLost(step)) => {
                    info!(
                        "message expiry {} stopped at {step:?}: claim voided",
                        row.id
                    )
                }
                Ok(_) => {}
                // The type and location only: a decode error may quote the
                // stored message
                Err(error) => error!(
                    "MESSAGE_EXPIRY_FAILED id={}, left for the reclaim: {:?} at {}",
                    row.id, error.error_type, error.location
                ),
            }

            outcomes.push((row.id, outcome));
        }

        if !full {
            break;
        }
    }

    outcomes
}

/// Run one claimed row at `now` (steps 2 to 7)
pub async fn expire_one(db: &Database, row: &MessageExpiry, now: Timestamp) -> Result<Outcome> {
    // A claim always returns its fence; without one nothing can be fenced
    let Some(fence) = row.claimed_at else {
        return Err(create_error!(InternalError));
    };

    let message = match db.fetch_message(&row.id).await {
        Ok(message) => message,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            // Checked, so a corrupt deadline cannot panic the tick; one
            // past the end of time is never past its grace
            let past_grace = row
                .expires_at
                .checked_add(GRACE)
                .is_some_and(|edge| now > edge);
            if past_grace {
                db.delete_message_expiry(&row.id).await?;
                return Ok(Outcome::MissingDropped);
            }
            return Ok(Outcome::MissingKept);
        }
        Err(error) => return Err(error),
    };

    if !is_timed_message_of(&message, row) {
        db.delete_message_expiry(&row.id).await?;
        return Ok(Outcome::Mismatch);
    }

    if !db.confirm_message_expiry_claim(&row.id, fence).await? {
        return Ok(Outcome::ClaimLost(Step::Confirm));
    }

    delete_under_claim(db, row, fence, message).await
}

/// Whether `message` is the timed message `row` was written for: timed, in
/// the row's channel, with the row's deadline
fn is_timed_message_of(message: &Message, row: &MessageExpiry) -> bool {
    message.channel == row.channel
        && message
            .ephemeral
            .as_ref()
            .is_some_and(|ephemeral| ephemeral.expires_at == row.expires_at)
}

/// Steps 4 to 7, for a row whose claim under `fence` was just confirmed
pub async fn delete_under_claim(
    db: &Database,
    row: &MessageExpiry,
    fence: Timestamp,
    message: Message,
) -> Result<Outcome> {
    let files = if row.state == MessageExpiryState::Releasing {
        Files::Released
    } else if row.keep_files {
        Files::Hidden
    } else if db.begin_file_release(&row.id, fence).await? {
        Files::Released
    } else {
        return Ok(Outcome::ClaimLost(Step::FileRelease));
    };

    let ids = attachment_ids(&message);
    if !ids.is_empty() {
        match files {
            Files::Released => db.mark_attachments_as_deleted(&ids).await?,
            Files::Hidden => db.hide_attachments(&ids).await?,
        }
    }

    db.remove_mentions_of_messages(&message.channel, std::slice::from_ref(&message.id))
        .await?;

    // Publishes `MessageDelete` on the channel topic
    message.delete_keeping_files(db).await?;

    if !db.finish_message_expiry(&row.id, fence).await? {
        return Ok(Outcome::ClaimLost(Step::Finish));
    }

    Ok(Outcome::Expired { files })
}

/// Ids of the files the message holds, its own and its forward snapshot's
/// copies (the ids `Message::delete` marks)
fn attachment_ids(message: &Message) -> Vec<String> {
    let own = message.attachments.iter().flatten();
    let forwarded = message
        .forwarded
        .iter()
        .flat_map(|snapshot| snapshot.attachments.iter());
    own.chain(forwarded).map(|file| file.id.clone()).collect()
}

#[cfg(test)]
mod tests {
    //! Database tests run on the driver `TEST_DB` names, REFERENCE and
    //! MONGODB (never without it: `DatabaseInfo::Test` panics rather than
    //! reach the configured database). Published events are read off Redis
    //! on the channel's topic, up to a sentinel published after the tick.

    use futures::StreamExt;
    use revolt_database::{
        events::client::EventV1, test_teardown::TestDatabaseGuard, Channel, DatabaseInfo, File,
        ForwardedSnapshot, MessageEphemeral, Metadata, MESSAGE_EXPIRY_RECLAIM_AFTER,
    };

    use super::*;

    const USER: &str = "01EXPTASKUSER0000000000000";
    const PEER: &str = "01EXPTASKPEER0000000000000";

    /// Not a message id, so it never stands for a real delete
    const SENTINEL: &str = "message-expiry-test-sentinel";

    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    /// A fixed instant in whole milliseconds, as both drivers store it
    fn t0() -> Timestamp {
        Timestamp::parse("2026-12-02T12:00:00.000Z").unwrap()
    }

    /// A fresh id; channel ids from here are also this test's Redis topics
    fn new_id() -> String {
        ulid::Ulid::new().to_string()
    }

    /// A stored DM channel between `USER` and `PEER`. Both drivers drop an
    /// unread mention whose channel does not exist, so every fixture
    /// message gets one, its own: the Reference driver's
    /// `add_mention_to_unread` replaces a row's mentions where MongoDB
    /// appends, and one message per channel keeps the tests off that
    /// difference.
    async fn dm(db: &Database) -> String {
        let id = new_id();
        db.insert_channel(&Channel::DirectMessage {
            id: id.clone(),
            active: true,
            recipients: vec![USER.to_string(), PEER.to_string()],
            last_message_id: None,
        })
        .await
        .unwrap();
        id
    }

    fn file(file_id: &str) -> File {
        File {
            id: file_id.to_string(),
            tag: "attachments".to_string(),
            filename: "photo.png".to_string(),
            hash: None,
            uploaded_at: None,
            uploader_id: None,
            used_for: None,
            deleted: None,
            reported: None,
            metadata: Metadata::File,
            content_type: "image/png".to_string(),
            size: 1,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        }
    }

    fn expiry(id: &str, channel: &str, expires_at: Timestamp) -> MessageExpiry {
        MessageExpiry {
            id: id.to_string(),
            channel: channel.to_string(),
            expires_at,
            state: MessageExpiryState::Pending,
            claimed_at: None,
            keep_files: false,
        }
    }

    /// Store a message straight through the driver
    async fn seed(db: &Database, message: Message) {
        match db {
            Database::Reference(reference) => {
                reference
                    .messages
                    .lock()
                    .await
                    .insert(message.id.clone(), message);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Message>("messages")
                    .insert_one(&message)
                    .await
                    .expect("message");
            }
        }
    }

    /// A timed DM message, its expiry row, one attachment of its own, one
    /// forward-snapshot copy, and one unread mention of it
    struct Timed {
        channel: String,
        id: String,
        own_file: String,
        forwarded_file: String,
    }

    /// A message in the stored DM `channel` with `ephemeral` as given,
    /// carrying two files and mentioned once; plus an expiry row for
    /// `row_channel` / `row_expires_at`
    async fn timed_with(
        db: &Database,
        channel: &str,
        ephemeral: Option<Timestamp>,
        row_channel: &str,
        row_expires_at: Timestamp,
    ) -> Timed {
        let id = new_id();
        let own_file = format!("{id}-OWN");
        let forwarded_file = format!("{id}-FWD");
        for file_id in [&own_file, &forwarded_file] {
            db.insert_attachment(&file(file_id)).await.unwrap();
        }

        seed(
            db,
            Message {
                id: id.clone(),
                channel: channel.to_string(),
                author: USER.to_string(),
                content: Some("gone soon".to_string()),
                attachments: Some(vec![file(&own_file)]),
                forwarded: Some(ForwardedSnapshot {
                    message_id: "01EXPTASKORIGINAL000000000".to_string(),
                    channel_id: "01EXPTASKORIGINALCHANNE000".to_string(),
                    server_id: None,
                    author_id: None,
                    content: None,
                    attachments: vec![file(&forwarded_file)],
                    original_sent_at: 0,
                }),
                ephemeral: ephemeral.map(|expires_at| MessageEphemeral { expires_at }),
                ..Default::default()
            },
        )
        .await;

        db.insert_message_expiry(&expiry(&id, row_channel, row_expires_at))
            .await
            .unwrap();
        db.add_mention_to_unread(channel, USER, std::slice::from_ref(&id))
            .await
            .unwrap();

        Timed {
            channel: channel.to_string(),
            id,
            own_file,
            forwarded_file,
        }
    }

    /// A timed message in a fresh DM whose row matches it
    async fn timed(db: &Database, expires_at: Timestamp) -> Timed {
        let channel = dm(db).await;
        timed_with(db, &channel, Some(expires_at), &channel, expires_at).await
    }

    async fn exists(db: &Database, id: &str) -> bool {
        match db.fetch_message(id).await {
            Ok(_) => true,
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => false,
            Err(error) => panic!("fetch_message: {error:?}"),
        }
    }

    async fn row(db: &Database, id: &str) -> Option<MessageExpiry> {
        match db.fetch_message_expiry(id).await {
            Ok(row) => Some(row),
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => None,
            Err(error) => panic!("fetch_message_expiry: {error:?}"),
        }
    }

    /// Whether each of the message's two files is marked deleted
    async fn marked(db: &Database, timed: &Timed) -> [bool; 2] {
        let mut marked = [false; 2];
        for (slot, file_id) in [&timed.own_file, &timed.forwarded_file]
            .into_iter()
            .enumerate()
        {
            marked[slot] = db
                .fetch_attachment("attachments", file_id)
                .await
                .unwrap()
                .deleted
                == Some(true);
        }
        marked
    }

    /// Whether each of the message's two files is marked reported
    async fn reported(db: &Database, timed: &Timed) -> [bool; 2] {
        let mut reported = [false; 2];
        for (slot, file_id) in [&timed.own_file, &timed.forwarded_file]
            .into_iter()
            .enumerate()
        {
            reported[slot] = db
                .fetch_attachment("attachments", file_id)
                .await
                .unwrap()
                .reported
                == Some(true);
        }
        reported
    }

    /// Whether each of the message's two files is one the file deletion
    /// task would delete (`fetch_deleted_attachments`)
    async fn deletable(db: &Database, timed: &Timed) -> [bool; 2] {
        let due: Vec<String> = db
            .fetch_deleted_attachments()
            .await
            .unwrap()
            .into_iter()
            .map(|file| file.id)
            .collect();
        [
            due.contains(&timed.own_file),
            due.contains(&timed.forwarded_file),
        ]
    }

    /// A held expiry's files: hidden from the upload server (`deleted`,
    /// the first thing autumn's `fetch_file` and `fetch_preview` refuse
    /// on), kept as evidence (`reported`), and so never handed to the
    /// file deletion task. autumn's predicate is inline in its handlers,
    /// not a function crond can call, so `deleted` stands for it here.
    async fn assert_hidden_as_evidence(db: &Database, timed: &Timed) {
        assert_eq!(marked(db, timed).await, [true, true], "deleted: not served");
        assert_eq!(
            reported(db, timed).await,
            [true, true],
            "reported: evidence"
        );
        assert_eq!(
            deletable(db, timed).await,
            [false, false],
            "the file deletion task must keep held evidence"
        );
    }

    async fn mentions(db: &Database, channel: &str) -> Vec<String> {
        db.fetch_unread(USER, channel)
            .await
            .unwrap()
            .and_then(|unread| unread.mentions)
            .unwrap_or_default()
    }

    /// The outcomes of a tick, the errors unwrapped
    fn outcomes(ran: Vec<(String, Result<Outcome>)>) -> Vec<(String, Outcome)> {
        ran.into_iter()
            .map(|(id, outcome)| {
                let outcome = outcome.unwrap_or_else(|error| panic!("{id}: {error:?}"));
                (id, outcome)
            })
            .collect()
    }

    /// Run one tick at `now` while subscribed to the topics of `channels`;
    /// return the outcomes and the `(channel, id)` of every `MessageDelete`
    /// published on them, in order. The event's topic must be the channel
    /// it names.
    async fn tick_and_read_deletes(
        db: &Database,
        now: Timestamp,
        channels: &[&str],
    ) -> (Vec<(String, Outcome)>, Vec<(String, String)>) {
        // Sets REDIS_URI for redis-kiss when the environment has none
        revolt_config::config().await;
        let mut pubsub = redis_kiss::open_pubsub_connection()
            .await
            .expect("a Redis pubsub connection");
        for channel in channels {
            pubsub.subscribe(*channel).await.expect("subscribe");
        }

        let ran = outcomes(run_once(db, now).await);

        let last = channels.last().expect("a channel").to_string();
        EventV1::MessageDelete {
            id: SENTINEL.to_string(),
            channel: last.clone(),
        }
        .p(last)
        .await;

        let mut deleted = Vec::new();
        let mut messages = pubsub.on_message();
        loop {
            let message = tokio::time::timeout(std::time::Duration::from_secs(30), messages.next())
                .await
                .expect("the sentinel did not arrive")
                .expect("the subscription ended");
            let topic = message.get_channel_name().to_string();
            if let Ok(EventV1::MessageDelete { id, channel }) =
                redis_kiss::decode_payload::<EventV1>(&message)
            {
                assert_eq!(topic, channel, "published on the channel it names");
                if id == SENTINEL {
                    break;
                }
                deleted.push((channel, id));
            }
        }

        (ran, deleted)
    }

    /// 1. A due timed message: the message is gone, both its own file and
    /// its forwarded copy are marked deleted, its mention is removed, the
    /// row is finished, and `MessageDelete` is published on its channel.
    #[tokio::test]
    async fn a_due_timed_message_is_deleted_with_its_files_and_announced() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;
        assert_eq!(mentions(&db, &timed.channel).await, vec![timed.id.clone()]);

        let (ran, deleted) = tick_and_read_deletes(&db, t0(), &[&timed.channel]).await;

        assert_eq!(
            ran,
            vec![(
                timed.id.clone(),
                Outcome::Expired {
                    files: Files::Released
                }
            )]
        );
        assert!(!exists(&db, &timed.id).await, "the message is gone");
        assert_eq!(marked(&db, &timed).await, [true, true]);
        assert_eq!(reported(&db, &timed).await, [false, false]);
        assert_eq!(
            deletable(&db, &timed).await,
            [true, true],
            "an unheld expiry's files go to the file deletion task"
        );
        assert!(mentions(&db, &timed.channel).await.is_empty());
        assert_eq!(row(&db, &timed.id).await, None, "the row is finished");
        assert_eq!(
            deleted,
            vec![(timed.channel.clone(), timed.id.clone())],
            "MessageDelete published"
        );
    }

    /// 2. A held row (`keep_files`): the message is still deleted on
    /// schedule and the row finished. Its files are hidden like any expired
    /// file (`deleted`, so a media URL probe cannot tell a reported message
    /// from another) but kept as evidence (`reported`), so the file
    /// deletion task never takes them.
    ///
    /// Controls: the held branch skips the files (the old code); the files
    /// are marked deleted whatever the hold says.
    #[tokio::test]
    async fn a_held_row_deletes_the_message_and_keeps_its_files() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;
        assert!(db.hold_message_expiry(&timed.id).await.unwrap());

        let ran = outcomes(run_once(&db, t0()).await);

        assert_eq!(
            ran,
            vec![(
                timed.id.clone(),
                Outcome::Expired {
                    files: Files::Hidden
                }
            )]
        );
        assert!(!exists(&db, &timed.id).await, "the message is gone");
        assert_hidden_as_evidence(&db, &timed).await;
        assert!(mentions(&db, &timed.channel).await.is_empty());
        assert_eq!(row(&db, &timed.id).await, None, "the row is finished");
    }

    /// 3. A row whose message is missing is kept while inside `GRACE` of
    /// its deadline (exactly at the edge too) and deleted once past it.
    #[tokio::test]
    async fn a_missing_message_keeps_its_row_inside_grace_and_drops_it_after() {
        let (db, _guard) = test_db().await;
        assert_eq!(GRACE, Duration::minutes(10));
        let channel = new_id();
        let young = new_id();
        let edge = new_id();
        db.insert_message_expiry(&expiry(&young, &channel, t0() - Duration::seconds(1)))
            .await
            .unwrap();
        db.insert_message_expiry(&expiry(&edge, &channel, t0() - GRACE))
            .await
            .unwrap();

        let mut ran = outcomes(run_once(&db, t0()).await);
        ran.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want = vec![
            (young.clone(), Outcome::MissingKept),
            (edge.clone(), Outcome::MissingKept),
        ];
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(ran, want);
        assert!(row(&db, &young).await.is_some());
        assert!(row(&db, &edge).await.is_some());

        // The claims went stale; the retry is past both rows' grace
        let later = t0() + MESSAGE_EXPIRY_RECLAIM_AFTER + Duration::seconds(1);
        let mut ran = outcomes(run_once(&db, later).await);
        ran.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want = vec![
            (young.clone(), Outcome::MissingDropped),
            (edge.clone(), Outcome::MissingDropped),
        ];
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(ran, want);
        assert_eq!(row(&db, &young).await, None);
        assert_eq!(row(&db, &edge).await, None);
    }

    /// 4. A row naming a message that is not its timed message (untimed, in
    /// another channel, or timed for another deadline): the row is deleted
    /// and the message left whole, files, mention and all, with no
    /// `MessageDelete`.
    ///
    /// Control: the mismatch check always passes.
    #[tokio::test]
    async fn a_row_that_does_not_match_its_message_is_dropped_and_the_message_kept() {
        let (db, _guard) = test_db().await;
        let deadline = t0() - Duration::seconds(1);

        let untimed_in = dm(&db).await;
        let untimed = timed_with(&db, &untimed_in, None, &untimed_in, deadline).await;
        // The row names a channel the message is not in
        let (moved_in, row_says) = (dm(&db).await, dm(&db).await);
        let moved = timed_with(&db, &moved_in, Some(deadline), &row_says, deadline).await;
        let other_in = dm(&db).await;
        let other_deadline = timed_with(
            &db,
            &other_in,
            Some(deadline + Duration::hours(1)),
            &other_in,
            deadline,
        )
        .await;

        let (mut ran, deleted) =
            tick_and_read_deletes(&db, t0(), &[&untimed_in, &moved_in, &row_says, &other_in]).await;

        ran.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want = vec![
            (untimed.id.clone(), Outcome::Mismatch),
            (moved.id.clone(), Outcome::Mismatch),
            (other_deadline.id.clone(), Outcome::Mismatch),
        ];
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(ran, want);
        assert!(deleted.is_empty(), "no MessageDelete: {deleted:?}");

        for kept in [&untimed, &moved, &other_deadline] {
            assert!(exists(&db, &kept.id).await, "{} kept", kept.id);
            assert_eq!(marked(&db, kept).await, [false, false], "{}", kept.id);
            assert!(
                mentions(&db, &kept.channel).await.contains(&kept.id),
                "{} keeps its mention",
                kept.id
            );
            assert_eq!(row(&db, &kept.id).await, None, "{} row dropped", kept.id);
        }
    }

    /// 5a. A held row was claimed, the claim went stale and another replica
    /// re-claimed it: the old run's confirm answers false and it stops with
    /// the message and its mention intact. A held row reaches no
    /// `begin_file_release`, so the confirm is the only fence before the
    /// delete.
    ///
    /// Control: the confirm's answer ignored.
    #[tokio::test]
    async fn a_reclaim_stops_the_old_run_before_it_deletes_anything() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;
        assert!(db.hold_message_expiry(&timed.id).await.unwrap());

        let old = db.claim_due_message_expiries(t0(), 10).await.unwrap();
        assert_eq!(old.len(), 1);
        assert!(old[0].keep_files);
        let later = t0() + MESSAGE_EXPIRY_RECLAIM_AFTER;
        let new = db.claim_due_message_expiries(later, 10).await.unwrap();
        assert_eq!(new.len(), 1, "another replica took the stale claim");

        assert_eq!(
            expire_one(&db, &old[0], later).await.unwrap(),
            Outcome::ClaimLost(Step::Confirm)
        );
        assert!(exists(&db, &timed.id).await, "the message is intact");
        assert_eq!(mentions(&db, &timed.channel).await, vec![timed.id.clone()]);
        assert_eq!(marked(&db, &timed).await, [false, false]);
        assert_eq!(
            row(&db, &timed.id).await.and_then(|row| row.claimed_at),
            new[0].claimed_at,
            "the new claim stands"
        );
    }

    /// 5b. A hold landing after the confirm and before the file step:
    /// `begin_file_release` answers false and the run stops with the
    /// message, both files and the mention intact; the row is held and
    /// pending. Driven through `delete_under_claim`, the steps after the
    /// confirm that `expire_one` runs.
    ///
    /// Control: `begin_file_release`'s answer ignored.
    #[tokio::test]
    async fn a_hold_before_the_file_step_stops_the_run_with_everything_intact() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;

        let claimed = db.claim_due_message_expiries(t0(), 10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        let fence = claimed[0].claimed_at.expect("a fence");
        let message = db.fetch_message(&timed.id).await.unwrap();
        assert!(db
            .confirm_message_expiry_claim(&timed.id, fence)
            .await
            .unwrap());

        assert!(db.hold_message_expiry(&timed.id).await.unwrap());
        assert_eq!(
            delete_under_claim(&db, &claimed[0], fence, message)
                .await
                .unwrap(),
            Outcome::ClaimLost(Step::FileRelease)
        );

        assert!(exists(&db, &timed.id).await, "the message is intact");
        assert_eq!(marked(&db, &timed).await, [false, false], "files intact");
        assert_eq!(reported(&db, &timed).await, [false, false], "files intact");
        assert_eq!(mentions(&db, &timed.channel).await, vec![timed.id.clone()]);
        let stored = row(&db, &timed.id).await.expect("the row");
        assert_eq!(stored.state, MessageExpiryState::Pending);
        assert!(stored.keep_files);
    }

    /// 5c. A hold after the claim, before the run: the run stops at the
    /// confirm with everything intact, and the next tick re-claims the row
    /// with `keep_files`, deletes the message and hides its files as
    /// evidence (`deleted` and `reported`, out of the deletion task's reach).
    #[tokio::test]
    async fn a_hold_after_the_claim_stops_the_run_and_the_next_tick_keeps_the_files() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;

        let claimed = db.claim_due_message_expiries(t0(), 10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert!(db.hold_message_expiry(&timed.id).await.unwrap());

        assert_eq!(
            expire_one(&db, &claimed[0], t0()).await.unwrap(),
            Outcome::ClaimLost(Step::Confirm)
        );
        assert!(exists(&db, &timed.id).await);
        assert_eq!(marked(&db, &timed).await, [false, false]);
        assert_eq!(mentions(&db, &timed.channel).await, vec![timed.id.clone()]);

        let ran = outcomes(run_once(&db, t0() + Duration::seconds(5)).await);
        assert_eq!(
            ran,
            vec![(
                timed.id.clone(),
                Outcome::Expired {
                    files: Files::Hidden
                }
            )]
        );
        assert!(!exists(&db, &timed.id).await);
        assert_hidden_as_evidence(&db, &timed).await;
        assert_eq!(row(&db, &timed.id).await, None);
    }

    /// 6. A run crashed after `begin_file_release`: the stale `Releasing`
    /// row is re-claimed, still `Releasing`, and the retry marks the files,
    /// deletes the message and finishes the row.
    #[tokio::test]
    async fn a_reclaimed_releasing_row_marks_the_files_and_deletes_the_message() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;

        let crashed = db.claim_due_message_expiries(t0(), 10).await.unwrap();
        let fence = crashed[0].claimed_at.expect("a fence");
        assert!(db.begin_file_release(&timed.id, fence).await.unwrap());

        let later = t0() + MESSAGE_EXPIRY_RECLAIM_AFTER;
        let (ran, deleted) = tick_and_read_deletes(&db, later, &[&timed.channel]).await;

        assert_eq!(
            ran,
            vec![(
                timed.id.clone(),
                Outcome::Expired {
                    files: Files::Released
                }
            )]
        );
        assert!(!exists(&db, &timed.id).await);
        assert_eq!(marked(&db, &timed).await, [true, true]);
        assert!(mentions(&db, &timed.channel).await.is_empty());
        assert_eq!(row(&db, &timed.id).await, None);
        assert_eq!(deleted, vec![(timed.channel.clone(), timed.id.clone())]);
    }

    /// 7. A row not yet due is not claimed: the tick does nothing.
    #[tokio::test]
    async fn a_row_not_yet_due_is_left_alone() {
        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() + Duration::milliseconds(1)).await;

        assert!(run_once(&db, t0()).await.is_empty());

        assert!(exists(&db, &timed.id).await);
        assert_eq!(marked(&db, &timed).await, [false, false]);
        assert_eq!(mentions(&db, &timed.channel).await, vec![timed.id.clone()]);
        let stored = row(&db, &timed.id).await.expect("the row");
        assert_eq!(stored.state, MessageExpiryState::Pending);
        assert_eq!(stored.claimed_at, None);
    }

    /// A full page is followed by another in the same tick, up to the page
    /// cap; what is left waits for the next tick
    #[tokio::test]
    async fn a_full_page_is_followed_by_another_up_to_the_cap() {
        let (db, _guard) = test_db().await;
        let mut all = Vec::new();
        for _ in 0..5 {
            all.push(timed(&db, t0() - Duration::seconds(1)).await.id);
        }

        let first = outcomes(run_pages(&db, t0(), 2, 2).await);
        assert_eq!(first.len(), 4, "two full pages");
        let second = outcomes(run_pages(&db, t0(), 2, 2).await);
        assert_eq!(second.len(), 1, "the rest, a short page");

        for id in &all {
            assert!(!exists(&db, id).await, "{id}");
            assert_eq!(row(&db, id).await, None, "{id}");
        }
    }

    /// The shipped part of this file
    fn shipped() -> &'static str {
        const SOURCE: &str = include_str!("message_expiries.rs");
        &SOURCE[..SOURCE.find("#[cfg(test)]").expect("the tests")]
    }

    /// 8. The kill switch does not stop expiries of messages already sent.
    /// The test config ships the switch on and the config is read once per
    /// process, so this test cannot turn it off; it pins instead that the
    /// task never reads the config at all, and runs an expiry under
    /// whatever the switch says (a run with
    /// `REVOLT__FEATURES__EPHEMERAL_DM=false` shows the off case).
    ///
    /// Control: the tick gated on the switch.
    #[tokio::test]
    async fn expiries_run_whatever_the_kill_switch_says() {
        let switch = format!("{}_{}", "ephemeral", "dm");
        assert!(
            !shipped().contains(&switch),
            "the expiry task must not read the timed-messages kill switch"
        );
        assert!(
            !shipped().contains("config()"),
            "the expiry task reads no config"
        );

        let on = revolt_config::config().await.features.ephemeral_dm;
        eprintln!("NOTE: kill switch is {}", if on { "on" } else { "off" });

        let (db, _guard) = test_db().await;
        let timed = timed(&db, t0() - Duration::seconds(1)).await;
        let ran = outcomes(run_once(&db, t0()).await);
        assert_eq!(
            ran,
            vec![(
                timed.id.clone(),
                Outcome::Expired {
                    files: Files::Released
                }
            )]
        );
        assert!(!exists(&db, &timed.id).await);
    }

    const MAIN: &str = include_str!("../main.rs");

    /// A merge that drops the registration leaves the task dark with every
    /// other test green
    #[test]
    fn the_task_is_registered_inside_join() {
        let start = MAIN.find("join!(").expect("main.rs has a join!(");
        let end = start + MAIN[start..].find(");").expect("join!( is closed");
        let registration = "cron_task_wrapper(message_expiries::task, db.clone(), amqp.clone()),";

        assert_eq!(
            MAIN[start..end]
                .lines()
                .filter(|line| line.trim() == registration)
                .count(),
            1,
            "main.rs must register the message expiry task exactly once inside join!("
        );
        assert_eq!(MAIN.matches("message_expiries::task").count(), 1);
    }
}
