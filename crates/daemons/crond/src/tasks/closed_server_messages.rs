//! Deletes the messages of Protected servers that are over: closed by staff,
//! or expired.
//!
//! OFF unless `features.protected_channels.delete_closed_server_messages` is
//! set, because what it does can't be undone. While it is off nothing is
//! written: each server that would lose its messages is logged once, with how
//! many there are. If some could not be counted, one line says how many, and
//! they are tried again.
//!
//! While it is on, every ten minutes:
//!
//! 1. A server seen here for the first time gets a date, one day from now,
//!    and somebody is told. Until then a legal hold stops the rest.
//! 2. One whose date has passed loses the messages of its channels, with
//!    their files, polls and sheets, and then the Text groups with their
//!    commits, history links and join intents. That goes piece by piece, at
//!    most `RUN_LIMIT` rows a run over all servers; the next run goes on.
//! 3. Once nothing is left that is noted, and its members' apps are told.
//!
//! The server, its channels, members, seats and seat lists stay, and so do
//! its calls' groups. The files of its channels are deleted elsewhere, as for
//! every channel that ended.
//!
//! What may be deleted is not decided here: `delete_ended_server_messages`
//! and `delete_ended_server_group` ask again for every piece, in the
//! transaction that deletes it, whether the server is a Protected one, over
//! and due, whether it is under a legal hold and whether the channel is its
//! own. A server under a hold, one that is refused and one that fails cost
//! nothing of the limit, and the others go on. So do the other channels of a
//! server when one of them is refused or fails.
//!
//! Logs and reports hold ids and counts, never content.
//!
//! Multi-replica safety: crond has no leader election, so every replica runs
//! this. Each piece is a transaction, and the date and the end are each
//! written once, so two replicas only share the work.

use std::{collections::HashSet, fmt, time::Duration};

use iso8601_timestamp::Timestamp;
use log::{debug, error, info, warn};
use revolt_database::{events::client::EventV1, Database, EndedServer, EndedServerPiece, AMQP};
use revolt_result::{create_error, Error, Result};
use tokio::time::sleep;

/// Time between two runs
const TICK: Duration = Duration::from_secs(10 * 60);

/// How long the messages stay after the server is first seen here
const DELAY: iso8601_timestamp::Duration = iso8601_timestamp::Duration::days(1);

/// Most rows deleted in one transaction
const PIECE: u32 = 200;

/// Most rows deleted in one run, over all servers
const RUN_LIMIT: u32 = 5_000;

/// Whose rows a piece deletes
#[derive(Debug, Clone, Copy)]
enum Of<'a> {
    /// The messages of a channel
    Channel(&'a str),
    /// A Text group and what belongs to it
    Group(&'a str),
}

impl Of<'_> {
    fn id(&self) -> &str {
        match self {
            Of::Channel(id) | Of::Group(id) => id,
        }
    }
}

impl fmt::Display for Of<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Of::Channel(id) => write!(f, "channel={id}"),
            Of::Group(id) => write!(f, "group={id}"),
        }
    }
}

async fn delete_piece(
    db: &Database,
    server_id: &str,
    of: Of<'_>,
    limit: u32,
    now: Timestamp,
) -> Result<EndedServerPiece> {
    match of {
        Of::Channel(id) => {
            db.delete_ended_server_messages(server_id, id, limit, now)
                .await
        }
        Of::Group(id) => {
            db.delete_ended_server_group(server_id, id, limit, now)
                .await
        }
    }
}

/// Everything a run reads and writes. Tests override single calls.
trait Backend {
    fn db(&self) -> &Database;

    fn now(&self) -> Timestamp {
        Timestamp::now_utc()
    }

    /// Raise an error report
    fn alert(&self, message: &str) {
        error!("{message}");
        revolt_config::capture_message(message, revolt_config::Level::Error);
    }

    /// Tell the server's members that its state changed
    async fn announce(&self, server_id: &str) {
        EventV1::ServerProtectionChanged {
            server_id: server_id.to_string(),
        }
        .p(server_id.to_string())
        .await;
    }

    async fn switched_on(&self) -> bool {
        revolt_config::config()
            .await
            .features
            .protected_channels
            .delete_closed_server_messages
    }

    /// Between two runs
    async fn pause(&self) {
        sleep(TICK).await;
    }

    async fn ended(&self) -> Result<Vec<EndedServer>> {
        self.db().fetch_ended_servers().await
    }

    async fn count(&self, server_id: &str) -> Result<u64> {
        self.db().count_server_messages(server_id).await
    }

    async fn piece(&self, server_id: &str, of: Of<'_>, limit: u32) -> Result<EndedServerPiece> {
        delete_piece(self.db(), server_id, of, limit, self.now()).await
    }
}

/// Production
struct Live<'a> {
    db: &'a Database,
}

impl Backend for Live<'_> {
    fn db(&self) -> &Database {
        self.db
    }
}

/// What this process said already: a server that waits is met again in every
/// run, and saying it once is enough
#[derive(Debug, Default)]
struct Said(HashSet<(&'static str, String)>);

impl Said {
    /// Whether this is the first time. It counts as said from now on
    fn first(&mut self, what: &'static str, id: &str) -> bool {
        self.0.insert((what, id.to_string()))
    }

    fn already(&self, what: &'static str, id: &str) -> bool {
        self.0.contains(&(what, id.to_string()))
    }
}

/// What one run did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Counts {
    /// With the switch off: servers whose messages were counted
    counted: u64,
    /// Servers that got their date
    scheduled: u64,
    /// Rows deleted, over all servers
    rows: u64,
    /// Servers of which nothing is left
    done: u64,
    /// Servers under a legal hold
    held: u64,
    /// Servers with something the database refused to delete
    refused: u64,
    /// Servers that failed; the next run tries again
    failed: u64,
}

/// How far a run got with one server
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// Nothing is left, which is noted now
    Done,
    /// The limit, or something came in meanwhile: the next run goes on
    Unfinished,
    Held,
    Refused,
}

/// Delete all there is `of` one channel or group, piece by piece. `None` =
/// nothing is left. `left` is what the run may still delete.
async fn clear<B: Backend>(
    backend: &B,
    server_id: &str,
    of: Of<'_>,
    left: &mut u32,
) -> Result<Option<Reached>> {
    while *left > 0 {
        match backend.piece(server_id, of, PIECE.min(*left)).await? {
            EndedServerPiece::Deleted(0) => return Ok(None),
            EndedServerPiece::Deleted(rows) => {
                *left = left.saturating_sub(u32::try_from(rows).unwrap_or(u32::MAX));
            }
            EndedServerPiece::Held => return Ok(Some(Reached::Held)),
            EndedServerPiece::Refused => return Ok(Some(Reached::Refused)),
        }
    }
    Ok(Some(Reached::Unfinished))
}

/// Go on with a server whose date has passed. A channel or group that is
/// refused or fails holds up none of the others. The first error is returned
/// once they had their turn, and nothing is noted as done then.
async fn clear_server<B: Backend>(
    backend: &B,
    server_id: &str,
    left: &mut u32,
    said: &mut Said,
) -> Result<Reached> {
    let db = backend.db();
    let mut first_error = None;
    let mut stopped = None;
    let mut refused = false;

    let channels = db.fetch_channel_ids_by_server(server_id).await?;
    let groups = db.fetch_server_text_group_ids(server_id).await;
    let groups = groups.unwrap_or_else(|error| {
        first_error = Some(error);
        vec![]
    });
    let channels = channels.iter().map(|id| Of::Channel(id));
    for of in channels.chain(groups.iter().map(|id| Of::Group(id))) {
        match clear(backend, server_id, of, left).await {
            Ok(None) => {}
            Ok(Some(Reached::Refused)) => {
                if said.first("refused part", of.id()) {
                    warn!("CLOSED_SERVER_MESSAGES_REFUSED server={server_id} {of}");
                }
                refused = true;
            }
            // A hold or the limit: the others would get no further
            Ok(Some(stop)) => {
                stopped = Some(stop);
                break;
            }
            Err(error) => {
                warn!("CLOSED_SERVER_MESSAGES_FAILED server={server_id} {of}: {error:?}");
                first_error.get_or_insert(error);
            }
        }
    }

    if let Some(error) = first_error {
        return Err(error);
    }
    if let Some(stop) = stopped {
        return Ok(stop);
    }
    if refused {
        return Ok(Reached::Refused);
    }
    // Looks for itself whether anything is left
    if db.finish_ended_server(server_id, backend.now()).await? {
        Ok(Reached::Done)
    } else {
        Ok(Reached::Unfinished)
    }
}

/// Decide when the messages of a server seen for the first time may go.
/// `false`: another replica did, or it is not over any more
async fn schedule<B: Backend>(backend: &B, server_id: &str) -> Result<bool> {
    let after = backend
        .now()
        .checked_add(DELAY)
        .ok_or_else(|| create_error!(InternalError))?;
    if !backend.db().schedule_ended_server(server_id, after).await? {
        return Ok(false);
    }
    backend.alert(&format!(
        "CLOSED_SERVER_MESSAGES_SCHEDULED server={server_id}: its messages are deleted after \
         {}. A legal hold that is set before then stops it",
        after.format()
    ));
    backend.announce(server_id).await;
    Ok(true)
}

/// A server that failed; the first of a run is reported
fn failed(counts: &mut Counts, server_id: &str, error: &Error) {
    error!("CLOSED_SERVER_MESSAGES_FAILED server={server_id}, retrying next run: {error:?}");
    if counts.failed == 0 {
        revolt_config::capture_error(error);
    }
    counts.failed += 1;
}

/// One run with the switch on, deleting at most `limit` rows. An error only
/// if the list of servers can't be read
async fn run<B: Backend>(backend: &B, limit: u32, said: &mut Said) -> Result<Counts> {
    let mut counts = Counts::default();
    let mut left = limit;

    for EndedServer { id, delete_after } in backend.ended().await? {
        let Some(delete_after) = delete_after else {
            match schedule(backend, &id).await {
                Ok(scheduled) => counts.scheduled += u64::from(scheduled),
                Err(error) => failed(&mut counts, &id, &error),
            }
            continue;
        };
        if delete_after > backend.now() || left == 0 {
            continue;
        }

        let before = left;
        let reached = clear_server(backend, &id, &mut left, said).await;
        let rows = u64::from(before - left);
        counts.rows += rows;
        if rows > 0 {
            info!("CLOSED_SERVER_MESSAGES_DELETED server={id} rows={rows}");
        }
        match reached {
            Ok(Reached::Done) => {
                info!("CLOSED_SERVER_MESSAGES_DONE server={id}");
                counts.done += 1;
                backend.announce(&id).await;
            }
            Ok(Reached::Unfinished) => {}
            Ok(Reached::Held) => {
                counts.held += 1;
                if said.first("held", &id) {
                    info!("CLOSED_SERVER_MESSAGES_HELD server={id}");
                }
            }
            Ok(Reached::Refused) => {
                counts.refused += 1;
                if said.first("refused", &id) {
                    backend.alert(&format!(
                        "CLOSED_SERVER_MESSAGES_REFUSED server={id}: some of its messages are \
                         not deleted. Its rows contradict each other, or it is being deleted"
                    ));
                }
            }
            Err(error) => failed(&mut counts, &id, &error),
        }
    }
    Ok(counts)
}

/// One run with the switch off: say once per server what would be deleted.
/// Writes nothing. The deletion is approved from these lines, so a server
/// that can't be counted is not passed over in silence: it is met again in
/// the next run, and this one says that its list is not complete. An error
/// only if the list of servers can't be read
async fn dry_run<B: Backend>(backend: &B, said: &mut Said) -> Result<Counts> {
    let mut counts = Counts::default();
    for EndedServer { id, .. } in backend.ended().await? {
        if said.already("dry run", &id) {
            continue;
        }
        match backend.count(&id).await {
            Ok(messages) => {
                info!(
                    "CLOSED_SERVER_MESSAGES_DRY_RUN server={id} messages={messages}: switched off"
                );
                said.first("dry run", &id);
                counts.counted += 1;
            }
            Err(error) => failed(&mut counts, &id, &error),
        }
    }
    if counts.failed > 0 {
        warn!(
            "CLOSED_SERVER_MESSAGES_DRY_RUN INCOMPLETE: {} servers could not be counted, \
             retrying next run",
            counts.failed
        );
    }
    Ok(counts)
}

/// One run after the other. Nothing that fails ends this: what was said
/// would be forgotten with it, and every report would come again
async fn keep_running<B: Backend>(backend: &B) -> Result<()> {
    let mut said = Said::default();

    loop {
        let result = if backend.switched_on().await {
            run(backend, RUN_LIMIT, &mut said).await
        } else {
            dry_run(backend, &mut said).await
        };
        match result {
            Ok(counts) => debug!("messages of closed servers: {counts:?}"),
            Err(error) => {
                error!(
                    "CLOSED_SERVER_MESSAGES_FAILED: the closed servers can't be listed, \
                     retrying next run: {error:?}"
                );
                revolt_config::capture_error(&error);
            }
        }
        backend.pause().await;
    }
}

/// Run every `TICK`, for as long as crond runs
pub async fn task(db: Database, _: AMQP) -> Result<()> {
    keep_running(&Live { db: &db }).await
}

#[cfg(test)]
mod tests {
    //! Run on the driver `TEST_DB` names, REFERENCE and MONGODB, never
    //! without it: `DatabaseInfo::Test` panics then.

    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
    };

    use futures::TryStreamExt;
    use iso8601_timestamp::Duration as Span;
    use revolt_database::{
        mongodb::bson::{doc, Document},
        test_teardown::TestDatabaseGuard,
        ungranted_protection, Channel, ChannelEntitlement, ChannelEntitlementSource,
        ChannelEntitlementState, DatabaseInfo, File, Message, MlsCommit, MlsGroup, MlsGroupKind,
        MlsHistoryLink, MlsJoinIntent, MlsMemberDevice, Poll, PollVote, Server, ServerLegalHold,
        ServerProtection, ServerProtectionState, SoftResReserveRow, SoftResSheet,
    };
    use serde_json::json;

    use super::*;

    const STAFF: &str = "01CSMSTAFF000000000000000A";
    const FIRST: &str = "01CSMSERVER00000000000000A";
    const SECOND: &str = "01CSMSERVER00000000000000B";
    const THIRD: &str = "01CSMSERVER00000000000000C";
    const DEVICE: &str = "00000000000000000000000000000001";
    /// What the messages say
    const SAID: &str = "a secret";

    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    /// Whole milliseconds, as Mongo stores them
    fn at(hours: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Span::milliseconds(1_790_812_800_000))
            .and_then(|base| base.checked_add(Span::hours(hours)))
            .expect("timestamp")
    }

    /// Store `row` as it is, past every check of the driver
    macro_rules! store {
        ($db:expr, $rows:ident, $row:expr, $id:expr) => {{
            let (id, row) = ($id, $row);
            match $db {
                Database::Reference(reference) => {
                    reference.$rows.lock().await.insert(id, row);
                }
                Database::MongoDb(mongo) => {
                    mongo
                        .insert_one(stringify!($rows), row)
                        .await
                        .expect(stringify!($rows));
                }
            }
        }};
    }

    /// A channel of a server, holding `messages` messages. Its id
    async fn add_channel(db: &Database, server_id: &str, name: &str, messages: usize) -> String {
        let channel_id = format!("{server_id}-{name}");
        let channel: Channel = serde_json::from_value(json!({
            "channel_type": "TextChannel",
            "_id": &channel_id,
            "server": server_id,
            "name": name,
            "protected": true,
        }))
        .expect("channel");
        store!(db, channels, channel, channel_id.clone());
        for _ in 0..messages {
            let message = Message {
                id: ulid::Ulid::new().to_string(),
                channel: channel_id.clone(),
                author: STAFF.to_string(),
                content: Some(SAID.to_string()),
                ..Default::default()
            };
            store!(db, messages, message, message.id.clone());
        }
        channel_id
    }

    /// Let `channel_id` say that it is still in use
    async fn still_live(db: &Database, server_id: &str, channel_id: &str) {
        entitle(
            db,
            server_id,
            channel_id,
            ChannelEntitlementState::Active,
            true,
        )
        .await;
    }

    /// Store an entitlement of `channel_id`, of its own or of its server
    async fn entitle(
        db: &Database,
        server_id: &str,
        channel_id: &str,
        state: ChannelEntitlementState,
        server_scope: bool,
    ) {
        let entitlement = ChannelEntitlement {
            id: format!("{channel_id}-entitlement"),
            channel_id: channel_id.to_string(),
            server_id: server_id.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            slot_cap: 10,
            device_cap: Some(4),
            state,
            granted_by: STAFF.to_string(),
            created_at: at(0),
            server_scope,
        };
        store!(
            db,
            channel_entitlements,
            entitlement,
            entitlement.id.clone()
        );
    }

    /// Store a Text group of `channel_id`
    async fn add_group(db: &Database, id: &str, channel_id: &str, open: bool) {
        let device = MlsMemberDevice {
            user_id: STAFF.to_string(),
            device_id: DEVICE.to_string(),
        };
        let group = MlsGroup {
            id: id.to_string(),
            channel_id: channel_id.to_string(),
            open,
            created_by: device.clone(),
            created_at: at(0),
            current_epoch: 0,
            members: vec![device],
            closed_at: (!open).then(|| at(0)),
            superseded_by: None,
            kind: MlsGroupKind::Text,
            generation: None,
            seat_list_ad_sha256: None,
            pending_removals: vec![],
            member_added: vec![],
            pending_device_removals: vec![],
            signer_lost: None,
            rejoin_readd: vec![],
            history_visible_at_create: None,
        };
        store!(db, mls_groups, group, group.id.clone());
    }

    /// A Protected server in `state` with one channel that holds `messages`
    /// messages and one Text group. The channel's id
    async fn server(
        db: &Database,
        id: &str,
        state: ServerProtectionState,
        messages: usize,
    ) -> String {
        let channel_id = add_channel(db, id, "text", messages).await;
        let server: Server = serde_json::from_value(json!({
            "_id": id,
            "owner": STAFF,
            "name": "server",
            "channels": [&channel_id],
            "default_permissions": 0,
            "protected_mode": true,
        }))
        .expect("server");
        db.insert_server(&server).await.expect("server");

        let row: ServerProtection = ungranted_protection(id, state, STAFF, at(0));
        store!(db, server_protections, row, id.to_string());

        add_group(db, &format!("group-of-{id}"), &channel_id, false).await;
        channel_id
    }

    /// A row from what is stored of it
    fn read<T: serde::de::DeserializeOwned>(row: serde_json::Value) -> T {
        serde_json::from_value(row).expect("a row")
    }

    /// Give a channel a message with a file, a poll with a vote and a sheet
    /// with a reserve, each on a message of its own
    async fn add_plain_messages(db: &Database, server_id: &str, channel_id: &str) {
        let message = |what: &str| Message {
            id: format!("{channel_id}-{what}"),
            channel: channel_id.to_string(),
            author: STAFF.to_string(),
            content: Some(SAID.to_string()),
            ..Default::default()
        };

        let mut with_file = message("file");
        let file: File = read(json!({
            "_id": format!("file-of-{channel_id}"),
            "tag": "attachments",
            "filename": "notes.txt",
            "metadata": { "type": "Text" },
            "content_type": "text/plain",
            "size": 5,
            "used_for": { "type": "Message", "id": &with_file.id },
        }));
        db.insert_attachment(&file).await.expect("a file");
        with_file.attachments = Some(vec![file]);

        let with_poll = message("poll");
        let poll: Poll = read(json!({
            "_id": format!("poll-of-{channel_id}"),
            "message": &with_poll.id,
            "channel": channel_id,
            "server": server_id,
            "author": STAFF,
            "question": "When?",
            "answers": [{ "id": 0, "text": "Now" }, { "id": 1, "text": "Later" }],
            "expires_at": 0,
        }));
        let vote = PollVote {
            id: format!("{}:{STAFF}", poll.id),
            poll: poll.id.clone(),
            user: STAFF.to_string(),
            channel: channel_id.to_string(),
            answer_ids: vec![1],
        };
        store!(db, polls, poll, poll.id.clone());
        store!(db, poll_votes, vote, vote.id.clone());

        let with_sheet = message("sheet");
        let sheet: SoftResSheet = read(json!({
            "_id": format!("sheet-of-{channel_id}"),
            "message": &with_sheet.id,
            "channel": channel_id,
            "server": server_id,
            "creator": STAFF,
            "title": "Raid",
            "edition": "era",
            "raids": ["molten_core"],
            "reserves_per_user": 2,
            "created_at": 0,
        }));
        let reserve: SoftResReserveRow = read(json!({
            "_id": format!("{}:{STAFF}", sheet.id),
            "sheet": &sheet.id,
            "user": STAFF,
            "channel": channel_id,
            "character_name": "Someone",
            "class": "warrior",
            "items": [1],
            "plus_ones": 0,
            "edited_at": 0,
        }));
        store!(db, softres_sheets, sheet, sheet.id.clone());
        store!(db, softres_reserves, reserve, reserve.id.clone());

        for message in [with_file, with_poll, with_sheet] {
            store!(db, messages, message, message.id.clone());
        }
    }

    /// Give a channel a Text group with a commit, a history link and a join
    /// intent, and an encrypted message of that group
    async fn add_encrypted_messages(db: &Database, channel_id: &str, open: bool) {
        let group = format!("group-of-{channel_id}");
        add_group(db, &group, channel_id, open).await;

        let commit: MlsCommit = read(json!({
            "_id": MlsCommit::composite_id(&group, 1),
            "group_id": &group,
            "epoch": 1,
            "committer": { "user_id": STAFF, "device_id": DEVICE },
            "commit": "AAAA",
            "size": 3,
            "added": [],
            "removed": [],
            "created_at": at(0),
        }));
        store!(db, mls_commits, commit, commit.id.clone());
        let link: MlsHistoryLink = read(json!({
            "_id": MlsHistoryLink::composite_id(&group, 1, STAFF),
            "group_id": &group,
            "epoch": 1,
            "prev_group_id": &group,
            "prev_epoch": 0,
            "nonce": "AAAA",
            "ciphertext": "AAAA",
            "writer_user_id": STAFF,
            "writer_device_id": DEVICE,
            "signature": "AAAA",
            "size": 3,
            "created_at": at(0),
        }));
        store!(db, mls_history_links, link, link.id.clone());
        let intent: MlsJoinIntent = read(json!({
            "_id": MlsJoinIntent::composite_id(&group, STAFF, DEVICE),
            "group_id": &group,
            "user_id": STAFF,
            "device_id": DEVICE,
            "key_package_ref": "ref",
            "signature": "AAAA",
            "created_at": at(0),
        }));
        store!(db, mls_join_intents, intent, intent.id.clone());

        let message = Message {
            id: format!("{channel_id}-encrypted"),
            channel: channel_id.to_string(),
            author: STAFF.to_string(),
            encrypted: Some(read(json!({
                "v": 1,
                "group_id": &group,
                "epoch": 1,
                "sender_device_id": DEVICE,
                "nonce": "AAAA",
                "ciphertext": "AAAA",
                "sig": "AAAA",
            }))),
            ..Default::default()
        };
        store!(db, messages, message, message.id.clone());
    }

    /// An ordinary server with `channels`: the name of each and, if it is
    /// protected, the state of the entitlement it has of its own
    async fn ordinary_server(
        db: &Database,
        id: &str,
        channels: &[(&str, Option<ChannelEntitlementState>)],
    ) {
        let mut ids = Vec::new();
        for (name, state) in channels {
            let channel_id = format!("{id}-{name}");
            let channel: Channel = read(json!({
                "channel_type": "TextChannel",
                "_id": &channel_id,
                "server": id,
                "name": name,
                "protected": state.is_some(),
            }));
            store!(db, channels, channel, channel_id.clone());
            // A protected channel keeps those from before it was protected
            add_plain_messages(db, id, &channel_id).await;
            if let Some(state) = state {
                entitle(db, id, &channel_id, state.clone(), false).await;
                let open = *state == ChannelEntitlementState::Active;
                add_encrypted_messages(db, &channel_id, open).await;
            }
            ids.push(channel_id);
        }
        let server: Server = read(json!({
            "_id": id,
            "owner": STAFF,
            "name": "ordinary",
            "channels": ids,
            "default_permissions": 0,
        }));
        assert!(!server.protected_mode);
        db.insert_server(&server).await.expect("server");
    }

    /// Every row of the database, by collection. In memory, of all those a
    /// server, its messages or its protected channels have rows in
    async fn everything(db: &Database) -> BTreeMap<String, Vec<String>> {
        let mut all = BTreeMap::new();
        match db {
            Database::Reference(reference) => {
                macro_rules! keep {
                    ($($rows:ident)+) => {$({
                        let rows = reference.$rows.lock().await;
                        let rows = rows.values().map(|row| format!("{row:?}")).collect();
                        all.insert(stringify!($rows).to_string(), rows);
                    })+};
                }
                keep!(
                    servers server_protections server_legal_holds server_slots
                    channels channel_entitlements channel_seats channel_seat_lists
                    channel_reservations protected_channel_blobs protected_channel_storage
                    protected_server_storage messages message_expiries files polls poll_votes
                    softres_sheets softres_reserves mls_groups mls_commits mls_history_links
                    mls_join_intents history_wipe_leases ratelimit_events
                );
            }
            Database::MongoDb(mongo) => {
                let names = mongo.db().list_collection_names().await;
                for name in names.expect("the collections") {
                    let rows = mongo.col::<Document>(&name).find(doc! {}).await;
                    let rows: Vec<Document> =
                        rows.expect("find").try_collect().await.expect("every row");
                    let rows = rows.iter().map(|row| row.to_string()).collect();
                    all.insert(name, rows);
                }
            }
        }
        for rows in all.values_mut() {
            let rows: &mut Vec<String> = rows;
            rows.sort();
        }
        all
    }

    /// The same rows without `txn_serial` of the MLS groups. Nothing reads
    /// it: a transaction raises it to lock the row, also one that refuses
    fn without_lock_counter(
        mut all: BTreeMap<String, Vec<String>>,
    ) -> BTreeMap<String, Vec<String>> {
        const COUNTER: &str = ", \"txn_serial\": ";
        for row in all.get_mut("mls_groups").into_iter().flatten() {
            if let Some(start) = row.find(COUNTER) {
                let value = &row[start + COUNTER.len()..];
                let digits = value.chars().take_while(char::is_ascii_digit).count();
                row.replace_range(start..start + COUNTER.len() + digits, "");
            }
        }
        all
    }

    /// How many messages and Text groups a server has
    async fn left(db: &Database, server_id: &str) -> (u64, usize) {
        let groups = db.fetch_server_text_group_ids(server_id).await;
        (
            db.count_server_messages(server_id).await.expect("count"),
            groups.expect("groups").len(),
        )
    }

    async fn row(db: &Database, server_id: &str) -> ServerProtection {
        db.fetch_server_protection(server_id)
            .await
            .expect("fetch")
            .expect("a row")
    }

    async fn hold(db: &Database, server_id: &str) {
        db.set_server_legal_hold(&ServerLegalHold {
            id: server_id.to_string(),
            set_at: at(0),
            set_by: STAFF.to_string(),
            note: None,
        })
        .await
        .expect("a hold");
    }

    /// The database as it is, at a time of the test's choice, with failures
    /// on demand and what was told kept
    struct Fake<'a> {
        db: &'a Database,
        now: Cell<Timestamp>,
        /// Servers, channels and groups whose pieces fail, and servers that
        /// can't be counted
        bad: Vec<String>,
        /// How often the servers were listed, and which time that fails
        lists: Cell<u32>,
        bad_list: Option<u32>,
        /// How many runs of `keep_running` are over
        runs: Cell<u32>,
        alerts: RefCell<Vec<String>>,
        /// Servers whose members were told
        told: RefCell<Vec<String>>,
    }

    impl<'a> Fake<'a> {
        fn new(db: &'a Database, now: Timestamp) -> Fake<'a> {
            Fake {
                db,
                now: Cell::new(now),
                bad: vec![],
                lists: Cell::new(0),
                bad_list: None,
                runs: Cell::new(0),
                alerts: Default::default(),
                told: Default::default(),
            }
        }

        fn is_bad(&self, id: &str) -> bool {
            self.bad.iter().any(|bad| bad == id)
        }

        fn told(&self) -> Vec<String> {
            self.told.take()
        }

        fn alerts(&self) -> Vec<String> {
            self.alerts.take()
        }
    }

    impl Backend for Fake<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn now(&self) -> Timestamp {
            self.now.get()
        }

        fn alert(&self, message: &str) {
            self.alerts.borrow_mut().push(message.to_string());
        }

        async fn announce(&self, server_id: &str) {
            self.told.borrow_mut().push(server_id.to_string());
        }

        async fn piece(&self, server_id: &str, of: Of<'_>, limit: u32) -> Result<EndedServerPiece> {
            if self.is_bad(server_id) || self.is_bad(of.id()) {
                return Err(create_error!(InternalError));
            }
            delete_piece(self.db, server_id, of, limit, self.now()).await
        }

        async fn switched_on(&self) -> bool {
            true
        }

        /// None, but the third one never ends
        async fn pause(&self) {
            self.runs.set(self.runs.get() + 1);
            if self.runs.get() == 3 {
                std::future::pending::<()>().await;
            }
        }

        async fn ended(&self) -> Result<Vec<EndedServer>> {
            self.lists.set(self.lists.get() + 1);
            if self.bad_list == Some(self.lists.get()) {
                return Err(create_error!(InternalError));
            }
            self.db.fetch_ended_servers().await
        }

        async fn count(&self, server_id: &str) -> Result<u64> {
            if self.is_bad(server_id) {
                return Err(create_error!(InternalError));
            }
            self.db.count_server_messages(server_id).await
        }
    }

    /// What `dry_run` found
    fn listed(counted: u64, failed: u64) -> Counts {
        Counts {
            counted,
            failed,
            ..Default::default()
        }
    }

    /// While the switch is off nothing is written, however long a server has
    /// been over, and each is counted once.
    ///
    /// Controls: `schedule` called in `dry_run`; `said` not asked
    #[tokio::test]
    async fn switched_off_it_only_counts() {
        let (db, _guard) = test_db().await;
        server(&db, FIRST, ServerProtectionState::Terminated, 3).await;
        server(&db, SECOND, ServerProtectionState::Active, 2).await;
        let before = row(&db, FIRST).await;

        let fake = Fake::new(&db, at(1_000));
        let mut said = Said::default();
        let counts = dry_run(&fake, &mut said).await.expect("a run");
        assert_eq!(counts, listed(1, 0));
        let counts = dry_run(&fake, &mut said).await.expect("a run");
        assert_eq!(counts, listed(0, 0));

        assert_eq!(row(&db, FIRST).await, before);
        assert_eq!(left(&db, FIRST).await, (3, 1));
        assert_eq!(left(&db, SECOND).await, (2, 1));
        assert_eq!(fake.alerts(), Vec::<String>::new());
        assert_eq!(fake.told(), Vec::<String>::new());
    }

    /// A server whose messages can't be counted hides none of the others,
    /// and is listed as soon as they can be.
    ///
    /// Controls: `?` on the count in `dry_run`; a server marked as said
    /// before it was counted
    #[tokio::test]
    async fn a_server_that_cannot_be_counted_is_listed_later() {
        let (db, _guard) = test_db().await;
        for id in [FIRST, SECOND, THIRD] {
            server(&db, id, ServerProtectionState::Terminated, 1).await;
        }

        // The first in line
        let mut fake = Fake::new(&db, at(1_000));
        fake.bad = vec![FIRST.to_string()];
        let mut said = Said::default();
        for counts in [listed(2, 1), listed(0, 1)] {
            assert_eq!(dry_run(&fake, &mut said).await.expect("a run"), counts);
        }
        fake.bad.clear();
        for counts in [listed(1, 0), listed(0, 0)] {
            assert_eq!(dry_run(&fake, &mut said).await.expect("a run"), counts);
        }
        assert_eq!(left(&db, FIRST).await, (1, 1));
    }

    /// A closed server gets its date, and one report and one event say so.
    /// Its messages go a day later, not before, and its members are told
    /// again. Then there is nothing more to do. A server that is not over
    /// keeps everything, and nothing that is reported quotes a message.
    ///
    /// Controls: deleting in the run that sets the date; the groups left
    /// out; the event of the end left out; a date set again in every run
    #[tokio::test]
    async fn a_closed_server_loses_its_messages_after_a_day() {
        let (db, _guard) = test_db().await;
        server(&db, FIRST, ServerProtectionState::Terminated, 3).await;
        server(&db, SECOND, ServerProtectionState::Active, 2).await;

        let fake = Fake::new(&db, at(0));
        let mut said = Said::default();
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(
            counts,
            Counts {
                scheduled: 1,
                ..Default::default()
            }
        );
        assert_eq!(row(&db, FIRST).await.messages_delete_after, Some(at(24)));
        assert_eq!(fake.told(), [FIRST]);
        let alerts = fake.alerts();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].contains(FIRST) && !alerts[0].contains(SAID));

        fake.now.set(at(23));
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(counts, Counts::default());
        assert_eq!(left(&db, FIRST).await, (3, 1));

        fake.now.set(at(24));
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(
            counts,
            Counts {
                // The messages and the group
                rows: 4,
                done: 1,
                ..Default::default()
            }
        );
        assert_eq!(left(&db, FIRST).await, (0, 0));
        assert_eq!(row(&db, FIRST).await.messages_deleted_at, Some(at(24)));
        assert_eq!(fake.told(), [FIRST]);

        fake.now.set(at(1_000));
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(counts, Counts::default());
        assert_eq!(fake.told(), Vec::<String>::new());
        assert_eq!(fake.alerts(), Vec::<String>::new());
        assert_eq!(left(&db, SECOND).await, (2, 1));
        assert_eq!(row(&db, SECOND).await.messages_delete_after, None);
    }

    /// Deleting is on while nobody can make a Protected server, and there are
    /// only ordinary servers, with ordinary channels and with protected ones
    /// of their own in every state. However late it is, no run deletes a
    /// row, writes a date or reports anything: the database is the same to
    /// the last field. When the list of closed servers is wrong and names
    /// them, every piece is refused, and all that changes is the counter by
    /// which a group row is locked. A closed Protected server that is added in the end
    /// loses its messages, so the runs do work, and no ordinary row changes.
    ///
    /// Controls: the conditions on the server and on its row left out where
    /// a piece is claimed (`ended_server_stop`, `claim_ended_server`), which
    /// empties the channels without an entitlement; the answer of
    /// `schedule_ended_server` not looked at in `schedule` (reports); the
    /// messages of a piece not filtered by channel
    #[tokio::test]
    async fn ordinary_servers_and_their_protected_channels_keep_everything() {
        use ChannelEntitlementState::{Active, Deleted, Frozen, Grace};

        let protected = revolt_config::config().await.features.protected_channels;
        assert!(
            !protected.servers,
            "this test is about the switch being off"
        );

        let (db, _guard) = test_db().await;
        ordinary_server(&db, FIRST, &[("general", None), ("more", None)]).await;
        ordinary_server(
            &db,
            SECOND,
            &[
                ("general", None),
                ("active", Some(Active)),
                ("grace", Some(Grace)),
                ("frozen", Some(Frozen)),
                ("ended", Some(Deleted)),
            ],
        )
        .await;
        let before = everything(&db).await;
        // Three plain ones in each channel, and one of each group
        assert_eq!(before["messages"].len(), 7 * 3 + 4);
        assert_eq!(before["mls_groups"].len(), 4);
        assert_eq!(before["mls_history_links"].len(), 4);

        // From the first look to more than ten years later
        let fake = Fake::new(&db, at(0));
        let mut said = Said::default();
        for hours in [0, 23, 24, 25, 1_000, 100_000] {
            fake.now.set(at(hours));
            let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
            assert_eq!(counts, Counts::default(), "{hours} hours");
            assert_eq!(everything(&db).await, before, "{hours} hours");
        }
        // As in production, with the time it is
        let live = Live { db: &db };
        let counts = run(&live, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(counts, Counts::default());
        assert_eq!(everything(&db).await, before);
        assert_eq!(fake.lists.get(), 6);
        assert_eq!(fake.alerts(), Vec::<String>::new());
        assert_eq!(fake.told(), Vec::<String>::new());
        assert!(said.0.is_empty());

        // A wrong list
        for id in [FIRST, SECOND] {
            assert!(!schedule(&fake, id).await.expect("an answer"));
            let mut limit = RUN_LIMIT;
            let reached = clear_server(&fake, id, &mut limit, &mut said).await;
            assert_eq!(reached.expect("an answer"), Reached::Refused);
            assert_eq!(limit, RUN_LIMIT);
        }
        let refused = everything(&db).await;
        assert_eq!(without_lock_counter(refused.clone()), before);
        let before = refused;
        assert_eq!(fake.alerts(), Vec::<String>::new());
        assert_eq!(fake.told(), Vec::<String>::new());

        server(&db, THIRD, ServerProtectionState::Terminated, 3).await;
        for (hours, scheduled, rows, done) in [(0, 1, 0, 0), (24, 0, 4, 1), (1_000, 0, 0, 0)] {
            fake.now.set(at(hours));
            let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
            let wanted = Counts {
                scheduled,
                rows,
                done,
                ..Default::default()
            };
            assert_eq!(counts, wanted, "{hours} hours");
        }
        assert_eq!(left(&db, THIRD).await, (0, 0));
        let after = everything(&db).await;
        for (collection, rows) in &before {
            for row in rows {
                assert!(after[collection].contains(row), "{collection}: {row}");
            }
        }
    }

    /// The limit is for the whole run. What it leaves goes in the next one,
    /// and a server under a hold, though it is the first in line, costs
    /// nothing of it.
    ///
    /// Controls: a limit for each server; a piece larger than what is left;
    /// a hold that ends the run
    #[tokio::test]
    async fn a_run_stops_at_its_limit_and_the_next_goes_on() {
        let (db, _guard) = test_db().await;
        for (hours, id) in [(1, FIRST), (2, SECOND), (3, THIRD)] {
            server(&db, id, ServerProtectionState::Terminated, 4).await;
            assert!(db
                .schedule_ended_server(id, at(hours))
                .await
                .expect("a date"));
        }
        hold(&db, FIRST).await;

        let fake = Fake::new(&db, at(24));
        let mut said = Said::default();
        let counts = run(&fake, 7, &mut said).await.expect("a run");
        assert_eq!(
            counts,
            Counts {
                rows: 7,
                done: 1,
                held: 1,
                ..Default::default()
            }
        );
        assert_eq!(left(&db, FIRST).await, (4, 1));
        assert_eq!(left(&db, SECOND).await, (0, 0));
        assert_eq!(left(&db, THIRD).await, (2, 1));
        assert_eq!(fake.told(), [SECOND]);

        // Three rows are left, and the limit is reached with the last one:
        // that nothing is left shows only in the run after it
        for (rows, done) in [(3, 0), (0, 1), (0, 0)] {
            let counts = run(&fake, 3, &mut said).await.expect("a run");
            assert_eq!((counts.rows, counts.done, counts.held), (rows, done, 1));
        }
        assert_eq!(left(&db, THIRD).await, (0, 0));
        assert_eq!(left(&db, FIRST).await, (4, 1));

        // The hold is lifted
        db.clear_server_legal_hold(FIRST).await.expect("lifted");
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!((counts.rows, counts.done, counts.held), (5, 1, 0));
        assert_eq!(left(&db, FIRST).await, (0, 0));
    }

    /// A server that fails and one whose channel is refused keep their
    /// messages and stop nobody else. The refusal is reported once, and
    /// logged once for the channel and for the group.
    ///
    /// Controls: `?` on `clear_server` in `run`; the end noted after a
    /// refusal; `said` not asked for the server, or for its channel
    #[tokio::test]
    async fn a_failure_or_a_refusal_stops_only_its_own_server() {
        let (db, _guard) = test_db().await;
        let mut channels = Vec::new();
        for id in [FIRST, SECOND, THIRD] {
            channels.push(server(&db, id, ServerProtectionState::Expired, 2).await);
            assert!(db.schedule_ended_server(id, at(1)).await.expect("a date"));
        }
        still_live(&db, SECOND, &channels[1]).await;

        let mut fake = Fake::new(&db, at(24));
        fake.bad = vec![FIRST.to_string()];
        let mut said = Said::default();
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(
            counts,
            Counts {
                rows: 3,
                done: 1,
                refused: 1,
                failed: 1,
                ..Default::default()
            }
        );
        assert_eq!(left(&db, FIRST).await, (2, 1));
        assert_eq!(left(&db, SECOND).await, (2, 1));
        assert_eq!(left(&db, THIRD).await, (0, 0));
        assert_eq!(row(&db, SECOND).await.messages_deleted_at, None);
        let alerts = fake.alerts();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].contains(SECOND) && !alerts[0].contains(SAID));
        for id in [channels[1].clone(), format!("group-of-{SECOND}")] {
            assert!(said.already("refused part", &id), "{id}");
        }

        // The next run goes on with the one that failed
        fake.bad.clear();
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!(
            (counts.rows, counts.done, counts.refused, counts.failed),
            (3, 1, 1, 0)
        );
        assert_eq!(left(&db, FIRST).await, (0, 0));
        assert_eq!(fake.alerts(), Vec::<String>::new());
    }

    /// A channel that fails holds up neither the other channel of its server
    /// nor the group. The server counts as failed and not as done, also when
    /// the limit ends the run after the failure.
    ///
    /// Controls: `?` on `clear` in `clear_server`; the first error not
    /// returned; the limit returned before the error
    #[tokio::test]
    async fn a_channel_that_fails_holds_up_no_other() {
        let (db, _guard) = test_db().await;
        server(&db, FIRST, ServerProtectionState::Expired, 3).await;
        // Comes before the other one
        let bad = add_channel(&db, FIRST, "bad", 2).await;
        assert!(db
            .schedule_ended_server(FIRST, at(1))
            .await
            .expect("a date"));

        let mut fake = Fake::new(&db, at(24));
        fake.bad = vec![bad];
        let mut said = Said::default();
        // The messages of the other channel, which are the limit; then the
        // group; then nothing
        for (limit, rows) in [(3, 3), (RUN_LIMIT, 1), (RUN_LIMIT, 0)] {
            let counts = run(&fake, limit, &mut said).await.expect("a run");
            assert_eq!(
                counts,
                Counts {
                    rows,
                    failed: 1,
                    ..Default::default()
                }
            );
        }
        assert_eq!(left(&db, FIRST).await, (2, 0));
        assert_eq!(row(&db, FIRST).await.messages_deleted_at, None);
        assert_eq!(fake.told(), Vec::<String>::new());

        fake.bad.clear();
        let counts = run(&fake, RUN_LIMIT, &mut said).await.expect("a run");
        assert_eq!((counts.rows, counts.done, counts.failed), (2, 1, 0));
        assert_eq!(left(&db, FIRST).await, (0, 0));
    }

    /// When the servers can't be listed the job waits for its next run and
    /// remembers what it reported.
    ///
    /// Controls: `?` on the run in `keep_running`; `said` made anew in every
    /// run
    #[tokio::test]
    async fn a_list_that_fails_ends_nothing() {
        let (db, _guard) = test_db().await;
        let channel_id = server(&db, FIRST, ServerProtectionState::Expired, 2).await;
        assert!(db
            .schedule_ended_server(FIRST, at(1))
            .await
            .expect("a date"));
        still_live(&db, FIRST, &channel_id).await;

        let mut fake = Fake::new(&db, at(24));
        fake.bad_list = Some(2);
        let three_runs = async {
            while fake.runs.get() < 3 {
                sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            ended = keep_running(&fake) => panic!("the job ended: {ended:?}"),
            () = three_runs => {}
        }

        assert_eq!(fake.lists.get(), 3);
        // The refusal, which the first and the third run met
        let alerts = fake.alerts();
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert!(alerts[0].contains("CLOSED_SERVER_MESSAGES_REFUSED"));
        assert_eq!(left(&db, FIRST).await, (2, 1));
    }
}
