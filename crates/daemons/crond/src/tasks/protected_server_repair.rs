//! Upkeep of Protected servers.
//!
//! Every hour, for every id `fetch_protected_server_ids` lists, a page at a
//! time: the server's seats are brought in line with the seats of its
//! channels (`repair_server_slots`), then its storage counters with its
//! files (`recount_protected_pool`). Both also run for an id whose server is
//! gone, where they delete what is left of it: a release that lands late can
//! write a counter again.
//!
//! A delete that stops half way leaves its server marked as ending. Before
//! the seats, a server that has been ending for `STALE_ENDING` is put back as
//! it was, if nothing of it was destroyed yet, and its members are told.
//!
//! A channel stored at the moment its server was deleted can be left behind
//! as well. The rows of the gone server are all that still leads to it, so
//! such channels are deleted first, and those rows stay for the next run
//! unless every one of them went. This is only done once the primary has
//! answered that the server does not exist (`server_kind`): after a read that
//! failed, its rows and channels are all left as they are. A server that
//! exists keeps every channel.
//!
//! A row can name an ordinary server by mistake. A slot of it goes; it has no
//! storage counter of its own, so nothing is counted, and only the summary of
//! the run mentions it.
//!
//! The rows are written in one transaction with what they count, so this
//! normally changes nothing. It is there for the time a release from before
//! server-wide seats and storage was running, which kept neither.
//!
//! An hour is cheap: the ids come from an index that holds the Protected
//! servers only, and from the few rows such servers have, so an ordinary
//! server is not read unless one of those rows names it. A server costs one
//! short read or two, one short transaction per person with a seat, a slot or
//! a cooldown (25 people at most have seats) and one sum over its files by
//! index, and a person whose slot is right is not written. The first run is
//! right after the start, so a deploy that brings this back repairs at once.
//!
//! Once a day every channel of those servers is looked at as well. Each has
//! to be a protected channel, or a voice channel without a text chat whose
//! calls are Encrypted-only and take no guests; nothing else can be stored
//! there, so this finds nothing unless a database was edited by hand or an
//! old program ran. A text or voice channel that is neither is turned into
//! the second kind (`stamp_no_text`), and somebody is told. A forum or a
//! thread is only told about. Messages already in such a channel are left
//! for a person to judge.
//!
//! No feature flag is read: switching the feature off leaves the servers.
//! One server that fails is logged and the rest go on; the first failure of
//! a run goes to Sentry. A page that cannot be read, or that repeats the one
//! before, ends the run, and the next one starts over.
//!
//! Multi-replica safety: crond has no leader election, so every replica runs
//! this. Both repairs are transactions that write what the rows say,
//! stamping a stamped channel changes nothing, and neither does deleting a
//! channel that another replica is deleting.

use std::time::{Duration, Instant};

use iso8601_timestamp::Timestamp;
use log::{debug, error, info, warn};
use revolt_database::{
    events::client::EventV1,
    mongodb::{
        bson::{doc, Document},
        options::{ReadConcern, ReadPreference, SelectionCriteria},
    },
    Channel, Database, PoolKey, ProtectedRecount, ServerSlotRepair, AMQP,
};
use revolt_result::{create_database_error, Error, ErrorType, Result};
use tokio::time::sleep;

/// Time between two repairs
const TICK: Duration = Duration::from_secs(60 * 60);

/// Least time between two looks at the channels
const CHANNELS_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a server is ending before its delete counts as one that stopped.
/// A delete takes seconds
const STALE_ENDING: iso8601_timestamp::Duration = iso8601_timestamp::Duration::minutes(15);

/// Server ids read per page
const PAGE: i64 = 100;

/// Most channel ids one alert names
const ALERT_IDS: usize = 20;

/// `NotFound` is an answer; every other error stays an error
fn found<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// What a listed id is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// No server has it
    Gone,
    Ordinary,
    Protected,
}

/// Look a server up. `Gone` has channels deleted, so the primary has to say
/// it twice: as a majority of the replicas hold it, which no change of
/// primary takes back, and as it is right now, for a server made a moment
/// ago. Only the field it needs is read: a server whose row can't be read in
/// full is still there.
async fn server_kind(db: &Database, server_id: &str) -> Result<Kind> {
    let protected_mode = match db {
        Database::Reference(reference) => {
            let servers = reference.servers.lock().await;
            servers.get(server_id).map(|server| server.protected_mode)
        }
        Database::MongoDb(mongo) => {
            let mut server = None;
            for concern in [ReadConcern::majority(), ReadConcern::local()] {
                server = mongo
                    .col::<Document>("servers")
                    .find_one(doc! { "_id": server_id })
                    .projection(doc! { "protected_mode": 1 })
                    .selection_criteria(SelectionCriteria::ReadPreference(ReadPreference::Primary))
                    .read_concern(concern)
                    .await
                    .map_err(|_| create_database_error!("find_one", "servers"))?;
                if server.is_some() {
                    break;
                }
            }
            server.map(|server| server.get_bool("protected_mode").unwrap_or(false))
        }
    };
    Ok(match protected_mode {
        None => Kind::Gone,
        Some(false) => Kind::Ordinary,
        Some(true) => Kind::Protected,
    })
}

/// Everything the two passes read and write. Tests override single calls.
trait Backend {
    fn db(&self) -> &Database;

    /// Raise an error report
    fn alert(&self, message: &str) {
        error!("{message}");
        revolt_config::capture_message(message, revolt_config::Level::Error);
    }

    async fn page(&self, after: Option<&str>, limit: i64) -> Result<Vec<String>> {
        self.db().fetch_protected_server_ids(after, limit).await
    }

    async fn kind(&self, server_id: &str) -> Result<Kind> {
        server_kind(self.db(), server_id).await
    }

    /// Undo a delete that stopped before it destroyed anything
    async fn put_back(&self, server_id: &str) -> Result<bool> {
        let Some(began_before) = Timestamp::now_utc().checked_sub(STALE_ENDING) else {
            return Ok(false);
        };
        self.db()
            .cancel_stale_server_ending(server_id, began_before)
            .await
    }

    /// Tell the server's members that its state changed
    async fn announce(&self, server_id: &str) {
        EventV1::ServerProtectionChanged {
            server_id: server_id.to_string(),
        }
        .p(server_id.to_string())
        .await;
    }

    async fn repair_slots(&self, server_id: &str) -> Result<ServerSlotRepair> {
        self.db()
            .repair_server_slots(server_id, Timestamp::now_utc())
            .await
    }

    async fn recount(&self, server_id: &str) -> Result<ProtectedRecount> {
        self.db()
            .recount_protected_pool(&PoolKey::Server(server_id.to_string()))
            .await
    }

    async fn channel_ids(&self, server_id: &str) -> Result<Vec<String>> {
        self.db().fetch_channel_ids_by_server(server_id).await
    }

    /// One at a time: the read of many leaves out a row that does not decode
    async fn channel(&self, channel_id: &str) -> Result<Option<Channel>> {
        found(self.db().fetch_channel(channel_id).await)
    }

    async fn stamp(&self, channel_id: &str) -> Result<bool> {
        self.db().stamp_no_text(channel_id).await
    }

    async fn delete_channel(&self, channel: &Channel) -> Result<()> {
        Box::pin(channel.delete(self.db())).await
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

/// What one run did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Counts {
    /// Servers visited, the gone and the ordinary ones included
    servers: u64,
    /// Ordinary servers that a row names by mistake
    ordinary: u64,
    /// Servers whose delete had stopped, as they were before it
    put_back: u64,
    /// Servers that are gone; what was left of them is deleted
    gone: u64,
    /// Channels of such servers, deleted
    orphans: u64,
    /// Slots written
    slots: u64,
    /// Servers whose storage counters were wrong
    recounted: u64,
    /// Channels turned into voice channels without a text chat
    stamped: u64,
    /// Channels that should not be there and were left as they are
    left: u64,
    /// Calls that failed, and people whose rows could not be read
    failed: u64,
    /// Whether every page was read
    complete: bool,
}

impl Counts {
    /// Count a failure; the first of a run goes to Sentry
    fn fail(&mut self, error: &Error) {
        if self.failed == 0 {
            revolt_config::capture_error(error);
        }
        self.failed += 1;
    }

    fn log(&self, run: &str) {
        let Counts {
            servers,
            ordinary,
            put_back,
            gone,
            orphans,
            slots,
            recounted,
            stamped,
            left,
            failed,
            complete,
        } = self;
        let summary = format!(
            "protected servers, {run}: {servers} seen, {ordinary} of them ordinary, {put_back} \
             put back, {gone} gone, {orphans} of their channels deleted, {slots} slots repaired, \
             {recounted} pools recounted, {stamped} channels stamped, {left} channels left, \
             {failed} failed, complete={complete}"
        );
        if *failed > 0 || !complete {
            error!("{summary}");
        } else if ordinary + put_back + gone + orphans + slots + recounted + stamped + left > 0 {
            info!("{summary}");
        } else {
            debug!("{summary}");
        }
    }
}

/// The next page of server ids after `after`, which moves to its end; an
/// empty page is the end of the walk. `None`: the page could not be read, or
/// did not move past the one before, which would be read for ever.
async fn next_page<B: Backend>(
    backend: &B,
    after: &mut Option<String>,
    limit: i64,
    counts: &mut Counts,
) -> Option<Vec<String>> {
    let page = match backend.page(after.as_deref(), limit).await {
        Ok(page) => page,
        Err(error) => {
            error!("PROTECTED_SERVER_PAGE_FAILED after={after:?}: {error:?}");
            counts.fail(&error);
            return None;
        }
    };
    if let Some(last) = page.last() {
        if after.as_ref().is_some_and(|after| last <= after) {
            backend.alert(&format!(
                "PROTECTED_SERVER_PAGE_FAILED after={after:?}: the page did not advance"
            ));
            counts.failed += 1;
            return None;
        }
        *after = Some(last.clone());
    }
    Some(page)
}

/// Put a server back whose delete stopped before it destroyed anything, and
/// tell its members once that is stored
async fn put_back<B: Backend>(backend: &B, server_id: &str, counts: &mut Counts) {
    match backend.put_back(server_id).await {
        Ok(false) => {}
        Ok(true) => {
            warn!("PROTECTED_SERVER_PUT_BACK server={server_id}: its delete had stopped");
            counts.put_back += 1;
            backend.announce(server_id).await;
        }
        Err(error) => {
            error!(
                "PROTECTED_SERVER_PUT_BACK_FAILED server={server_id}, retrying next run: \
                 {error:?}"
            );
            counts.fail(&error);
        }
    }
}

/// Delete the channels that still name `server_id`, which is gone. `false`:
/// the rows that name it have to stay, because a channel is left.
async fn delete_orphans<B: Backend>(backend: &B, server_id: &str, counts: &mut Counts) -> bool {
    let channel_ids = match backend.channel_ids(server_id).await {
        Ok(channel_ids) => channel_ids,
        Err(error) => {
            error!(
                "PROTECTED_SERVER_ORPHANS_FAILED server={server_id}, retrying next run: {error:?}"
            );
            counts.fail(&error);
            return false;
        }
    };

    let mut clean = true;
    for channel_id in channel_ids {
        let deleted = match backend.channel(&channel_id).await {
            Ok(Some(channel)) => backend.delete_channel(&channel).await,
            // Went since the ids were read, a thread with its parent
            Ok(None) => continue,
            Err(error) => Err(error),
        };
        match deleted {
            Ok(()) => {
                info!("deleted channel {channel_id} of server {server_id}, which is gone");
                counts.orphans += 1;
            }
            Err(error) => {
                error!(
                    "PROTECTED_SERVER_ORPHANS_FAILED server={server_id} channel={channel_id}, \
                     retrying next run: {error:?}"
                );
                counts.fail(&error);
                clean = false;
            }
        }
    }
    clean
}

/// Slots, then storage, of every Protected server and of every one that left
/// something behind. Before either, a stopped delete is undone, or the
/// channels of a server that is gone are deleted. A server that fails at one
/// of these still has the ones after it, except that nothing is done to one
/// that may be gone.
async fn repair<B: Backend>(backend: &B, limit: i64) -> Counts {
    let mut counts = Counts::default();
    let mut after = None;

    while let Some(page) = next_page(backend, &mut after, limit, &mut counts).await {
        if page.is_empty() {
            counts.complete = true;
            break;
        }

        for server_id in page {
            counts.servers += 1;

            let kind = match backend.kind(&server_id).await {
                Ok(kind) => kind,
                Err(error) => {
                    error!(
                        "PROTECTED_SERVER_READ_FAILED server={server_id}, retrying next run: \
                         {error:?}"
                    );
                    counts.fail(&error);
                    continue;
                }
            };
            match kind {
                // Both repairs delete rows of a server that is gone
                Kind::Gone => {
                    if !delete_orphans(backend, &server_id, &mut counts).await {
                        continue;
                    }
                }
                Kind::Ordinary => counts.ordinary += 1,
                Kind::Protected => put_back(backend, &server_id, &mut counts).await,
            }

            match backend.repair_slots(&server_id).await {
                Ok(repair) => {
                    counts.gone += u64::from(repair.server_gone);
                    counts.slots += repair.repaired as u64;
                    // The driver logged each of them
                    counts.failed += repair.failed as u64;
                }
                Err(error) => {
                    error!(
                        "PROTECTED_SERVER_SLOTS_FAILED server={server_id}, retrying next run: \
                         {error:?}"
                    );
                    counts.fail(&error);
                }
            }

            // Has no counter of its own, and is refused one
            if kind == Kind::Ordinary {
                continue;
            }

            match backend.recount(&server_id).await {
                Ok(ProtectedRecount::Unchanged) => {}
                Ok(ProtectedRecount::Healed) => {
                    info!("PROTECTED_SERVER_RECOUNT_HEALED server={server_id}");
                    counts.recounted += 1;
                }
                Ok(ProtectedRecount::GaveUp) => {
                    error!("PROTECTED_SERVER_RECOUNT_BUSY server={server_id}, retrying next run");
                    counts.failed += 1;
                }
                Err(error) => {
                    error!(
                        "PROTECTED_SERVER_RECOUNT_FAILED server={server_id}, retrying next run: \
                         {error:?}"
                    );
                    counts.fail(&error);
                }
            }
        }
    }

    counts
}

/// What is to be done about a channel of a Protected server
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// One of the two kinds such a server has
    Fine,
    /// Turn it into a voice channel without a text chat
    Stamp,
    /// Tell somebody and leave it
    Report,
}

fn judge(channel: &Channel) -> Verdict {
    match channel {
        Channel::TextChannel {
            protected,
            no_text,
            voice,
            announcement,
            ..
        } => {
            let calls_only = *announcement != Some(true)
                && voice
                    .as_ref()
                    .is_some_and(|voice| voice.encrypted_only_without_guests());
            match (*protected, *no_text) {
                (true, false) => Verdict::Fine,
                (_, true) if calls_only => Verdict::Fine,
                // Never stamped: its messages are encrypted, and the write
                // would refuse it
                (true, true) => Verdict::Report,
                (false, _) => Verdict::Stamp,
            }
        }
        _ => Verdict::Report,
    }
}

/// Look at every channel of every Protected server (`judge`). At most one
/// alert per server and run; the log names each channel.
async fn check_channels<B: Backend>(backend: &B, limit: i64) -> Counts {
    let mut counts = Counts::default();
    let mut after = None;

    while let Some(page) = next_page(backend, &mut after, limit, &mut counts).await {
        if page.is_empty() {
            counts.complete = true;
            break;
        }

        for server_id in page {
            counts.servers += 1;
            if let Err(error) = check_server(backend, &server_id, &mut counts).await {
                error!(
                    "PROTECTED_SERVER_CHANNELS_FAILED server={server_id}, retrying next run: \
                     {error:?}"
                );
                counts.fail(&error);
            }
        }
    }

    counts
}

async fn check_server<B: Backend>(backend: &B, server_id: &str, counts: &mut Counts) -> Result<()> {
    match backend.kind(server_id).await? {
        Kind::Protected => {}
        // Its channels are another kind, whatever row names it
        Kind::Ordinary => {
            counts.ordinary += 1;
            return Ok(());
        }
        Kind::Gone => {
            counts.gone += 1;
            return Ok(());
        }
    }

    let (mut stamped, mut left) = (Vec::new(), Vec::new());
    for channel_id in backend.channel_ids(server_id).await? {
        let channel = match backend.channel(&channel_id).await {
            Ok(Some(channel)) => channel,
            // Deleted since the ids were read
            Ok(None) => continue,
            // Not known to be of the right kind, so somebody is told
            Err(error) => {
                error!(
                    "PROTECTED_SERVER_CHANNEL_UNREADABLE server={server_id} \
                     channel={channel_id}: {error:?}"
                );
                counts.fail(&error);
                left.push(channel_id);
                continue;
            }
        };

        let verdict = judge(&channel);
        let done = match verdict {
            Verdict::Fine => continue,
            Verdict::Report => false,
            Verdict::Stamp => match backend.stamp(&channel_id).await {
                Ok(done) => done,
                Err(error) => {
                    error!(
                        "PROTECTED_SERVER_STAMP_FAILED server={server_id} channel={channel_id}, \
                         retrying next run: {error:?}"
                    );
                    counts.fail(&error);
                    false
                }
            },
        };
        error!(
            "PROTECTED_SERVER_OPEN_CHANNEL server={server_id} channel={channel_id} \
             verdict={verdict:?} stamped={done}"
        );
        if done {
            stamped.push(channel_id);
        } else {
            left.push(channel_id);
        }
    }

    counts.stamped += stamped.len() as u64;
    counts.left += left.len() as u64;
    if !(stamped.is_empty() && left.is_empty()) {
        backend.alert(&format!(
            "PROTECTED_SERVER_OPEN_CHANNEL server={server_id}: channels that were neither \
             protected nor without a text chat, or could not be read. Messages in them are as \
             they were. {} now without a text chat: {}; {} left as they are: {}",
            stamped.len(),
            some_of(&stamped),
            left.len(),
            some_of(&left)
        ));
    }
    Ok(())
}

/// The first `ALERT_IDS` ids
fn some_of(ids: &[String]) -> String {
    ids[..ids.len().min(ALERT_IDS)].join(" ")
}

/// Whether the channels are to be looked at again, `since` the last look
/// that read every page
fn channels_due(since: Option<Duration>) -> bool {
    since.is_none_or(|since| since >= CHANNELS_EVERY)
}

/// Repair every `TICK` and look at the channels once a day, for as long as
/// crond runs
pub async fn task(db: Database, _: AMQP) -> Result<()> {
    let mut checked: Option<Instant> = None;

    loop {
        let backend = Live { db: &db };
        repair(&backend, PAGE).await.log("repair");

        if channels_due(checked.map(|at| at.elapsed())) {
            let counts = check_channels(&backend, PAGE).await;
            counts.log("channels");
            if counts.complete {
                checked = Some(Instant::now());
            }
        }

        sleep(TICK).await;
    }
}

#[cfg(test)]
mod tests {
    //! Run on the driver `TEST_DB` names, REFERENCE and MONGODB, never
    //! without it: `DatabaseInfo::Test` panics then.

    use std::{cell::RefCell, collections::HashSet};

    use futures::TryStreamExt;
    use iso8601_timestamp::Duration as Span;
    use revolt_database::{
        test_teardown::TestDatabaseGuard, BlobPool, ChannelEntitlement, ChannelEntitlementSource,
        ChannelEntitlementState, ChannelSeat, DatabaseInfo, Message, ProtectedBlobState,
        ProtectedChannelBlob, ProtectedServerStorage, Server, ServerProtectionState, ServerSlot,
        VoiceE2eeMode,
    };
    use revolt_result::create_error;
    use serde_json::json;

    use super::*;

    const OWNER: &str = "01PSROWNER000000000000000A";
    const USER: &str = "01PSRUSER0000000000000000A";
    const DEVICE: &str = "00000000000000000000000000000001";
    /// In id order, the order they are walked in
    const FIRST: &str = "01PSRSERVER00000000000000A";
    const SECOND: &str = "01PSRSERVER00000000000000B";
    const THIRD: &str = "01PSRSERVER00000000000000C";
    const ORDINARY: &str = "01PSRSERVER00000000000000D";

    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    async fn server(db: &Database, id: &str, protected_mode: bool) {
        let server: Server = serde_json::from_value(json!({
            "_id": id,
            "owner": OWNER,
            "name": "server",
            "channels": [],
            "default_permissions": 0,
            "protected_mode": protected_mode,
        }))
        .expect("server");
        db.insert_server(&server).await.expect("server");
    }

    /// Store a channel as it is, past every check of the driver
    async fn raw_channel(db: &Database, fields: serde_json::Value) -> String {
        let channel: Channel = serde_json::from_value(fields).expect("channel");
        let id = channel.id().to_string();
        match db {
            Database::Reference(reference) => {
                reference.channels.lock().await.insert(id.clone(), channel);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Channel>("channels")
                    .insert_one(&channel)
                    .await
                    .expect("channel");
            }
        }
        id
    }

    /// The channel `{server}-{name}`, a `TextChannel` with `more` fields
    async fn text_channel(
        db: &Database,
        server_id: &str,
        name: &str,
        more: serde_json::Value,
    ) -> String {
        let mut fields = json!({
            "channel_type": "TextChannel",
            "_id": format!("{server_id}-{name}"),
            "server": server_id,
            "name": name,
        });
        fields
            .as_object_mut()
            .expect("an object")
            .extend(more.as_object().expect("an object").clone());
        raw_channel(db, fields).await
    }

    /// A Protected server with one protected channel that `USER` is seated
    /// in and one file there, as a release without slots and pools leaves
    /// them: no slot, no counter, and no pool on the file
    async fn old_rows(db: &Database, server_id: &str) -> ProtectedChannelBlob {
        server(db, server_id, true).await;
        let channel_id = text_channel(db, server_id, "text", json!({ "protected": true })).await;
        let now = Timestamp::now_utc();

        let entitlement = ChannelEntitlement {
            id: format!("{server_id}-entitlement"),
            channel_id: channel_id.clone(),
            server_id: server_id.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            slot_cap: 10,
            device_cap: Some(4),
            state: ChannelEntitlementState::Active,
            granted_by: OWNER.to_string(),
            created_at: now,
            server_scope: true,
        };
        let seat = ChannelSeat {
            id: ChannelSeat::composite_id(&channel_id, USER),
            channel_id: channel_id.clone(),
            user_id: USER.to_string(),
            seated_at: now,
            released_at: None,
            cooldown_until: None,
            release_cause: None,
            keys_received_at: None,
        };
        let blob_id = ulid::Ulid::new().to_string();
        let blob = ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(&channel_id, &blob_id),
            id: blob_id,
            channel_id,
            server_id: server_id.to_string(),
            uploader_user_id: USER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size: 70,
            bucket_id: "test-bucket".to_string(),
            chunked: false,
            state: ProtectedBlobState::Uploaded,
            message_id: None,
            deleted_reason: None,
            held: false,
            reserved_until: None,
            created_at: now,
            updated_at: now,
            pool: None,
        };
        match db {
            Database::Reference(reference) => {
                reference
                    .channel_entitlements
                    .lock()
                    .await
                    .insert(entitlement.id.clone(), entitlement);
                reference
                    .channel_seats
                    .lock()
                    .await
                    .insert(seat.id.clone(), seat);
                reference
                    .protected_channel_blobs
                    .lock()
                    .await
                    .insert(blob.id.clone(), blob.clone());
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ChannelEntitlement>("channel_entitlements")
                    .insert_one(&entitlement)
                    .await
                    .expect("entitlement");
                mongo
                    .col::<ChannelSeat>("channel_seats")
                    .insert_one(&seat)
                    .await
                    .expect("seat");
                mongo
                    .col::<ProtectedChannelBlob>("protected_channel_blobs")
                    .insert_one(&blob)
                    .await
                    .expect("blob");
            }
        }
        blob
    }

    async fn slots(db: &Database, server_id: &str) -> Vec<ServerSlot> {
        db.fetch_server_slots(server_id).await.expect("slots")
    }

    async fn used(db: &Database, server_id: &str) -> i64 {
        db.fetch_protected_pool_storage(&PoolKey::Server(server_id.to_string()))
            .await
            .expect("storage")
            .used
    }

    /// Delete the server's own row and nothing else
    async fn drop_server_row(db: &Database, server_id: &str) {
        match db {
            Database::Reference(reference) => {
                reference.servers.lock().await.remove(server_id);
            }
            Database::MongoDb(mongo) => {
                let result = mongo
                    .col::<Document>("servers")
                    .delete_one(doc! { "_id": server_id })
                    .await
                    .expect("delete");
                assert_eq!(result.deleted_count, 1);
            }
        }
    }

    /// The database as it is, with failures on demand and the alerts kept
    struct Fake<'a> {
        live: Live<'a>,
        /// Calls that fail, as `<call>:<id>`
        bad: HashSet<String>,
        alerts: RefCell<Vec<String>>,
        /// Servers whose members were told, and their state at that moment
        told: RefCell<Vec<(String, Option<ServerProtectionState>)>>,
    }

    impl<'a> Fake<'a> {
        fn new(db: &'a Database, bad: &[String]) -> Fake<'a> {
            Fake {
                live: Live { db },
                bad: bad.iter().cloned().collect(),
                alerts: Default::default(),
                told: Default::default(),
            }
        }

        fn check(&self, call: &str, id: &str) -> Result<()> {
            if self.bad.contains(&format!("{call}:{id}")) {
                return Err(create_error!(InternalError));
            }
            Ok(())
        }
    }

    impl Backend for Fake<'_> {
        fn db(&self) -> &Database {
            self.live.db
        }

        fn alert(&self, message: &str) {
            self.alerts.borrow_mut().push(message.to_string());
        }

        async fn page(&self, after: Option<&str>, limit: i64) -> Result<Vec<String>> {
            self.check("page", after.unwrap_or_default())?;
            match after {
                // The page that was read before
                Some(last) if self.check("repeat", last).is_err() => Ok(vec![last.to_string()]),
                _ => self.live.page(after, limit).await,
            }
        }

        async fn kind(&self, server_id: &str) -> Result<Kind> {
            self.check("kind", server_id)?;
            self.live.kind(server_id).await
        }

        async fn put_back(&self, server_id: &str) -> Result<bool> {
            self.check("put_back", server_id)?;
            self.live.put_back(server_id).await
        }

        async fn announce(&self, server_id: &str) {
            let state = state_of(self.db(), server_id).await;
            self.told.borrow_mut().push((server_id.to_string(), state));
        }

        async fn repair_slots(&self, server_id: &str) -> Result<ServerSlotRepair> {
            self.check("slots", server_id)?;
            self.live.repair_slots(server_id).await
        }

        async fn recount(&self, server_id: &str) -> Result<ProtectedRecount> {
            self.check("recount", server_id)?;
            self.live.recount(server_id).await
        }

        async fn channel_ids(&self, server_id: &str) -> Result<Vec<String>> {
            self.check("channel_ids", server_id)?;
            self.live.channel_ids(server_id).await
        }

        async fn channel(&self, channel_id: &str) -> Result<Option<Channel>> {
            self.check("channel", channel_id)?;
            self.live.channel(channel_id).await
        }

        async fn stamp(&self, channel_id: &str) -> Result<bool> {
            self.check("stamp", channel_id)?;
            self.live.stamp(channel_id).await
        }

        async fn delete_channel(&self, channel: &Channel) -> Result<()> {
            self.check("delete", channel.id())?;
            self.live.delete_channel(channel).await
        }
    }

    /// Seats and files written without slots and pools are found, over more
    /// than one page, and a second run has nothing to do.
    ///
    /// Controls: leave out `repair_slots` (no slot), leave out `recount` (no
    /// counter, no pool on the file), or stop after the first page.
    #[tokio::test]
    async fn repair_brings_slots_and_storage_in_line_with_the_rows() {
        let (db, _guard) = test_db().await;
        let mut blobs = Vec::new();
        for server_id in [FIRST, SECOND, THIRD] {
            blobs.push(old_rows(&db, server_id).await);
            assert!(slots(&db, server_id).await.is_empty());
            assert_eq!(used(&db, server_id).await, 0);
        }
        server(&db, ORDINARY, false).await;

        let fake = Fake::new(&db, &[]);
        let counts = repair(&fake, 2).await;
        assert_eq!(
            counts,
            Counts {
                servers: 3,
                slots: 3,
                recounted: 3,
                complete: true,
                ..Default::default()
            }
        );
        for blob in &blobs {
            let slots = slots(&db, &blob.server_id).await;
            assert_eq!(slots.len(), 1);
            assert_eq!(slots[0].user_id, USER);
            assert_eq!(slots[0].channels, vec![blob.channel_id.clone()]);
            assert_eq!(used(&db, &blob.server_id).await, 70);
            let stored = db
                .fetch_protected_blob(&blob.channel_id, &blob.id)
                .await
                .expect("blob");
            assert_eq!(stored.pool, Some(BlobPool::Server));
        }

        let again = repair(&fake, 2).await;
        assert_eq!(
            again,
            Counts {
                servers: 3,
                complete: true,
                ..Default::default()
            }
        );
    }

    /// What is left of a server whose own row is gone goes, and the server
    /// is not listed again.
    ///
    /// Control: skip an id whose server is not found.
    #[tokio::test]
    async fn repair_deletes_what_a_gone_server_left() {
        let (db, _guard) = test_db().await;
        for server_id in [FIRST, SECOND] {
            old_rows(&db, server_id).await;
        }
        let fake = Fake::new(&db, &[]);
        repair(&fake, 50).await;
        drop_server_row(&db, FIRST).await;

        let counts = repair(&fake, 50).await;
        assert_eq!((counts.servers, counts.gone, counts.failed), (2, 1, 0));
        assert!(slots(&db, FIRST).await.is_empty());
        assert_eq!(used(&db, FIRST).await, 0);
        assert_eq!(slots(&db, SECOND).await.len(), 1);
        assert_eq!(used(&db, SECOND).await, 70);
        assert_eq!(
            db.fetch_protected_server_ids(None, 50).await.expect("ids"),
            vec![SECOND.to_string()]
        );
    }

    /// A slot row for `USER` in `server_id`, past every check: a row that
    /// names the server
    async fn raw_slot(db: &Database, server_id: &str, channel_id: &str) {
        let slot = ServerSlot {
            id: ServerSlot::composite_id(server_id, USER),
            server_id: server_id.to_string(),
            user_id: USER.to_string(),
            channels: vec![channel_id.to_string()],
            cooldown_until: None,
        };
        match db {
            Database::Reference(reference) => {
                reference
                    .server_slots
                    .lock()
                    .await
                    .insert(slot.id.clone(), slot);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ServerSlot>("server_slots")
                    .insert_one(&slot)
                    .await
                    .expect("slot");
            }
        }
    }

    /// Grant the stored server `server_id` 10 seats and begin to delete it at
    /// `since`; with `last`, up to the point where that is final
    async fn begin_ending(db: &Database, server_id: &str, since: Timestamp, last: bool) {
        db.upsert_server_grant(server_id, 10, 4, OWNER, since)
            .await
            .expect("a grant");
        db.begin_server_ending(server_id, since)
            .await
            .expect("an ending");
        if last {
            assert!(db
                .mark_server_ending_final(server_id)
                .await
                .expect("the mark"));
        }
    }

    /// A server that is gone up to its protection row, the last row that goes
    async fn ending_row(db: &Database, server_id: &str) {
        server(db, server_id, true).await;
        begin_ending(db, server_id, Timestamp::now_utc(), true).await;
        drop_server_row(db, server_id).await;
    }

    async fn state_of(db: &Database, server_id: &str) -> Option<ServerProtectionState> {
        db.fetch_server_protection(server_id)
            .await
            .expect("protection")
            .map(|row| row.state)
    }

    fn ago(span: Span) -> Timestamp {
        Timestamp::now_utc().checked_sub(span).expect("a time")
    }

    /// The channel `{server}-{name}`, a voice channel as a Protected server
    /// has them
    async fn lounge(db: &Database, server_id: &str, name: &str) -> String {
        let more = json!({ "no_text": true, "voice": encrypted_only() });
        text_channel(db, server_id, name, more).await
    }

    /// The channels that are stored, of `ids`
    async fn still_there(db: &Database, ids: &[&String]) -> Vec<String> {
        let mut there = Vec::new();
        for id in ids {
            match db.fetch_channel(id).await {
                Ok(_) => there.push(id.to_string()),
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::NotFound),
                    "{id}: {error:?}"
                ),
            }
        }
        there
    }

    async fn listed(db: &Database, server_id: &str) -> bool {
        db.fetch_protected_server_ids(None, 50)
            .await
            .expect("ids")
            .iter()
            .any(|id| id == server_id)
    }

    /// The channels of a gone server go, of either kind, and with them the
    /// last rows that name it. Every other channel stays as it was: those of
    /// a Protected server that exists, those of an ordinary one that exists
    /// and is listed because of a stray slot, and one whose ordinary server
    /// is gone but is not listed.
    ///
    /// Controls: leave out `delete_orphans` (the gone server's channels
    /// stay); call it whatever the kind (the channels of the servers that
    /// exist go); a walk over all channels without a server instead of the
    /// listed ids (the last one goes).
    #[tokio::test]
    async fn only_the_channels_of_a_listed_gone_server_are_deleted() {
        const NEVER_LISTED: &str = "01PSRSERVER00000000000000E";
        let (db, _guard) = test_db().await;

        old_rows(&db, FIRST).await;
        repair(&Fake::new(&db, &[]), 50).await;
        drop_server_row(&db, FIRST).await;
        let text = format!("{FIRST}-text");
        let voice = lounge(&db, FIRST, "late").await;

        server(&db, SECOND, true).await;
        server(&db, ORDINARY, false).await;
        let kept = [
            lounge(&db, SECOND, "lounge").await,
            text_channel(&db, SECOND, "text", json!({ "protected": true })).await,
            text_channel(&db, ORDINARY, "general", json!({})).await,
            text_channel(&db, NEVER_LISTED, "general", json!({})).await,
        ];
        raw_slot(&db, ORDINARY, &kept[2]).await;
        let mut before = Vec::new();
        for id in &kept {
            before.push(stored(&db, id).await);
        }
        for (server_id, expected) in [
            (FIRST, true),
            (SECOND, true),
            (ORDINARY, true),
            (NEVER_LISTED, false),
        ] {
            assert_eq!(listed(&db, server_id).await, expected, "{server_id}");
        }

        let counts = repair(&Fake::new(&db, &[]), 50).await;
        assert_eq!((counts.servers, counts.gone, counts.orphans), (3, 1, 2));
        assert_eq!((counts.ordinary, counts.failed), (1, 0));
        assert!(still_there(&db, &[&text, &voice]).await.is_empty());
        assert!(!listed(&db, FIRST).await);
        for (id, before) in kept.iter().zip(&before) {
            assert_eq!(&stored(&db, id).await, before, "{id}");
        }
    }

    /// A channel that cannot be deleted keeps the rows that lead to it, so
    /// the next run finds it. Neither the server's other channels nor the
    /// next server wait for it.
    ///
    /// Controls: `true` at the end of `delete_orphans` whatever failed (the
    /// rows go, and the channel is never found again); `return false` in its
    /// error arm (the other channel stays).
    #[tokio::test]
    async fn a_channel_that_stays_keeps_the_rows_that_lead_to_it() {
        let (db, _guard) = test_db().await;
        for server_id in [FIRST, SECOND] {
            ending_row(&db, server_id).await;
        }
        let stuck = lounge(&db, FIRST, "a").await;
        let first = lounge(&db, FIRST, "b").await;
        let second = lounge(&db, SECOND, "a").await;

        let fake = Fake::new(&db, &[format!("delete:{stuck}")]);
        let counts = repair(&fake, 50).await;
        assert_eq!((counts.gone, counts.orphans, counts.failed), (1, 2, 1));
        assert_eq!(
            still_there(&db, &[&stuck, &first, &second]).await,
            vec![stuck.clone()]
        );
        assert!(listed(&db, FIRST).await);
        assert!(!listed(&db, SECOND).await);

        let counts = repair(&Fake::new(&db, &[]), 50).await;
        assert_eq!((counts.gone, counts.orphans, counts.failed), (1, 1, 0));
        assert!(still_there(&db, &[&stuck]).await.is_empty());
        assert!(!listed(&db, FIRST).await);
    }

    /// A server that cannot be read is not taken for a gone one, and its
    /// rows stay too: if it is gone, they are what leads to its channels.
    /// The same when its channels cannot be listed. The next server goes on.
    ///
    /// Controls: a failed read answered like `Kind::Gone` in `repair` (the
    /// channel goes), or like `Kind::Protected` (the slot goes).
    #[tokio::test]
    async fn a_server_that_cannot_be_read_loses_nothing() {
        let (db, _guard) = test_db().await;
        let channel_id = lounge(&db, FIRST, "late").await;
        raw_slot(&db, FIRST, &channel_id).await;
        old_rows(&db, SECOND).await;

        for (call, slots_repaired) in [("kind", 1), ("channel_ids", 0)] {
            let fake = Fake::new(&db, &[format!("{call}:{FIRST}")]);
            let counts = repair(&fake, 50).await;
            assert_eq!(
                (counts.servers, counts.gone, counts.orphans, counts.failed),
                (2, 0, 0, 1),
                "{call}"
            );
            assert_eq!(counts.slots, slots_repaired, "{call}");
            assert_eq!(still_there(&db, &[&channel_id]).await.len(), 1, "{call}");
            assert_eq!(slots(&db, FIRST).await.len(), 1, "{call}");
            assert_eq!(slots(&db, SECOND).await.len(), 1, "{call}");
        }
    }

    /// A server that fails, in either half, stops neither its other half nor
    /// the servers after it. A page that fails ends the run, which says so.
    ///
    /// Control: `return counts` in either error arm of `repair`.
    #[tokio::test]
    async fn one_bad_server_never_stops_the_rest() {
        let (db, _guard) = test_db().await;
        for server_id in [FIRST, SECOND, THIRD] {
            old_rows(&db, server_id).await;
        }

        let bad = [format!("slots:{FIRST}"), format!("recount:{SECOND}")];
        let counts = repair(&Fake::new(&db, &bad), 1).await;
        assert_eq!((counts.servers, counts.slots, counts.recounted), (3, 2, 2));
        assert_eq!((counts.failed, counts.complete), (2, true));
        for (server_id, slot, bytes) in [(FIRST, 0, 70), (SECOND, 1, 0), (THIRD, 1, 70)] {
            assert_eq!(slots(&db, server_id).await.len(), slot, "{server_id}");
            assert_eq!(used(&db, server_id).await, bytes, "{server_id}");
        }

        // The page after the first server
        let counts = repair(&Fake::new(&db, &[format!("page:{FIRST}")]), 1).await;
        assert_eq!((counts.servers, counts.failed), (1, 1));
        assert_eq!(counts.slots, 1);
        assert!(!counts.complete);

        // Healthy again: what was missed is caught up
        let counts = repair(&Fake::new(&db, &[]), 1).await;
        assert_eq!((counts.slots, counts.recounted, counts.failed), (0, 1, 0));
        assert!(counts.complete);
    }

    /// A page that repeats the one before ends the run, in both walks, and is
    /// a failure somebody is told about.
    ///
    /// Controls: leave out the comparison in `next_page` (neither walk ends);
    /// leave out the count and the alert there.
    #[tokio::test]
    async fn a_page_that_repeats_ends_the_run_and_is_told() {
        let (db, _guard) = test_db().await;
        for server_id in [FIRST, SECOND] {
            server(&db, server_id, true).await;
        }

        let fake = Fake::new(&db, &[format!("repeat:{FIRST}")]);
        for told in 1..=2 {
            let counts = match told {
                1 => repair(&fake, 1).await,
                _ => check_channels(&fake, 1).await,
            };
            assert_eq!((counts.servers, counts.failed), (1, 1));
            assert!(!counts.complete);
            assert_eq!(fake.alerts.borrow().len(), told);
        }
    }

    /// An ordinary server that a counter and a slot name by mistake loses the
    /// slot and nothing else, and no run calls that a failure: the counter
    /// stays, so it is listed every hour. `Counts::fail` is the only way to
    /// Sentry besides an alert.
    ///
    /// Control: recount it as well (a failure in every run).
    #[tokio::test]
    async fn an_ordinary_server_that_is_listed_is_no_failure() {
        let (db, _guard) = test_db().await;
        server(&db, ORDINARY, false).await;
        let channel_id = text_channel(&db, ORDINARY, "general", json!({})).await;
        raw_slot(&db, ORDINARY, &channel_id).await;
        let counter: ProtectedServerStorage =
            serde_json::from_value(json!({ "_id": ORDINARY, "used": 5 })).expect("a counter");
        match &db {
            Database::Reference(reference) => {
                reference
                    .protected_server_storage
                    .lock()
                    .await
                    .insert(counter.id.clone(), counter);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ProtectedServerStorage>("protected_server_storage")
                    .insert_one(&counter)
                    .await
                    .expect("a counter");
            }
        }

        let fake = Fake::new(&db, &[]);
        for _ in 0..2 {
            let counts = repair(&fake, 50).await;
            assert_eq!(
                (counts.servers, counts.ordinary, counts.recounted),
                (1, 1, 0)
            );
            assert_eq!((counts.failed, counts.complete), (0, true));
            assert!(slots(&db, ORDINARY).await.is_empty());
            assert!(listed(&db, ORDINARY).await);
        }
        assert_eq!(check_channels(&fake, 50).await.failed, 0);
        assert!(fake.alerts.borrow().is_empty());
        assert_eq!(still_there(&db, &[&channel_id]).await.len(), 1);
    }

    /// A delete that stopped an hour ago without destroying anything is
    /// undone, and the members are told once the server is back. One that
    /// began just now goes on, and one that is final can only be finished.
    /// A failure here leaves the server's seats and the next server to their
    /// repair.
    ///
    /// Controls: a `STALE_ENDING` of nothing (the one that began just now is
    /// put back); leave out `put_back` (the old one stays); announce before
    /// the write (its state is told as `Ending`); `continue` after a failure
    /// in `put_back` (no slot).
    #[tokio::test]
    async fn a_delete_that_stopped_is_undone_and_told() {
        use ServerProtectionState::{Active, Ending};

        let (db, _guard) = test_db().await;
        old_rows(&db, FIRST).await;
        for server_id in [SECOND, THIRD] {
            server(&db, server_id, true).await;
        }
        begin_ending(&db, FIRST, ago(Span::hours(1)), false).await;
        begin_ending(&db, SECOND, Timestamp::now_utc(), false).await;
        begin_ending(&db, THIRD, ago(Span::hours(1)), true).await;

        let fake = Fake::new(&db, &[format!("put_back:{FIRST}")]);
        let counts = repair(&fake, 50).await;
        assert_eq!((counts.servers, counts.put_back), (3, 0));
        assert_eq!((counts.slots, counts.failed), (1, 1));
        assert_eq!(state_of(&db, FIRST).await, Some(Ending));
        assert!(fake.told.borrow().is_empty());

        let fake = Fake::new(&db, &[]);
        for _ in 0..2 {
            let counts = repair(&fake, 50).await;
            assert_eq!((counts.servers, counts.failed), (3, 0));
            for (server_id, state) in [(FIRST, Active), (SECOND, Ending), (THIRD, Ending)] {
                assert_eq!(state_of(&db, server_id).await, Some(state), "{server_id}");
            }
        }
        // By the first of the two runs only
        assert_eq!(*fake.told.borrow(), vec![(FIRST.to_string(), Some(Active))]);
    }

    /// Each kind is told apart, and a server is only gone once the primary
    /// has said so twice: with read concern `majority` and with `local`. Read
    /// back from the database profiler, so these are the reads as sent. A
    /// server whose row does not read as a server is still there.
    ///
    /// Controls: only one of the two read concerns; `fetch_server` in place
    /// of them (the row that does not read).
    #[tokio::test]
    async fn a_server_is_gone_only_after_two_answers_of_the_primary() {
        let (db, _guard) = test_db().await;
        server(&db, FIRST, true).await;
        server(&db, ORDINARY, false).await;
        for (server_id, kind) in [
            (FIRST, Kind::Protected),
            (ORDINARY, Kind::Ordinary),
            (SECOND, Kind::Gone),
        ] {
            let found = server_kind(&db, server_id).await.expect("a kind");
            assert_eq!(found, kind, "{server_id}");
        }

        let Database::MongoDb(mongo) = &db else {
            return;
        };
        mongo
            .col::<Document>("servers")
            .insert_one(doc! { "_id": THIRD, "protected_mode": true, "owner": 5 })
            .await
            .expect("a row");
        let found = server_kind(&db, THIRD).await.expect("a kind");
        assert_eq!(found, Kind::Protected);

        let database = mongo.db();
        let profile = |level: i32| database.run_command(doc! { "profile": level });
        profile(2).await.expect("profiler on");
        for server_id in [FIRST, SECOND] {
            server_kind(&db, server_id).await.expect("a kind");
        }
        profile(0).await.expect("profiler off");
        let reads: Vec<Document> = mongo
            .col::<Document>("system.profile")
            .find(doc! { "command.find": "servers" })
            .sort(doc! { "ts": 1 })
            .await
            .expect("the profile")
            .try_collect()
            .await
            .expect("the profile");
        let mut asked: Vec<(&str, &str)> = reads
            .iter()
            .map(|read| {
                let command = read.get_document("command").expect("a command");
                let of = |part: &str, field: &str| {
                    command
                        .get_document(part)
                        .and_then(|part| part.get_str(field))
                        .expect("a field")
                };
                (of("filter", "_id"), of("readConcern", "level"))
            })
            .collect();
        asked.sort_unstable();
        assert_eq!(
            asked,
            vec![(FIRST, "majority"), (SECOND, "local"), (SECOND, "majority")]
        );
    }

    fn encrypted_only() -> serde_json::Value {
        json!({ "e2ee_mode": "EncryptedOnly" })
    }

    async fn stored(db: &Database, channel_id: &str) -> Channel {
        db.fetch_channel(channel_id).await.expect("channel")
    }

    /// The daily look: a text channel and voice channels of another kind
    /// lose their text chat and take encrypted calls only, one that posts to
    /// other servers stops doing so, a forum and a thread are left and
    /// reported, and the message in one of them stays.
    /// The two kinds that belong there, and every channel of an ordinary
    /// server, are not touched.
    ///
    /// Controls: `Verdict::Fine` for a channel that is neither kind; leave
    /// `announcement` out of `judge`; `Kind::Ordinary` treated as
    /// `Kind::Protected` in `check_server` (a stray slot has the ordinary
    /// server listed here, and its channel would be reported); a stamp for
    /// the forum.
    #[tokio::test]
    async fn channels_that_do_not_belong_are_stamped_or_reported() {
        let (db, _guard) = test_db().await;
        server(&db, FIRST, true).await;
        server(&db, SECOND, true).await;
        server(&db, ORDINARY, false).await;

        let fine = [
            text_channel(&db, FIRST, "protected", json!({ "protected": true })).await,
            text_channel(
                &db,
                FIRST,
                "lounge",
                json!({ "no_text": true, "voice": encrypted_only() }),
            )
            .await,
            text_channel(&db, SECOND, "protected", json!({ "protected": true })).await,
            text_channel(&db, ORDINARY, "general", json!({})).await,
        ];
        let mut before = Vec::new();
        for id in &fine {
            before.push(stored(&db, id).await);
        }
        let open = [
            text_channel(&db, FIRST, "plain", json!({ "announcement": true })).await,
            text_channel(&db, FIRST, "old-voice", json!({ "voice": {} })).await,
            text_channel(
                &db,
                FIRST,
                "automatic",
                json!({ "no_text": true, "voice": { "e2ee_mode": "Automatic", "max_users": 7 } }),
            )
            .await,
            text_channel(&db, FIRST, "no-voice", json!({ "no_text": true })).await,
            text_channel(
                &db,
                FIRST,
                "announcing",
                json!({ "no_text": true, "voice": encrypted_only(), "announcement": true }),
            )
            .await,
        ];
        let forum = raw_channel(
            &db,
            json!({
                "channel_type": "Forum",
                "_id": format!("{FIRST}-forum"),
                "server": FIRST,
                "name": "forum",
            }),
        )
        .await;
        let thread = raw_channel(
            &db,
            json!({
                "channel_type": "Thread",
                "_id": format!("{FIRST}-thread"),
                "server": FIRST,
                "parent_channel": forum,
                "name": "thread",
                "creator": USER,
            }),
        )
        .await;
        let message = Message {
            id: ulid::Ulid::new().to_string(),
            channel: open[0].clone(),
            author: USER.to_string(),
            content: Some("readable".to_string()),
            ..Default::default()
        };
        match &db {
            Database::Reference(reference) => {
                reference
                    .messages
                    .lock()
                    .await
                    .insert(message.id.clone(), message.clone());
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Message>("messages")
                    .insert_one(&message)
                    .await
                    .expect("message");
            }
        }

        raw_slot(&db, ORDINARY, &fine[3]).await;

        let fake = Fake::new(&db, &[]);
        let counts = check_channels(&fake, 1).await;
        assert_eq!((counts.servers, counts.failed), (3, 0));
        assert_eq!((counts.stamped, counts.left), (5, 2));
        assert_eq!((counts.ordinary, counts.complete), (1, true));

        for id in &open {
            match stored(&db, id).await {
                Channel::TextChannel {
                    no_text,
                    voice: Some(voice),
                    announcement,
                    ..
                } => {
                    assert!(no_text, "{id}");
                    assert_eq!(voice.mode(), VoiceE2eeMode::EncryptedOnly, "{id}");
                    assert_ne!(announcement, Some(true), "{id}");
                }
                other => panic!("{id}: {other:?}"),
            }
        }
        for (id, before) in fine.iter().zip(&before) {
            assert_eq!(&stored(&db, id).await, before, "{id}");
        }
        assert_eq!(
            db.fetch_message(&message.id)
                .await
                .expect("message")
                .content
                .as_deref(),
            Some("readable")
        );
        {
            let alerts = fake.alerts.borrow();
            assert_eq!(alerts.len(), 1, "{alerts:?}");
            for id in open.iter().chain([&forum, &thread]) {
                assert!(alerts[0].contains(id.as_str()), "{id}: {alerts:?}");
            }
            for id in &fine {
                assert!(!alerts[0].contains(id.as_str()), "{id}: {alerts:?}");
            }
        }

        // The next day only the two that nobody touched are left to tell
        let counts = check_channels(&fake, 50).await;
        assert_eq!((counts.stamped, counts.left), (0, 2));
        assert_eq!(fake.alerts.borrow().len(), 2);
    }

    /// A channel that cannot be read is told about and never taken for a
    /// good one, a failed stamp is told about too, and neither stops the
    /// rest, in this server or the next.
    ///
    /// Control: `Err(_) => continue` in the read arm of `check_server`.
    #[tokio::test]
    async fn an_unreadable_channel_is_reported_and_the_rest_go_on() {
        let (db, _guard) = test_db().await;
        for server_id in [FIRST, SECOND, THIRD] {
            server(&db, server_id, true).await;
        }
        let unreadable = text_channel(&db, FIRST, "a", json!({ "protected": true })).await;
        let refused = text_channel(&db, FIRST, "b", json!({})).await;
        let stamped = text_channel(&db, FIRST, "c", json!({})).await;
        text_channel(&db, SECOND, "a", json!({})).await;
        let last = text_channel(&db, THIRD, "a", json!({})).await;

        let bad = [
            format!("channel:{unreadable}"),
            format!("stamp:{refused}"),
            format!("kind:{SECOND}"),
        ];
        let fake = Fake::new(&db, &bad);
        let counts = check_channels(&fake, 50).await;
        assert_eq!((counts.servers, counts.failed), (3, 3));
        assert_eq!((counts.stamped, counts.left), (2, 2));
        assert!(counts.complete);

        for (id, no_text) in [(&refused, false), (&stamped, true), (&last, true)] {
            let channel = stored(&db, id).await;
            assert_eq!(channel.refuse_no_text().is_err(), no_text, "{id}");
        }
        let alerts = fake.alerts.borrow();
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        assert!(alerts[0].contains(&unreadable) && alerts[0].contains(&refused));
        assert!(alerts[1].contains(&last));
    }

    /// A channel with the marks of both kinds is one of them only while its
    /// calls are, and is never stamped.
    ///
    /// Control: leave `announcement` out of `judge`.
    #[test]
    fn a_protected_channel_is_never_stamped() {
        for (more, verdict) in [
            (json!({}), Verdict::Fine),
            (
                json!({ "no_text": true, "voice": encrypted_only() }),
                Verdict::Fine,
            ),
            (
                json!({ "no_text": true, "voice": encrypted_only(), "announcement": true }),
                Verdict::Report,
            ),
            (json!({ "no_text": true }), Verdict::Report),
        ] {
            let mut fields = json!({
                "channel_type": "TextChannel",
                "_id": "01CHANNEL",
                "server": FIRST,
                "name": "both",
                "protected": true,
            });
            fields
                .as_object_mut()
                .expect("an object")
                .extend(more.as_object().expect("an object").clone());
            let channel: Channel = serde_json::from_value(fields).expect("channel");
            assert_eq!(judge(&channel), verdict, "{more}");
        }
    }

    /// The channels are looked at on the first run and then once a day
    #[test]
    fn channels_are_due_once_a_day() {
        assert!(channels_due(None));
        assert!(!channels_due(Some(Duration::ZERO)));
        assert!(!channels_due(Some(CHANNELS_EVERY - TICK)));
        assert!(channels_due(Some(CHANNELS_EVERY)));
    }

    #[test]
    fn an_alert_names_a_bounded_number_of_channels() {
        let ids: Vec<String> = (0..50).map(|n| format!("id{n}")).collect();
        assert_eq!(some_of(&ids).split(' ').count(), ALERT_IDS);
        assert_eq!(some_of(&ids[..2]), "id0 id1");
        assert_eq!(some_of(&[]), "");
    }
}
