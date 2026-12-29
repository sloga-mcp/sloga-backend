use std::collections::{HashMap, HashSet};
use std::time::Duration;

// The retention policy (`SIZE_THRESHOLD`, `MAX_AGE`, `PERK_MAX_AGE`,
// `EXEMPT_SERVER_IDS`, `past_retention`) lives in `revolt_database`, shared
// with the message serializer that tells clients when a file will go.
use revolt_database::{
    iso8601_timestamp::Timestamp, past_retention, Database, EXEMPT_SERVER_IDS, MAX_AGE,
    PERK_RETENTION_DAYS, SIZE_THRESHOLD,
};
use revolt_models::v0::UserPerks;
use revolt_result::{ErrorType, Result};
use tokio::time::sleep;

use log::{info, warn};

/// Channel ids whose message attachments are never pruned: every channel of
/// each exempt server, threads and forum posts included. A server that no
/// longer exists is skipped; any other lookup error fails the run, so a
/// transient database error can never prune an exempt server's files.
async fn exempt_channel_ids(db: &Database, server_ids: &[&str]) -> Result<HashSet<String>> {
    let mut channels = HashSet::new();
    for server_id in server_ids {
        match db.fetch_server(server_id).await {
            Ok(server) => channels.extend(server.message_channel_ids(db).await?),
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(channels)
}

pub async fn task(db: Database, _: revolt_database::AMQP) -> Result<()> {
    loop {
        prune_once(db.clone(), Timestamp::now_utc()).await?;

        sleep(Duration::from_secs(60 * 60)).await; // run hourly
    }
}

/// One pass of the job, judging every age against the single instant `now`:
/// strip and mark deleted each large message attachment past its retention
/// window at `now`. Returns the ids of the files it marked deleted.
///
/// `task` passes the current time; the tests pass the instants around a
/// deadline.
async fn prune_once(db: Database, now: Timestamp) -> Result<Vec<String>> {
    // Candidate set is already narrowed by size + type + not-deleted in the query.
    let files = db.fetch_large_message_attachments(SIZE_THRESHOLD).await?;

    // Age is filtered here, not in the query: uploaded_at timestamps are
    // inconsistently serialised in the DB (same reason as prune_dangling_files).
    let expired: Vec<_> = files
        .into_iter()
        .filter(|file| {
            file.uploaded_at
                .is_some_and(|uploaded_at| now.duration_since(uploaded_at) > MAX_AGE)
        })
        .collect();

    if expired.is_empty() {
        return Ok(Vec::new());
    }

    // Uploaders who currently hold the upload perk keep their large
    // attachments for `PERK_MAX_AGE` instead. A missing or deleted
    // uploader has no perks and falls back to `MAX_AGE`.
    let uploader_ids: Vec<String> = expired
        .iter()
        .filter_map(|file| file.uploader_id.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let now_ms = now
        .duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64;
    let perk_uploaders: HashSet<String> = db
        .fetch_users(&uploader_ids)
        .await?
        .into_iter()
        .filter(|user| user.perks(now_ms) & UserPerks::UploadPerk as u32 != 0)
        .map(|user| user.id)
        .collect();

    let expired: Vec<_> = expired
        .into_iter()
        .filter(|file| {
            let age = file
                .uploaded_at
                .and_then(|uploaded_at| Duration::try_from(now.duration_since(uploaded_at)).ok())
                .unwrap_or_default();
            let has_perk = file
                .uploader_id
                .as_ref()
                .is_some_and(|id| perk_uploaders.contains(id));
            past_retention(age, has_perk)
        })
        .collect();

    // Build the set of channel ids belonging to exempt servers, threads
    // and forum posts included. Message attachments in these channels are
    // kept regardless of size/age. A lookup error aborts the run before
    // anything is pruned; `cron_task_wrapper` retries it after 60s.
    let exempt_channels = exempt_channel_ids(&db, EXEMPT_SERVER_IDS).await?;

    // Resolve each candidate's parent message → channel, in one query.
    let message_ids: Vec<String> = expired
        .iter()
        .filter_map(|file| file.used_for.as_ref().map(|used_for| used_for.id.clone()))
        .collect();
    let message_channel: HashMap<String, String> = db
        .fetch_messages_by_id(&message_ids)
        .await?
        .into_iter()
        .map(|message| (message.id, message.channel))
        .collect();

    let mut file_ids: Vec<String> = Vec::new();
    // Existing messages a file was stripped from, each once, in strip order.
    let mut stripped_messages: Vec<String> = Vec::new();
    for file in expired {
        if let Some(used_for) = &file.used_for {
            // Skip if the message still exists and lives in an exempt channel.
            // (A missing message means the attachment is orphaned → prune it.)
            if let Some(channel) = message_channel.get(&used_for.id) {
                if exempt_channels.contains(channel) {
                    continue;
                }
            } else {
                // No message owns this file — it may instead be claimed
                // against a PENDING scheduled-message row (attachments
                // are claimed at schedule time and only retargeted to a
                // real message at fire time). Pruning it would guarantee
                // a failed send, so leave it until the row fires or is
                // cancelled (which releases it into the normal sweep).
                if db.fetch_scheduled_message(&used_for.id).await.is_ok() {
                    continue;
                }
            }

            // 1. Strip the attachment from its parent message so clients stop
            //    referencing a blob that is about to disappear. The message (and
            //    its text) is left intact.
            db.remove_message_attachment(&used_for.id, &file.id).await?;

            if message_channel.contains_key(&used_for.id)
                && !stripped_messages.contains(&used_for.id)
            {
                stripped_messages.push(used_for.id.clone());
            }
        }

        file_ids.push(file.id);
    }

    // 2. Tell open clients what each stripped message holds now: once per
    //    message, after every strip of this pass, on the row as re-read.
    //    Best effort: a message deleted meanwhile is skipped, a failed
    //    re-read is logged, and neither stops the run. Whether the row may
    //    be announced at all is decided inside `publish_attachments_changed`.
    for message_id in &stripped_messages {
        match db.fetch_message(message_id).await {
            Ok(message) => message.publish_attachments_changed(&db).await,
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
            Err(error) => warn!(
                "Pruned attachments of message {message_id} but could not re-read it to tell clients: {error:?}"
            ),
        }
    }

    if !file_ids.is_empty() {
        // 3. Mark the files deleted; the file_deletion task removes the S3 blob,
        //    respecting hash de-duplication and the `reported` (moderation) hold.
        db.mark_attachments_as_deleted(&file_ids).await?;
        info!(
            "Pruned {} large message attachment(s) past retention (24h, {}d with the upload perk)",
            file_ids.len(),
            PERK_RETENTION_DAYS
        );
    }

    Ok(file_ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The pass reads this one only through `past_retention`
    use revolt_database::PERK_MAX_AGE;

    const HOUR: Duration = Duration::from_secs(60 * 60);
    const DAY: Duration = Duration::from_secs(60 * 60 * 24);

    #[test]
    fn perk_uploader_kept_at_three_days() {
        assert!(!past_retention(DAY * 3, true));
    }

    #[test]
    fn non_perk_uploader_pruned_at_25_hours() {
        assert!(past_retention(HOUR * 25, false));
    }

    #[test]
    fn perk_uploader_pruned_at_eight_days() {
        assert!(past_retention(DAY * 8, true));
    }

    #[test]
    fn perk_window_matches_retention_days() {
        assert_eq!(PERK_MAX_AGE, DAY * PERK_RETENTION_DAYS as u32);
        assert!(!past_retention(PERK_MAX_AGE, true));
        assert!(!past_retention(MAX_AGE, false));
    }

    // ---- Exempt servers -----------------------------------------------------
    //
    // `Server.channels` lists top-level channels only, so an exemption built
    // from it pruned the exempt server's thread and forum-post attachments.
    // Control: `exempt_channel_ids` extending with `server.channels`.

    use revolt_database::{Channel, DatabaseInfo, Server};

    const EX_SERVER: &str = "01W3BEXEMPTSERVER";
    const EX_CHANNEL: &str = "01W3BEXEMPTCHANNEL";
    const EX_THREAD: &str = "01W3BEXEMPTTHREAD";
    const EX_OTHER_SERVER: &str = "01W3BOTHERSERVER";
    const EX_OTHER_CHANNEL: &str = "01W3BOTHERCHANNEL";
    const EX_OTHER_THREAD: &str = "01W3BOTHERTHREAD";
    const EX_MISSING_SERVER: &str = "01W3BMISSINGSERVER";

    fn ex_server(id: &str, channel: &str) -> Server {
        Server {
            id: id.to_string(),
            owner: "01W3BOWNER".to_string(),
            name: "server".to_string(),
            description: None,
            channels: vec![channel.to_string()],
            categories: None,
            system_messages: None,
            roles: HashMap::new(),
            default_permissions: 0,
            icon: None,
            banner: None,
            flags: None,
            nsfw: false,
            analytics: false,
            discoverable: false,
            discovery_requested: false,
            allow_guests: false,
            boost_count: None,
            boost_tier: None,
            voice_region: None,
            afk_channel_id: None,
            afk_timeout: None,
            guest_voice_channel: None,
            owner_is_creator: None,
            protected_mode: false,
        }
    }

    fn ex_text_channel(id: &str, server: &str) -> Channel {
        Channel::TextChannel {
            id: id.to_string(),
            server: server.to_string(),
            name: "text".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: Default::default(),
            nsfw: false,
            spoiler: false,
            voice: None,
            slowmode: None,
            announcement: None,
            protected: false,
            protected_history: None,
            no_text: false,
        }
    }

    fn ex_thread(id: &str, server: &str, parent: &str) -> Channel {
        Channel::Thread {
            id: id.to_string(),
            server: server.to_string(),
            parent_channel: parent.to_string(),
            name: "thread".to_string(),
            creator: "01W3BOWNER".to_string(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: Channel::default_auto_archive_minutes(),
            locked: false,
            applied_tags: vec![],
        }
    }

    /// The exempt server's channel AND its thread are exempt; a server that
    /// does not exist is skipped rather than failing the run; another
    /// server's thread never leaks in.
    ///
    /// The fixture inserts raw documents: `Server::create` and
    /// `Channel::create_server_channel` mint their own ids, and fixed ids keep
    /// the expected set literal.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn exempt_channel_ids_include_threads_and_skip_missing_servers() {
        let db = DatabaseInfo::Reference.connect().await.expect("database");

        for (server, channel, thread) in [
            (EX_SERVER, EX_CHANNEL, EX_THREAD),
            (EX_OTHER_SERVER, EX_OTHER_CHANNEL, EX_OTHER_THREAD),
        ] {
            db.insert_server(&ex_server(server, channel))
                .await
                .expect("server");
            db.insert_channel(&ex_text_channel(channel, server))
                .await
                .expect("channel");
            db.insert_channel(&ex_thread(thread, server, channel))
                .await
                .expect("thread");
        }

        // The skip branch is only exercised if the lookup really is NotFound.
        let missing = db
            .fetch_server(EX_MISSING_SERVER)
            .await
            .expect_err("missing server must not resolve");
        assert!(
            matches!(missing.error_type, ErrorType::NotFound),
            "{missing:?}"
        );

        let exempt = exempt_channel_ids(&db, &[EX_SERVER, EX_MISSING_SERVER])
            .await
            .expect("a missing exempt server is skipped, not an error");

        assert_eq!(
            exempt,
            HashSet::from([EX_CHANNEL.to_string(), EX_THREAD.to_string()]),
            "W3B: the exempt set must hold the exempt server's channel and its thread, and nothing else"
        );
    }

    // ---- Fail-closed exemption, pinned on its text --------------------------
    //
    // Reference can only fail `fetch_server` with NotFound, so no behavioral
    // test can reach the "any other error" arm. Swallowing that error would
    // silently prune the exempt server's files again; these pin the text.

    /// The body of the function whose definition starts with `signature`,
    /// comment lines dropped and whitespace collapsed.
    fn fn_body(signature: &str) -> String {
        const SOURCE: &str = include_str!("prune_large_attachments.rs");
        let at = SOURCE.find(signature).expect("the function is defined");
        let open = at + SOURCE[at..].find('\u{7b}').expect("a body");
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        SOURCE[open..=close.expect("a closed body")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Only NotFound is skipped; every other lookup error is returned.
    #[test]
    fn exempt_channel_ids_fails_closed_on_lookup_errors() {
        let body = fn_body("async fn exempt_channel_ids(");

        assert_eq!(
            body.matches("ErrorType::NotFound) => continue").count(),
            1,
            "W3B-text: exactly one NotFound skip arm: {body}"
        );
        assert_eq!(
            body.matches("Err(error) => return Err(error)").count(),
            1,
            "W3B-text: every other lookup error must be returned: {body}"
        );
        assert!(
            !body.contains("Err(_)"),
            "W3B-text: no catch-all error arm: {body}"
        );
        assert!(
            !body.contains(".ok()"),
            "W3B-text: no `.ok()` in the exemption lookup: {body}"
        );
        assert!(
            !body.contains("if let Ok("),
            "W3B-text: no `if let Ok(` in the exemption lookup: {body}"
        );
    }

    /// The task propagates an exemption failure before it prunes anything.
    ///
    /// The pass moved out of `task` into `prune_once` (so a test can hand
    /// it the time), so the pinned call is looked for there, and `task` is
    /// pinned to run that pass with `?` and to strip nothing itself.
    #[test]
    fn task_propagates_exemption_errors_before_pruning() {
        let body = fn_body("async fn prune_once(");
        let call = "exempt_channel_ids(&db, EXEMPT_SERVER_IDS).await?;";

        assert_eq!(
            body.matches(call).count(),
            1,
            "W3B-text: the task must build the exempt set exactly once, with `?`: {body}"
        );
        let built = body.find(call).expect("counted above");
        let pruned = body
            .find("remove_message_attachment(")
            .expect("W3B-text: the task strips attachments");
        assert!(
            built < pruned,
            "W3B-text: the exempt set must be built before anything is pruned: {body}"
        );

        let task = fn_body("pub async fn task(");
        assert_eq!(
            task.matches("prune_once(db.clone(), Timestamp::now_utc()).await?;")
                .count(),
            1,
            "W3B-text: the task must run the pass once per round, with `?`: {task}"
        );
        for write in [
            "remove_message_attachment(",
            "mark_attachments_as_deleted(",
        ] {
            assert!(
                !task.contains(write),
                "W3B-text: the task must prune only through the pass: {task}"
            );
        }
    }

    /// The pass tells clients from one place, after the strips and before
    /// the files are marked deleted. (That it is after ALL of a message's
    /// strips is shown by behavior below: one update for two strips.)
    #[test]
    fn pass_announces_between_the_strips_and_the_deletion_mark() {
        let body = fn_body("async fn prune_once(");
        let announce = "message.publish_attachments_changed(&db).await";

        assert_eq!(
            body.matches(announce).count(),
            1,
            "the pass must announce from exactly one place: {body}"
        );
        let stripped = body
            .find("remove_message_attachment(")
            .expect("the pass strips attachments");
        let announced = body.find(announce).expect("counted above");
        let marked = body
            .find("mark_attachments_as_deleted(")
            .expect("the pass marks files deleted");
        assert!(
            stripped < announced && announced < marked,
            "the announcement must sit between the strips and the deletion mark: {body}"
        );
    }

    // ---- The pass, on the driver `TEST_DB` names ----------------------------
    //
    // `TEST_DB` must be set (REFERENCE or MONGODB): `DatabaseInfo::Test`
    // panics without it rather than reach the configured database. The
    // event tests also need Redis at `REDIS_URI`.

    #[allow(clippy::disallowed_methods)] // fixtures are stored directly
    mod pass {
        use super::*;

        use revolt_database::{
            events::client::EventV1, iso8601_timestamp::Duration as Span,
            large_attachment_deadline, large_attachment_deadline_exact,
            test_teardown::TestDatabaseGuard, AttachmentExpiry, File, FileUsedFor,
            FileUsedForType, HistoryWipe, Message, Metadata, PartialChannel, ProtectedHistory,
            User,
        };

        const LARGE: isize = SIZE_THRESHOLD as isize + 1;
        const UPLOADED: &str = "2026-03-01T10:15:30Z";
        const ORDINARY_SERVER: &str = "01BE2ORDINARYSERVER0000001";
        const SENTINEL: &str = "01BE2SENTINEL0000000000001";

        /// `(file id, expires_at)` of each file in a list
        type Dated = Vec<(String, Option<Timestamp>)>;

        fn at(text: &str) -> Timestamp {
            Timestamp::parse(text).expect("a timestamp")
        }

        fn after(at: Timestamp, span: Span) -> Timestamp {
            at.checked_add(span).expect("a representable time")
        }

        fn fresh_id() -> String {
            ulid::Ulid::new().to_string()
        }

        fn sorted(mut ids: Vec<String>) -> Vec<String> {
            ids.sort();
            ids
        }

        /// A fresh database on the driver `TEST_DB` names, in the harness
        /// name shape the guard drops when the test ends, panics included
        async fn test_db() -> (Database, TestDatabaseGuard) {
            let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
            let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
                .connect()
                .await
                .expect("test database");
            let guard = TestDatabaseGuard::arm(&db).await;
            (db, guard)
        }

        /// A stored user with or without the upload perk, checked the way
        /// the job reads it so the fixture cannot silently stop granting it
        async fn store_user(db: &Database, upload_perk: bool) -> String {
            let id = fresh_id();
            db.insert_user(&User {
                id: id.clone(),
                username: id.to_lowercase(),
                discriminator: "0001".to_string(),
                referral_count: Some(if upload_perk { 1_000 } else { 0 }),
                ..Default::default()
            })
            .await
            .expect("user");

            let stored = db
                .fetch_users(std::slice::from_ref(&id))
                .await
                .expect("users");
            assert_eq!(stored.len(), 1);
            assert_eq!(
                stored[0].perks(revolt_database::now_ms()) & UserPerks::UploadPerk as u32 != 0,
                upload_perk
            );
            id
        }

        async fn store_channel(db: &Database, server: &str) -> String {
            let id = fresh_id();
            db.insert_channel(&ex_text_channel(&id, server))
                .await
                .expect("channel");
            id
        }

        /// Store a captioned message by `author` in `channel` holding one
        /// file per `(size, uploaded_at)`, as (message id, file ids in order).
        ///
        /// The file ROWS name `author` as their uploader. The copies
        /// embedded in the message name nobody, so a perk the job finds can
        /// only have come from the row.
        async fn post(
            db: &Database,
            channel: &str,
            author: &str,
            files: &[(isize, Option<Timestamp>)],
        ) -> (String, Vec<String>) {
            let message_id = fresh_id();
            let mut embedded = Vec::new();
            for (size, uploaded_at) in files {
                let row = File {
                    id: fresh_id(),
                    tag: "attachments".to_string(),
                    filename: "video.mp4".to_string(),
                    hash: None,
                    uploaded_at: *uploaded_at,
                    uploader_id: Some(author.to_string()),
                    used_for: Some(FileUsedFor {
                        object_type: FileUsedForType::Message,
                        id: message_id.clone(),
                    }),
                    deleted: None,
                    reported: None,
                    metadata: Metadata::File,
                    content_type: "video/mp4".to_string(),
                    size: *size,
                    message_id: None,
                    user_id: None,
                    server_id: None,
                    object_id: None,
                };
                db.insert_attachment(&row).await.expect("file");
                embedded.push(File {
                    uploader_id: None,
                    ..row
                });
            }

            let file_ids = embedded.iter().map(|file| file.id.clone()).collect();
            db.insert_message(&Message {
                id: message_id.clone(),
                channel: channel.to_string(),
                author: author.to_string(),
                content: Some("caption".to_string()),
                attachments: Some(embedded),
                ..Default::default()
            })
            .await
            .expect("message");
            (message_id, file_ids)
        }

        async fn is_deleted(db: &Database, file_id: &str) -> bool {
            db.fetch_attachment_by_id(file_id)
                .await
                .expect("file row")
                .deleted
                == Some(true)
        }

        /// The ids of the files a stored message lists, in order
        async fn held(db: &Database, message_id: &str) -> Vec<String> {
            db.fetch_message(message_id)
                .await
                .expect("message")
                .attachments
                .unwrap_or_default()
                .into_iter()
                .map(|file| file.id)
                .collect()
        }

        /// Run `act` while subscribed to `topics`; what it returned, and
        /// every event published on those topics meanwhile, in order.
        ///
        /// A sentinel published after `act` ends the read, so an absent
        /// event is seen as absent without waiting it out, and a sentinel
        /// that never arrives fails the test instead of passing it.
        async fn events_during<T>(
            topics: &[&str],
            act: impl std::future::Future<Output = T>,
        ) -> (T, Vec<EventV1>) {
            use futures::StreamExt;

            let mut pubsub = redis_kiss::open_pubsub_connection()
                .await
                .expect("a Redis pubsub connection (REDIS_URI)");
            for topic in topics {
                pubsub.subscribe(*topic).await.expect("subscribe");
            }

            let result = act.await;

            let last = topics.last().expect("a topic").to_string();
            EventV1::MessageDelete {
                id: SENTINEL.to_string(),
                channel: last.clone(),
            }
            .p(last)
            .await;

            let mut events = Vec::new();
            let mut stream = pubsub.on_message();
            loop {
                let payload = tokio::time::timeout(Duration::from_secs(30), stream.next())
                    .await
                    .expect("the sentinel did not arrive (is Redis at REDIS_URI up?)")
                    .expect("the subscription ended");
                let event = redis_kiss::decode_payload::<EventV1>(&payload)
                    .expect("an undecodable payload on a channel topic");
                if matches!(&event, EventV1::MessageDelete { id, .. } if id == SENTINEL) {
                    break;
                }
                events.push(event);
            }
            (result, events)
        }

        /// `(message id, its attachments)` of each event, sorted by message
        /// id. Every event must be a `MessageUpdate` that lists attachments
        /// and marks no edit.
        fn attachment_updates(events: Vec<EventV1>) -> Vec<(String, Dated)> {
            let mut updates: Vec<(String, Dated)> = events
                .into_iter()
                .map(|event| match event {
                    EventV1::MessageUpdate {
                        id, data, clear, ..
                    } => {
                        assert_eq!(data.edited, None, "{id}");
                        assert_eq!(data.content, None, "{id}");
                        assert!(clear.is_empty(), "{id}: {clear:?}");
                        let files = data
                            .attachments
                            .expect("the update lists the attachments")
                            .into_iter()
                            .map(|file| (file.id, file.expires_at))
                            .collect();
                        (id, files)
                    }
                    other => panic!("unexpected event {other:?}"),
                })
                .collect();
            updates.sort_by(|a, b| a.0.cmp(&b.0));
            updates
        }

        /// Parity with the deadline clients are told: a file is pruned only
        /// once `now` is strictly after its exact deadline, not at it; a
        /// file with no deadline is never pruned; and the served value is
        /// never earlier than the exact one.
        ///
        /// Controls: `past_retention` using `>=` -> the file goes AT its
        /// deadline; the served value rounded down -> `served >= exact`.
        #[tokio::test]
        async fn a_file_is_pruned_only_after_its_exact_deadline() {
            let (db, _guard) = test_db().await;
            let plain = store_user(&db, false).await;
            let perk = store_user(&db, true).await;
            let channel = store_channel(&db, ORDINARY_SERVER).await;
            // The exempt server lists its channel, which is what the job reads
            let exempt_channel = fresh_id();
            db.insert_server(&ex_server(EXEMPT_SERVER_IDS[0], &exempt_channel))
                .await
                .expect("server");
            db.insert_channel(&ex_text_channel(&exempt_channel, EXEMPT_SERVER_IDS[0]))
                .await
                .expect("channel");

            let uploaded = Some(at(UPLOADED));
            let threshold = SIZE_THRESHOLD as isize;
            // (name, file id, exact deadline)
            let mut cases: Vec<(&str, String, Option<Timestamp>)> = Vec::new();
            for (name, channel, author, has_perk, size, uploaded_at, exempt) in [
                ("plain", &channel, &plain, false, LARGE, uploaded, false),
                ("perk", &channel, &perk, true, LARGE, uploaded, false),
                ("threshold", &channel, &plain, false, threshold, uploaded, false),
                ("undated", &channel, &plain, false, LARGE, None, false),
                ("exempt", &exempt_channel, &plain, false, LARGE, uploaded, true),
            ] {
                let (message_id, files) = post(&db, channel, author, &[(size, uploaded_at)]).await;
                let exact = large_attachment_deadline_exact(size, uploaded_at, has_perk, exempt);

                // What a client is told, from the stored row
                let message = db.fetch_message(&message_id).await.expect("message");
                let file = &message.attachments.as_ref().expect("attachments")[0];
                let served = AttachmentExpiry::for_message(&db, &message, None)
                    .await
                    .deadline(file);
                assert_eq!(
                    served,
                    large_attachment_deadline(size, uploaded_at, has_perk, exempt),
                    "{name}: the stored row gives the perk and exemption this test assumes"
                );
                assert_eq!(served.is_some(), exact.is_some(), "{name}");
                if let (Some(served), Some(exact)) = (served, exact) {
                    assert!(served >= exact, "{name}: {served:?} is before {exact:?}");
                    assert!(
                        served.duration_since(exact) < Span::minutes(1),
                        "{name}: {served:?} is a minute or more after {exact:?}"
                    );
                }

                cases.push((name, files[0].clone(), exact));
            }

            let plain_deadline = cases[0].2.expect("plain is dated");
            let perk_deadline = cases[1].2.expect("perk is dated");
            assert_eq!(plain_deadline, at("2026-03-02T10:15:30Z"));
            assert_eq!(
                perk_deadline,
                after(at(UPLOADED), Span::days(PERK_RETENTION_DAYS))
            );
            assert!(perk_deadline > plain_deadline);
            for (name, _, exact) in &cases[2..] {
                assert_eq!(*exact, None, "{name}");
            }

            let tick = Span::nanoseconds(1);
            let (plain_file, perk_file) = (cases[0].1.clone(), cases[1].1.clone());
            for (now, expected) in [
                (plain_deadline, vec![]),
                (after(plain_deadline, tick), vec![plain_file]),
                (perk_deadline, vec![]),
                (after(perk_deadline, tick), vec![perk_file]),
                (after(perk_deadline, Span::days(365)), vec![]),
            ] {
                let pruned = prune_once(db.clone(), now).await.expect("the pass");
                assert_eq!(pruned, expected, "pruned by the pass at {now:?}");

                for (name, file, exact) in &cases {
                    assert_eq!(
                        is_deleted(&db, file).await,
                        exact.is_some_and(|deadline| now > deadline),
                        "{name} at {now:?}, exact deadline {exact:?}"
                    );
                }
            }
        }

        /// The uploader's perk, read through the file row's `uploader_id`,
        /// keeps a large file past 24 hours and until the perk window ends.
        /// An uploader with no user row gets 24 hours.
        ///
        /// Control: the perk lookup dropped -> all three go at 25 hours.
        #[tokio::test]
        async fn a_perk_uploaders_file_survives_past_24_hours() {
            let (db, _guard) = test_db().await;
            let plain = store_user(&db, false).await;
            let perk = store_user(&db, true).await;
            let nobody = fresh_id();
            let channel = store_channel(&db, ORDINARY_SERVER).await;

            let uploaded = at(UPLOADED);
            let one = [(LARGE, Some(uploaded))];
            let (plain_message, plain_files) = post(&db, &channel, &plain, &one).await;
            let (perk_message, perk_files) = post(&db, &channel, &perk, &one).await;
            let (_, orphan_files) = post(&db, &channel, &nobody, &one).await;

            let pruned = prune_once(db.clone(), after(uploaded, Span::hours(25)))
                .await
                .expect("the pass");
            assert_eq!(
                sorted(pruned),
                sorted(vec![plain_files[0].clone(), orphan_files[0].clone()])
            );
            assert!(is_deleted(&db, &plain_files[0]).await);
            assert!(held(&db, &plain_message).await.is_empty());
            assert!(!is_deleted(&db, &perk_files[0]).await);
            assert_eq!(held(&db, &perk_message).await, perk_files);

            // The last instant of the perk window, then just past it
            let end = after(
                uploaded,
                Span::try_from(PERK_MAX_AGE).expect("the perk window"),
            );
            assert!(end > after(uploaded, Span::hours(25)));
            let pruned = prune_once(db.clone(), end).await.expect("the pass");
            assert_eq!(pruned, Vec::<String>::new());
            assert_eq!(held(&db, &perk_message).await, perk_files);

            let pruned = prune_once(db.clone(), after(end, Span::nanoseconds(1)))
                .await
                .expect("the pass");
            assert_eq!(pruned, perk_files);
            assert!(is_deleted(&db, &perk_files[0]).await);
            assert!(held(&db, &perk_message).await.is_empty());
        }

        /// After a pass, each message a file was taken from gets exactly
        /// one `MessageUpdate` listing what it still holds, a remaining
        /// large file keeping its `expires_at`; a message nothing was taken
        /// from gets none. Needs Redis at `REDIS_URI`.
        ///
        /// Controls: the announcement dropped -> no update; made before the
        /// strips -> the update still lists the pruned file; made after
        /// each strip -> two updates for the emptied message.
        #[tokio::test]
        async fn a_prune_publishes_one_update_per_message_listing_what_remains() {
            let (db, _guard) = test_db().await;
            let author = store_user(&db, false).await;
            let channel = store_channel(&db, ORDINARY_SERVER).await;

            let old = at(UPLOADED);
            let recent = after(old, Span::hours(20));
            let now = after(old, Span::hours(25));

            let (partly, partly_files) = post(
                &db,
                &channel,
                &author,
                &[(LARGE, Some(old)), (LARGE, Some(recent)), (1_000, Some(old))],
            )
            .await;
            let (emptied, emptied_files) = post(
                &db,
                &channel,
                &author,
                &[(LARGE, Some(old)), (LARGE, Some(old))],
            )
            .await;
            let (untouched, untouched_files) =
                post(&db, &channel, &author, &[(LARGE, Some(recent))]).await;

            let (pruned, events) = events_during(&[&channel], prune_once(db.clone(), now)).await;
            assert_eq!(
                sorted(pruned.expect("the pass")),
                sorted(vec![
                    partly_files[0].clone(),
                    emptied_files[0].clone(),
                    emptied_files[1].clone(),
                ])
            );

            // 20 hours after the upload, plus 24 hours, up to the minute
            let kept_deadline = large_attachment_deadline(LARGE, Some(recent), false, false);
            assert_eq!(kept_deadline, Some(at("2026-03-03T06:16:00Z")));

            let mut expected = vec![
                (
                    partly.clone(),
                    vec![
                        (partly_files[1].clone(), kept_deadline),
                        (partly_files[2].clone(), None),
                    ],
                ),
                (emptied.clone(), vec![]),
            ];
            expected.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(attachment_updates(events), expected);

            assert_eq!(held(&db, &partly).await, partly_files[1..].to_vec());
            assert!(held(&db, &emptied).await.is_empty());
            assert_eq!(held(&db, &untouched).await, untouched_files);
            assert!(!is_deleted(&db, &partly_files[1]).await);
            assert!(!is_deleted(&db, &untouched_files[0]).await);
        }

        /// A fresh text channel holding one message with one large file
        /// uploaded at `UPLOADED`, as (channel, message, file). With a
        /// history from `protect` (given the message id) the channel is
        /// then protected with it.
        async fn large_file_row(
            db: &Database,
            author: &str,
            protect: impl FnOnce(&str) -> Option<ProtectedHistory>,
        ) -> (String, String, String) {
            let channel = store_channel(db, ORDINARY_SERVER).await;
            let (message, files) = post(db, &channel, author, &[(LARGE, Some(at(UPLOADED)))]).await;

            if let Some(history) = protect(&message) {
                db.update_channel(
                    &channel,
                    &PartialChannel {
                        protected: Some(true),
                        protected_history: Some(Box::new(history)),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("protect");
            }

            (channel, message, files[0].clone())
        }

        /// A file pruned from a row its protected channel does not serve (a
        /// requested wipe; a stray above the boundary) is still stripped
        /// and marked deleted, but no `MessageUpdate` is published for it.
        /// A served row pruned in the same pass gets its update: that is
        /// the positive control. Needs Redis at `REDIS_URI`.
        ///
        /// The check itself lives in `Message::publish_attachments_changed`;
        /// control: dropped there -> two extra updates.
        #[tokio::test]
        async fn a_prune_publishes_nothing_for_a_row_its_channel_does_not_serve() {
            let (db, _guard) = test_db().await;
            let author = store_user(&db, false).await;

            let wiping = large_file_row(&db, &author, |id: &str| {
                Some(ProtectedHistory {
                    boundary: id.to_string(),
                    wipe: HistoryWipe::Requested {
                        at: Timestamp::UNIX_EPOCH,
                        by: author.clone(),
                    },
                })
            })
            .await;
            let stray = large_file_row(&db, &author, |_: &str| {
                Some(ProtectedHistory {
                    boundary: ulid::Ulid::from_parts(0, 1).to_string(),
                    wipe: HistoryWipe::None,
                })
            })
            .await;
            let served = large_file_row(&db, &author, |_: &str| None).await;

            let now = after(at(UPLOADED), Span::hours(25));
            let (pruned, events) = events_during(
                &[&wiping.0, &stray.0, &served.0],
                prune_once(db.clone(), now),
            )
            .await;

            assert_eq!(
                sorted(pruned.expect("the pass")),
                sorted(vec![wiping.2.clone(), stray.2.clone(), served.2.clone()])
            );
            for (channel, message, file) in [&wiping, &stray, &served] {
                assert!(is_deleted(&db, file).await, "{channel}");
                assert!(held(&db, message).await.is_empty(), "{channel}");
            }

            assert_eq!(
                attachment_updates(events),
                vec![(served.1.clone(), vec![])],
                "an update for an unserved row, or none for the served one"
            );
        }
    }
}
