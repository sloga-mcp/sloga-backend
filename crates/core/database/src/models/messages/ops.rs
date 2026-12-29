use std::collections::HashMap;
use std::time::SystemTime;
use revolt_result::Result;

use crate::{
    AppendMessage, FieldsMessage, Message, MessageQuery, PartialMessage, ProtectedReadView,
};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The device the files of `message` must have been uploaded from: the
/// sending device of its ciphertext payload. The send gate binds the
/// caller's session to that device before the message is built, and a
/// protected row always carries a payload. One without it claims nothing.
fn blob_claim_device(message: &Message) -> Result<&str> {
    message
        .encrypted
        .as_ref()
        .map(|payload| payload.sender_device_id.as_str())
        .ok_or_else(|| create_error!(ProtectedBlobInvalid))
}

/// The first message id of the millisecond `since` falls in, so comparing an
/// id against it asks "written at or after `since`". A time before the epoch
/// reads as the epoch.
fn first_id_at(since: SystemTime) -> String {
    let ms = since
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);

    ulid::Ulid::from_parts(u64::try_from(ms).unwrap_or(u64::MAX), 0).to_string()
}

/// How far past the read pointer an unread summary looks before it gives up.
/// The reader's own messages are skipped, so without this bound a channel
/// full of them would be walked to its end on every connect. Ten caps' worth
/// only undercounts a tail holding more than that many of the reader's own
/// messages, and those clear on their next read or send.
pub const UNREAD_SCAN_WINDOW: u32 = revolt_models::v0::UNREAD_COUNT_CAP * 10;

/// What a channel's unread tail looks like, for the sidebar badge.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnreadSummary {
    /// Messages after the read pointer, saturating at `UNREAD_COUNT_CAP`
    pub count: u32,
    /// Whether any of them carries an attachment
    pub attachments: bool,
}

/// Reply count and newest message of one thread (a forum post or a thread)
///
/// Computed from the messages themselves on every call, nothing is stored,
/// so it stays exact under every delete path. System messages are NOT
/// excluded: filtering on `system` would force a document fetch, while
/// `channel` + `_id` alone are covered by the `{channel, _id}` index.
/// System messages in threads are rare and count as activity.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ThreadStats {
    /// Thread (channel) id
    pub channel: String,
    /// Messages in the thread other than its starter (the message whose id equals the thread id)
    pub replies: u32,
    /// Id of the newest message in the thread, including the starter; None if the thread has no messages
    pub last_message_id: Option<String>,
}

#[async_trait]
pub trait AbstractMessages: Sync + Send {
    /// Insert a new message into the database
    ///
    /// A message with `blob_ids` (S3, protected channels only) claims those
    /// blobs in the same write. A malformed list or a claim miss is
    /// `ProtectedBlobInvalid` and nothing is stored or claimed. No rollout
    /// flag is read.
    async fn insert_message(&self, message: &Message) -> Result<()>;

    /// Fetch a message by its id
    async fn fetch_message(&self, id: &str) -> Result<Message>;

    /// Fetch multiple messages by given query
    async fn fetch_messages(&self, query: MessageQuery) -> Result<Vec<Message>>;

    /// Fetch the messages of `query` that a read judged by `view` serves
    /// (design 7.5 "S4", S4-PA-15), for the history, search and pinned reads
    ///
    /// On a protected channel the query itself carries the servable
    /// predicate: a row carrying `encrypted`, or, while the channel has a
    /// boundary B and is not wiped, a row with `_id <= B`. On MongoDB that is
    /// `{ $or: [{ encrypted: { $ne: null } }, { _id: { $lte: B } }] }` (the
    /// second arm only with a boundary and no wipe), the exact complement of
    /// the wipe job's `encrypted: null`; the Reference driver tests
    /// `Message::is_servable`. The limit counts only those rows, so a page is
    /// full unless the history is exhausted. A content search
    /// (`filter.query`) on a protected channel answers nothing without
    /// reading a row (O-12). With an unprotected view this is
    /// `fetch_messages`.
    async fn fetch_servable_messages(
        &self,
        query: MessageQuery,
        view: &ProtectedReadView,
    ) -> Result<Vec<Message>>;

    /// Fetch multiple messages by given IDs
    async fn fetch_messages_by_id(&self, ids: &[String]) -> Result<Vec<Message>>;

    /// Update a given message with new information
    async fn update_message(&self, id: &str, message: &PartialMessage, remove: Vec<FieldsMessage>) -> Result<()>;

    /// Append information to a given message
    async fn append_message(&self, id: &str, append: &AppendMessage) -> Result<()>;

    /// Remove a single attachment (by file id) from a message's embedded attachment list.
    /// Idempotent: succeeds even if the message or attachment no longer exists.
    async fn remove_message_attachment(&self, message_id: &str, file_id: &str) -> Result<()>;

    /// Pull the file `file_id` from the `forwarded.attachments` of every
    /// message that carries it, returning the `(channel, message)` ids
    /// touched, sorted. Nothing else on the message changes: `edited` is not
    /// set and a plain `attachments` entry with the same id is left alone.
    /// No event is published.
    ///
    /// A forward mints new file ids for its copies, so pass the copy's id
    /// (found by hash), not the source attachment's.
    async fn remove_forwarded_attachment(&self, file_id: &str) -> Result<Vec<(String, String)>>;

    /// Add a new reaction to a message
    async fn add_reaction(&self, id: &str, emoji: &str, user: &str) -> Result<()>;

    /// Remove a reaction from a message
    async fn remove_reaction(&self, id: &str, emoji: &str, user: &str) -> Result<()>;

    /// Remove reaction from a message
    async fn clear_reaction(&self, id: &str, emoji: &str) -> Result<()>;

    /// Count published (Crossposted-flagged) messages in a channel whose id
    /// is at or after `min_id` — drives the durable per-channel hourly
    /// publish cap. `channel` + `_id` lead the predicate so the flag bit
    /// filter only scans one hour of one channel.
    async fn count_crossposts_since(&self, channel: &str, min_id: &str) -> Result<usize>;

    /// Count the messages `author` sent at or after `cutoff_id` (a ULID, so
    /// the string compare is a time compare) outside `exclude_channels`.
    ///
    /// Used by the daily anti-spam scan to measure a new account's public
    /// activity: the caller passes the account's DM channels as the
    /// exclusions. On MongoDB the count is hinted onto the `author` index,
    /// which stops the planner walking the `_id` range of every message sent
    /// since the cutoff.
    async fn count_author_messages_since(
        &self,
        author: &str,
        cutoff_id: &str,
        exclude_channels: &[String],
    ) -> Result<u64>;

    /// Summarise the messages sitting after a user's read pointer in a channel:
    /// how many there are (stopping at `UNREAD_COUNT_CAP`) and whether any of
    /// them carries an attachment. `after_id` is exclusive; `None` means the
    /// channel was never acknowledged, so everything counts. Messages `user`
    /// wrote themselves never count: the client leaves them out of the live
    /// count too, so a reload shows the same number. `channel` + `_id` lead
    /// the predicate and the scan stops after `UNREAD_SCAN_WINDOW` entries, so
    /// the cost per channel stays bounded however long the tail is.
    async fn summarise_unread(
        &self,
        channel: &str,
        after_id: Option<&str>,
        user: &str,
    ) -> Result<UnreadSummary>;

    /// Reply counts and newest message ids for the given threads, one entry per id in `channel_ids` (order not guaranteed)
    ///
    /// Every requested id gets an entry, even one with no messages at all
    /// (`replies: 0`, `last_message_id: None`); a repeated id gets a single
    /// entry. System messages are NOT excluded, so the query stays covered
    /// by the `{channel, _id}` index; see [`ThreadStats`].
    async fn fetch_thread_stats(&self, channel_ids: &[String]) -> Result<Vec<ThreadStats>>;

    /// Delete a message from the database by its id
    ///
    /// No cascade: `Message::delete` marks the message's protected blobs
    /// before this call.
    async fn delete_message(&self, id: &str) -> Result<()>;

    /// Delete messages from a channel by their ids and corresponding channel id
    ///
    /// No cascade: `Message::bulk_delete` marks the messages' protected blobs
    /// before this call, all of them in one call.
    async fn delete_messages(&self, channel: &str, ids: &[String]) -> Result<()>;

    /// Delete all messages from a specific author in a server from a certain ULID onwards.
    /// If the scan of matching messages fails, this returns an error before anything is
    /// marked or deleted.
    ///
    /// The protected blobs of those messages are marked `Deleted { MessageGone }`
    /// once the rows are gone, never before: a mark is final, and a delete
    /// that failed after it would leave messages whose files are destroyed.
    /// A mark that fails is reported and does not fail the call; the
    /// reconciler removes blobs left attached to a deleted message.
    async fn delete_messages_by_author_since(
        &self,
        channels: &[String],
        author: &str,
        since: SystemTime
    ) -> Result<HashMap<String, Vec<String>>>;

    /// Up to `limit` `(channel, message id)` pairs of the messages `author`
    /// wrote in `channels` at or after `since`, oldest first
    ///
    /// The lower bound is the first id of `since`'s millisecond, so a message
    /// written in that same millisecond is included. `limit` is clamped to
    /// at least 1. Nothing is deleted.
    ///
    /// On MongoDB the read is hinted onto the `author` index, which bounds it
    /// by the author's own messages. A row that does not read back fails the
    /// call: an empty answer must only ever mean nothing is left.
    async fn fetch_message_ids_by_author_since(
        &self,
        channels: &[String],
        author: &str,
        since: SystemTime,
        limit: usize,
    ) -> Result<Vec<(String, String)>>;

    /// Delete every message of a user
    ///
    /// Their protected blobs are marked `Deleted { MessageGone }` once the
    /// rows are gone, as in `delete_messages_by_author_since`.
    async fn delete_messages_by_user(&self, user_id: &str) -> Result<()>;

    /// One batch of the `history_wipes` job (design 7.5 "S4"): the plaintext
    /// rows of `channel` with an id at or below `boundary`, oldest first, at
    /// most `limit` of them
    ///
    /// The filter is `{ channel, _id: { $lte: boundary }, encrypted: null }`.
    /// On MongoDB `encrypted: null` matches a missing field and an explicit
    /// null, exactly the rows that decode to `encrypted: None`; the Reference
    /// driver tests `encrypted.is_none()`. A row carrying `encrypted` is never
    /// returned, whatever its id. Ids compare as strings (ULIDs sort by time).
    ///
    /// Sorted by `_id` ascending, so a job that stopped between this read and
    /// the delete resumes on the same rows. `limit` is clamped to at least 1
    /// and a row that does not decode fails the call instead of being skipped:
    /// an empty answer must only ever mean nothing is left to wipe.
    async fn fetch_history_wipe_batch(
        &self,
        channel: &str,
        boundary: &str,
        limit: i64,
    ) -> Result<Vec<Message>>;

    /// Delete the listed plaintext rows of `channel` at or below `boundary`;
    /// returns how many went
    ///
    /// Scoped to `channel`, `_id <= boundary` AND `encrypted: null` as well as
    /// to the ids, so a wrong id list can never delete a row carrying
    /// `encrypted`, a row above the boundary or another channel's row. Ids
    /// compare as strings, as in `fetch_history_wipe_batch`, so an empty
    /// boundary deletes nothing. No cascade: attachments, polls, softres
    /// sheets and unread mentions are the caller's (the `history_wipes` job).
    async fn delete_messages_by_ids(
        &self,
        channel: &str,
        boundary: &str,
        ids: &[String],
    ) -> Result<u64>;

    /// Id of the newest row of `channel`, encrypted or not; None when it has none
    async fn fetch_newest_message_id(&self, channel: &str) -> Result<Option<String>>;
}

#[cfg(test)]
mod tests {
    use crate::{Message, PartialMessage};
    use revolt_models::v0;

    /// Minimal attachment — only its presence matters to the unread summary.
    fn attachment_file(seed: u64) -> crate::File {
        crate::File {
            id: format!("01FILE{seed:021}"),
            tag: "attachments".to_string(),
            filename: "note.txt".to_string(),
            hash: None,
            uploaded_at: None,
            uploader_id: None,
            used_for: None,
            deleted: None,
            reported: None,
            metadata: crate::Metadata::File,
            content_type: "text/plain".to_string(),
            size: 1,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        }
    }

    /// Whoever is reading the channel in the unread-summary tests. Not the
    /// author of the fixture messages, so every one of them counts.
    const READER: &str = "01READER00000000000000000000";

    fn button(id: &str) -> v0::Component {
        v0::Component::Button {
            custom_id: id.to_string(),
            label: "Click".to_string(),
            style: v0::ButtonStyle::Primary,
            disabled: false,
        }
    }

    #[tokio::test]
    async fn components_survive_insert_and_partial_update() {
        database_test!(|db| async move {
            let message = Message {
                id: "01MESSAGE000000000000000000".to_string(),
                channel: "01CHANNEL000000000000000000".to_string(),
                author: "01BOT0000000000000000000000".to_string(),
                content: Some("pick one".to_string()),
                components: Some(vec![v0::ActionRow {
                    components: vec![button("a")],
                }]),
                ..Default::default()
            };
            db.insert_message(&message).await.unwrap();

            let fetched = db.fetch_message(&message.id).await.unwrap();
            assert_eq!(fetched.components, message.components);

            // A components-carrying partial must not silently drop the
            // field on either driver (component edit-responses depend on
            // update_message fanning the new rows out).
            let partial = PartialMessage {
                components: Some(vec![v0::ActionRow {
                    components: vec![button("b"), button("c")],
                }]),
                ..Default::default()
            };
            db.update_message(&message.id, &partial, vec![])
                .await
                .unwrap();

            let updated = db.fetch_message(&message.id).await.unwrap();
            assert_eq!(updated.components, partial.components);
            assert_eq!(
                updated.content, message.content,
                "unrelated fields must be untouched"
            );
        });
    }

    #[tokio::test]
    async fn count_crossposts_since_scopes_by_channel_time_and_flag() {
        database_test!(|db| async move {
            use revolt_models::v0::MessageFlags;
            let crossposted = 1_u32 << (MessageFlags::Crossposted as u32);
            let is_crosspost = 1_u32 << (MessageFlags::IsCrosspost as u32);

            let channel = "01CHANXPOST0000000000000001";
            let other_channel = "01CHANXPOST0000000000000002";

            // `rand` keeps ids unique even when two rows share a timestamp.
            let mk = |ms: u64, rand: u128, flags: Option<u32>, chan: &str| Message {
                id: ulid::Ulid::from_parts(ms, rand).to_string(),
                channel: chan.to_string(),
                author: "01USER000000000000000000000".to_string(),
                content: Some("published".to_string()),
                flags,
                ..Default::default()
            };

            // 12 published messages at ms 2000, 3000 .. 13000 in the channel.
            for i in 0..12u64 {
                db.insert_message(&mk(2_000 + i * 1_000, 1, Some(crossposted), channel))
                    .await
                    .unwrap();
            }
            // An OLD published message before the window.
            db.insert_message(&mk(500, 2, Some(crossposted), channel))
                .await
                .unwrap();
            // A non-published message in-window (no Crossposted flag).
            db.insert_message(&mk(2_500, 3, None, channel))
                .await
                .unwrap();
            // A delivered crosspost copy (IsCrosspost, NOT Crossposted) must
            // not count toward the source's publish cap.
            db.insert_message(&mk(2_600, 4, Some(is_crosspost), channel))
                .await
                .unwrap();
            // A published message in another channel must not leak in.
            db.insert_message(&mk(3_000, 5, Some(crossposted), other_channel))
                .await
                .unwrap();

            // Window lower bound at ms 1000 catches all 12 (>10 → cap tripped).
            let min_id = ulid::Ulid::from_parts(1_000, 0).to_string();
            assert_eq!(
                db.count_crossposts_since(channel, &min_id).await.unwrap(),
                12
            );

            // A tighter lower bound drops the earliest publishes from the count.
            let tighter = ulid::Ulid::from_parts(8_000, 0).to_string();
            assert_eq!(
                db.count_crossposts_since(channel, &tighter).await.unwrap(),
                6
            );
        });
    }

    /// The daily anti-spam scan's public-activity count: only the author's
    /// messages, only from the cutoff on, never in an excluded channel.
    #[tokio::test]
    async fn count_author_messages_since_scopes_by_author_time_and_channel() {
        database_test!(|db| async move {
            let author = "01SPAMAUTHOR00000000000000";
            let other = "01OTHERAUTHOR0000000000000";
            let c1 = "01CHANSPAM0000000000000001";
            let c2 = "01CHANSPAM0000000000000002";
            let c3 = "01CHANSPAM0000000000000003";

            // `rand` keeps ids unique even when two rows share a timestamp.
            let mk = |ms: u64, rand: u128, chan: &str, by: &str| Message {
                id: ulid::Ulid::from_parts(ms, rand).to_string(),
                channel: chan.to_string(),
                author: by.to_string(),
                content: Some("hello".to_string()),
                ..Default::default()
            };
            let cutoff = ulid::Ulid::from_parts(1_000, 0).to_string();

            let rows = [
                // From the cutoff on: two in c1, three in c2, one in c3.
                mk(2_000, 1, c1, author),
                mk(3_000, 2, c1, author),
                mk(2_000, 3, c2, author),
                mk(4_000, 4, c2, author),
                mk(5_000, 5, c2, author),
                mk(6_000, 6, c3, author),
                // Exactly at the cutoff: the bound is inclusive.
                mk(1_000, 0, c3, author),
                // Before the cutoff, in channels that are counted.
                mk(500, 7, c2, author),
                mk(999, 8, c3, author),
                // Someone else, after the cutoff, in a counted channel.
                mk(2_500, 9, c2, other),
            ];
            for row in &rows {
                db.insert_message(row).await.unwrap();
            }

            let count = |by: &'static str, since: String, exclude: Vec<&'static str>| {
                let db = db.clone();
                async move {
                    let exclude: Vec<String> = exclude.into_iter().map(str::to_string).collect();
                    db.count_author_messages_since(by, &since, &exclude)
                        .await
                        .unwrap()
                }
            };

            // c1 stands in for the account's DMs: excluded, c2 + c3 remain.
            assert_eq!(count(author, cutoff.clone(), vec![c1]).await, 5);
            assert_eq!(count(author, cutoff.clone(), vec![]).await, 7);
            assert_eq!(count(author, cutoff.clone(), vec![c1, c2, c3]).await, 0);
            assert_eq!(count(other, cutoff.clone(), vec![]).await, 1);
            assert_eq!(
                count("01NOBODY000000000000000000", cutoff.clone(), vec![]).await,
                0
            );

            // A later cutoff drops the earlier messages: c2 at 5_000, c3 at 6_000.
            let later = ulid::Ulid::from_parts(4_500, 0).to_string();
            assert_eq!(count(author, later, vec![c1]).await, 2);
        });
    }

    #[tokio::test]
    async fn summarise_unread_scopes_by_channel_and_read_pointer() {
        database_test!(|db| async move {
            use revolt_models::v0::UNREAD_COUNT_CAP;

            let channel = "01CHANUNREAD0000000000000001";
            let other_channel = "01CHANUNREAD0000000000000002";

            let mk = |ms: u64, rand: u128, chan: &str, attachment: bool| Message {
                id: ulid::Ulid::from_parts(ms, rand).to_string(),
                channel: chan.to_string(),
                author: "01USER000000000000000000000".to_string(),
                content: Some("hello".to_string()),
                attachments: attachment.then(|| vec![attachment_file(ms)]),
                ..Default::default()
            };

            // Five plain messages at ms 1000, 2000 .. 5000.
            for i in 0..5u64 {
                db.insert_message(&mk(1_000 + i * 1_000, 1, channel, false))
                    .await
                    .unwrap();
            }
            // Another channel's traffic must not leak in.
            db.insert_message(&mk(3_000, 9, other_channel, true))
                .await
                .unwrap();

            // No read pointer — everything in the channel counts.
            let all = db.summarise_unread(channel, None, READER).await.unwrap();
            assert_eq!(all.count, 5);
            assert!(!all.attachments);

            // The pointer is exclusive: acking ms 3000 leaves 4000 and 5000.
            let pointer = ulid::Ulid::from_parts(3_000, 1).to_string();
            let tail = db
                .summarise_unread(channel, Some(&pointer), READER)
                .await
                .unwrap();
            assert_eq!(tail.count, 2);
            assert!(!tail.attachments);

            // An attachment anywhere in the tail raises the flag, and one
            // before the pointer does not.
            db.insert_message(&mk(500, 2, channel, true)).await.unwrap();
            db.insert_message(&mk(4_500, 3, channel, true))
                .await
                .unwrap();
            assert!(
                db.summarise_unread(channel, Some(&pointer), READER)
                    .await
                    .unwrap()
                    .attachments
            );
            let late = ulid::Ulid::from_parts(4_600, 0).to_string();
            assert!(
                !db.summarise_unread(channel, Some(&late), READER)
                    .await
                    .unwrap()
                    .attachments
            );

            // The count saturates rather than walking the whole tail.
            let deep = "01CHANUNREAD0000000000000003";
            for i in 0..(UNREAD_COUNT_CAP as u64 + 5) {
                db.insert_message(&mk(10_000 + i, 1, deep, false))
                    .await
                    .unwrap();
            }
            assert_eq!(
                db.summarise_unread(deep, None, READER).await.unwrap().count,
                UNREAD_COUNT_CAP
            );
        });
    }

    #[tokio::test]
    async fn summarise_unread_skips_the_readers_own_messages() {
        database_test!(|db| async move {
            let channel = "01CHANUNREAD0000000000000004";
            let other = "01OTHERAUTHOR0000000000000";

            let mk = |ms: u64, author: &str, attachment: bool| Message {
                id: ulid::Ulid::from_parts(ms, 1).to_string(),
                channel: channel.to_string(),
                author: author.to_string(),
                content: Some("hello".to_string()),
                attachments: attachment.then(|| vec![attachment_file(ms)]),
                ..Default::default()
            };

            // Past the pointer: two of someone else's, then two of the
            // reader's own, one of which carries the only attachment.
            db.insert_message(&mk(1_000, other, false)).await.unwrap();
            db.insert_message(&mk(2_000, other, false)).await.unwrap();
            db.insert_message(&mk(3_000, READER, true)).await.unwrap();
            db.insert_message(&mk(4_000, READER, false)).await.unwrap();

            let summary = db.summarise_unread(channel, None, READER).await.unwrap();
            assert_eq!(summary.count, 2, "only the other author's messages count");
            assert!(
                !summary.attachments,
                "an attachment on the reader's own message raises no flag"
            );

            // The same tail read by someone else counts everything.
            let theirs = db.summarise_unread(channel, None, other).await.unwrap();
            assert_eq!(theirs.count, 2, "the other author's own two drop out");
            assert!(theirs.attachments);
            let bystander = db
                .summarise_unread(channel, None, "01BYSTANDER000000000000000")
                .await
                .unwrap();
            assert_eq!(bystander.count, 4);

            // A tail made only of the reader's own messages is empty.
            let pointer = ulid::Ulid::from_parts(2_000, 1).to_string();
            assert_eq!(
                db.summarise_unread(channel, Some(&pointer), READER)
                    .await
                    .unwrap(),
                Default::default()
            );
        });
    }

    #[tokio::test]
    async fn summarise_unread_caps_count_and_scan_around_own_messages() {
        database_test!(|db| async move {
            use super::UNREAD_SCAN_WINDOW;
            use revolt_models::v0::UNREAD_COUNT_CAP;

            let other = "01OTHERAUTHOR0000000000000";
            let mk = |ms: u64, chan: &str, author: &str| Message {
                id: ulid::Ulid::from_parts(ms, 1).to_string(),
                channel: chan.to_string(),
                author: author.to_string(),
                content: Some("hello".to_string()),
                ..Default::default()
            };

            // The cap applies to the other author's messages, not to the raw
            // tail: every third message is the reader's own, and there are
            // still more than a cap's worth of the rest.
            let mixed = "01CHANUNREAD0000000000000005";
            for i in 0..(UNREAD_COUNT_CAP as u64 * 2) {
                let author = if i % 3 == 0 { READER } else { other };
                db.insert_message(&mk(1_000 + i, mixed, author))
                    .await
                    .unwrap();
            }
            assert_eq!(
                db.summarise_unread(mixed, None, READER)
                    .await
                    .unwrap()
                    .count,
                UNREAD_COUNT_CAP
            );

            // Own messages ahead of a single foreign one still let it count.
            let ahead = "01CHANUNREAD0000000000000006";
            for i in 0..20u64 {
                db.insert_message(&mk(5_000 + i, ahead, READER))
                    .await
                    .unwrap();
            }
            db.insert_message(&mk(6_000, ahead, other)).await.unwrap();
            assert_eq!(
                db.summarise_unread(ahead, None, READER)
                    .await
                    .unwrap()
                    .count,
                1
            );

            // The scan is bounded: a foreign message sitting behind a whole
            // window of the reader's own is not reached, by design.
            let deep = "01CHANUNREAD0000000000000007";
            for i in 0..(UNREAD_SCAN_WINDOW as u64) {
                db.insert_message(&mk(10_000 + i, deep, READER))
                    .await
                    .unwrap();
            }
            db.insert_message(&mk(20_000, deep, other)).await.unwrap();
            assert_eq!(
                db.summarise_unread(deep, None, READER).await.unwrap().count,
                0,
                "the scan stops after UNREAD_SCAN_WINDOW messages"
            );
        });
    }

    /// The read behind the guest removal: only the author's messages, only
    /// in the listed channels, only from `since` on, oldest first, at most
    /// `limit` of them, and nothing deleted.
    #[tokio::test]
    async fn fetch_message_ids_by_author_since_scopes_orders_and_limits() {
        database_test!(|db| async move {
            use std::time::{Duration, SystemTime};

            let author = "01IDSAUTHOR000000000000000";
            let other = "01OTHERAUTHOR0000000000000";
            let chan_a = "01CHANIDS00000000000000001";
            let chan_b = "01CHANIDS00000000000000002";
            let chan_c = "01CHANIDS00000000000000003";
            let since = SystemTime::UNIX_EPOCH + Duration::from_millis(1_000);

            let mk = |ms: u64, rand: u128, chan: &str, by: &str| Message {
                id: ulid::Ulid::from_parts(ms, rand).to_string(),
                channel: chan.to_string(),
                author: by.to_string(),
                content: Some("hello".to_string()),
                ..Default::default()
            };

            // In the millisecond of `since`, at both ends of it: the bound
            // is the start of that millisecond.
            let at_since_first = mk(1_000, 0, chan_a, author);
            let at_since_last = mk(1_000, u128::MAX >> 48, chan_b, author);
            let hit_a = mk(2_000, 1, chan_a, author);
            let hit_b = mk(2_500, 2, chan_b, author);
            let hit_a_late = mk(3_000, 3, chan_a, author);
            // Before `since`, by someone else, and in a channel not passed in.
            let early = mk(999, 4, chan_a, author);
            let other_author = mk(2_000, 5, chan_a, other);
            let unlisted = mk(2_000, 6, chan_c, author);

            let hits = [&at_since_first, &at_since_last, &hit_a, &hit_b, &hit_a_late];
            let controls = [&early, &other_author, &unlisted];
            // Stored newest first, so the order of the answer is the op's.
            for message in hits.iter().rev().chain(controls.iter()) {
                db.insert_message(message).await.unwrap();
            }

            let listed = [chan_a.to_string(), chan_b.to_string()];
            let expected: Vec<(String, String)> = hits
                .iter()
                .map(|message| (message.channel.clone(), message.id.clone()))
                .collect();

            let all = db
                .fetch_message_ids_by_author_since(&listed, author, since, 100)
                .await
                .unwrap();
            assert_eq!(all, expected, "the author's rows in the listed channels, oldest first");

            let two = db
                .fetch_message_ids_by_author_since(&listed, author, since, 2)
                .await
                .unwrap();
            assert_eq!(two, expected[..2].to_vec(), "the two oldest");

            let clamped = db
                .fetch_message_ids_by_author_since(&listed, author, since, 0)
                .await
                .unwrap();
            assert_eq!(clamped, expected[..1].to_vec(), "a limit of 0 reads one row");

            let later = SystemTime::UNIX_EPOCH + Duration::from_millis(2_600);
            let late = db
                .fetch_message_ids_by_author_since(&listed, author, later, 100)
                .await
                .unwrap();
            assert_eq!(late, expected[4..].to_vec(), "a later bound drops the earlier rows");

            let by_other = db
                .fetch_message_ids_by_author_since(&listed, other, since, 100)
                .await
                .unwrap();
            assert_eq!(
                by_other,
                vec![(chan_a.to_string(), other_author.id.clone())],
                "another author's rows are their own"
            );

            let nowhere = db
                .fetch_message_ids_by_author_since(&[], author, since, 100)
                .await
                .unwrap();
            assert!(nowhere.is_empty(), "no channels, no rows: {nowhere:?}");

            for message in hits.iter().chain(controls.iter()) {
                assert!(
                    db.fetch_message(&message.id).await.is_ok(),
                    "the read deleted {}",
                    message.id
                );
            }
        });
    }

    /// The ban purge removes only the author's messages in the listed channels
    /// from `since` onwards, reports them per channel, and marks only their
    /// attachments deleted.
    #[tokio::test]
    async fn delete_messages_by_author_since_scopes_and_marks_attachments() {
        database_test!(|db| async move {
            use revolt_result::ErrorType;
            use std::collections::HashMap;
            use std::time::{Duration, SystemTime};

            let author = "01PURGEAUTHOR0000000000000";
            let other = "01OTHERAUTHOR0000000000000";
            let chan_a = "01CHANPURGE0000000000000001";
            let chan_b = "01CHANPURGE0000000000000002";
            let chan_c = "01CHANPURGE0000000000000003";
            // Hits sit at 2_000 ms or later and the early control at 500 ms,
            // never at 1_000 ms: `since` gets random bits on its way to a ULID.
            let since = SystemTime::UNIX_EPOCH + Duration::from_secs(1);

            let mk = |ms: u64, rand: u128, chan: &str, by: &str| Message {
                id: ulid::Ulid::from_parts(ms, rand).to_string(),
                channel: chan.to_string(),
                author: by.to_string(),
                content: Some("purge me".to_string()),
                ..Default::default()
            };

            let hit_file = attachment_file(7_100_001);
            let early_file = attachment_file(7_100_002);
            db.insert_attachment(&hit_file).await.unwrap();
            db.insert_attachment(&early_file).await.unwrap();

            let hit_a1 = Message {
                attachments: Some(vec![hit_file.clone()]),
                ..mk(2_000, 1, chan_a, author)
            };
            let hit_a2 = mk(3_000, 2, chan_a, author);
            let hit_b = mk(2_500, 3, chan_b, author);
            // Before `since`, by someone else, and in a channel not passed in.
            let early = Message {
                attachments: Some(vec![early_file.clone()]),
                ..mk(500, 4, chan_a, author)
            };
            let other_author = mk(2_000, 5, chan_a, other);
            let unlisted = mk(2_000, 6, chan_c, author);

            let hits = [&hit_a1, &hit_a2, &hit_b];
            let controls = [&early, &other_author, &unlisted];
            for message in hits.iter().chain(controls.iter()) {
                db.insert_message(message).await.unwrap();
            }

            let listed = [chan_a.to_string(), chan_b.to_string()];
            let mut deleted = db
                .delete_messages_by_author_since(&listed, author, since)
                .await
                .unwrap();
            // Neither driver promises an order within a channel.
            for ids in deleted.values_mut() {
                ids.sort();
            }
            let mut in_a = vec![hit_a1.id.clone(), hit_a2.id.clone()];
            in_a.sort();
            let expected = HashMap::from([
                (chan_a.to_string(), in_a),
                (chan_b.to_string(), vec![hit_b.id.clone()]),
            ]);
            assert_eq!(deleted, expected);

            for hit in hits {
                let fetched = db.fetch_message(&hit.id).await;
                assert!(
                    matches!(&fetched, Err(e) if matches!(e.error_type, ErrorType::NotFound)),
                    "hit {} survived the purge: {fetched:?}",
                    hit.id
                );
            }
            for control in controls {
                assert!(
                    db.fetch_message(&control.id).await.is_ok(),
                    "control {} was purged",
                    control.id
                );
            }

            let marked = db
                .fetch_attachment("attachments", &hit_file.id)
                .await
                .unwrap();
            assert_eq!(marked.deleted, Some(true), "the hit's attachment is marked");
            let kept = db
                .fetch_attachment("attachments", &early_file.id)
                .await
                .unwrap();
            assert_eq!(kept.deleted, None, "a surviving message's attachment stays");
        });
    }

    /// A row the purge cannot decode fails the whole call before any write:
    /// nothing is marked or deleted, so the moderator can retry. Mongo only;
    /// the Reference driver has no cursor to fail, so there it returns early.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn delete_messages_by_author_since_fails_closed_on_undecodable_row() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use bson::{doc, Document};
            use revolt_result::ErrorType;
            use std::collections::HashMap;
            use std::time::{Duration, SystemTime};

            let author = "01PURGEAUTHOR0000000000000";
            let good_chan = "01CHANPURGE0000000000000004";
            let bad_chan = "01CHANPURGE0000000000000005";
            let since = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
            let messages = mongo.col::<Document>("messages");

            let file = attachment_file(7_200_001);
            db.insert_attachment(&file).await.unwrap();
            let good = Message {
                id: ulid::Ulid::from_parts(2_000, 1).to_string(),
                channel: good_chan.to_string(),
                author: author.to_string(),
                content: Some("purge me".to_string()),
                attachments: Some(vec![file.clone()]),
                ..Default::default()
            };
            db.insert_message(&good).await.unwrap();

            // An Int32 attachment id passes the pipeline (`$setUnion` keeps
            // it) but cannot decode into `AggregatedChannel.attachment_ids:
            // Vec<String>`, so its row comes off the cursor as an Err. It sits
            // in a second channel because the pipeline emits one row per
            // channel: in the good message's channel it would poison that row
            // too, the unfixed code would mark nothing, and the "not marked"
            // check below would pass vacuously. Never read it back through
            // `fetch_message` or `fetch_messages`: their typed reads unwrap in
            // debug and would panic on it.
            let bad_id = ulid::Ulid::from_parts(3_000, 2).to_string();
            messages
                .insert_one(doc! {
                    "_id": bad_id.as_str(),
                    "channel": bad_chan,
                    "author": author,
                    "attachments": [{ "_id": 5_i32, "tag": "attachments" }]
                })
                .await
                .expect("insert the poisoned message");

            let listed = [good_chan.to_string(), bad_chan.to_string()];
            let err = db
                .delete_messages_by_author_since(&listed, author, since)
                .await
                .expect_err("an undecodable row must fail the purge, not be skipped");
            assert!(
                matches!(
                    &err.error_type,
                    ErrorType::DatabaseError { operation, collection }
                        if operation == "aggregate" && collection == "messages"
                ),
                "{err:?}"
            );

            // Counted raw: a typed read would trip over the poisoned doc.
            let left = messages
                .count_documents(doc! { "_id": { "$in": [good.id.as_str(), bad_id.as_str()] } })
                .await
                .unwrap();
            assert_eq!(left, 2, "a failed purge must delete nothing");
            let unmarked = db.fetch_attachment("attachments", &file.id).await.unwrap();
            assert_eq!(unmarked.deleted, None, "a failed purge must mark nothing");

            // With the poisoned doc gone the same call goes through, which
            // pins the error on that row.
            messages
                .delete_one(doc! { "_id": bad_id.as_str() })
                .await
                .unwrap();
            let deleted = db
                .delete_messages_by_author_since(&listed, author, since)
                .await
                .expect("the purge succeeds once the poisoned doc is gone");
            assert_eq!(
                deleted,
                HashMap::from([(good_chan.to_string(), vec![good.id.clone()])])
            );
            let marked = db.fetch_attachment("attachments", &file.id).await.unwrap();
            assert_eq!(marked.deleted, Some(true), "the good attachment is marked");
        });
    }

    /// A message deleted while its embeds were being fetched must not get a
    /// `MessageAppend`: clients would be told about embeds on a message that
    /// no longer exists. Holds on both drivers, for an empty append as well
    /// as a real one. Needs Redis at `REDIS_URI`.
    #[tokio::test]
    async fn append_to_missing_message_is_not_found_and_publishes_nothing() {
        database_test!(|db| async move {
            use crate::events::client::EventV1;
            use crate::AppendMessage;
            use futures::StreamExt;
            use revolt_result::ErrorType;
            use std::time::Duration;

            // A fresh topic per run, so nothing else ever publishes to it.
            let channel = ulid::Ulid::new().to_string();
            let mut pubsub = redis_kiss::open_pubsub_connection()
                .await
                .expect("pubsub connection");
            pubsub.subscribe(&channel).await.expect("subscribe");
            let mut stream = pubsub.on_message();

            let missing_id = ulid::Ulid::new().to_string();
            let err = Message::append(
                &db,
                missing_id.clone(),
                channel.clone(),
                AppendMessage {
                    embeds: Some(vec![v0::Embed::None]),
                },
            )
            .await
            .expect_err("append to a missing message must be NotFound");
            assert!(matches!(err.error_type, ErrorType::NotFound), "{err:?}");
            let fetched = db.fetch_message(&missing_id).await;
            assert!(
                matches!(&fetched, Err(e) if matches!(e.error_type, ErrorType::NotFound)),
                "append must not create the message: {fetched:?}"
            );

            // An empty append may succeed or fail, but must stay silent.
            let _ = Message::append(
                &db,
                missing_id.clone(),
                channel.clone(),
                AppendMessage {
                    embeds: Some(vec![]),
                },
            )
            .await;

            // Positive control: a live message does get its event, which also
            // proves the subscription is actually receiving.
            let live = Message {
                id: ulid::Ulid::new().to_string(),
                channel: channel.clone(),
                author: "01USER000000000000000000000".to_string(),
                content: Some("hello".to_string()),
                ..Default::default()
            };
            db.insert_message(&live).await.unwrap();
            Message::append(
                &db,
                live.id.clone(),
                channel.clone(),
                AppendMessage {
                    embeds: Some(vec![v0::Embed::None]),
                },
            )
            .await
            .expect("append to a live message");
            let appended = db.fetch_message(&live.id).await.unwrap();
            assert_eq!(appended.embeds.expect("embeds").len(), 1);

            // Drain the topic: wait for the live event, then give anything
            // trailing a second to show up.
            let mut seen: Vec<(String, String)> = Vec::new();
            let mut live_seen = false;
            loop {
                let wait = Duration::from_secs(if live_seen { 1 } else { 5 });
                let msg = match tokio::time::timeout(wait, stream.next()).await {
                    Ok(Some(msg)) => msg,
                    Ok(None) => break,
                    Err(_) if live_seen => break,
                    Err(_) => panic!(
                        "positive control: no MessageAppend received (is Redis at REDIS_URI up?)"
                    ),
                };
                let event = redis_kiss::decode_payload::<EventV1>(&msg)
                    .expect("undecodable payload on the channel topic");
                match event {
                    EventV1::MessageAppend { id, .. } => {
                        live_seen |= id == live.id;
                        seen.push(("MessageAppend".to_string(), id));
                    }
                    other => seen.push(("other".to_string(), format!("{other:?}"))),
                }
            }
            assert_eq!(
                seen,
                vec![("MessageAppend".to_string(), live.id.clone())],
                "ghost or unexpected events on the channel topic"
            );
        });
    }

    /// A structurally valid `encrypted` payload; only its presence matters
    /// to the wipe driver fns
    fn wipe_payload(seed: u8) -> crate::EncryptedPayload {
        use crate::EncryptedPayload;
        use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};

        EncryptedPayload {
            v: EncryptedPayload::VERSION,
            group_id: "ab".repeat(32),
            epoch: 0,
            sender_device_id: "cd".repeat(16),
            nonce: STANDARD_NO_PAD.encode([seed; EncryptedPayload::NONCE_BYTES]),
            ciphertext: STANDARD_NO_PAD.encode([seed; EncryptedPayload::CIPHERTEXT_MIN_BYTES]),
            sig: STANDARD_NO_PAD.encode([seed; EncryptedPayload::SIG_BYTES]),
            franking: None,
        }
    }

    /// A wipe fixture row: plaintext, or carrying `encrypted` when `seed` is set
    fn wipe_row(ms: u64, rand: u128, channel: &str, seed: Option<u8>) -> Message {
        Message {
            id: ulid::Ulid::from_parts(ms, rand).to_string(),
            channel: channel.to_string(),
            author: "01USER000000000000000000000".to_string(),
            content: seed.is_none().then(|| "before protect".to_string()),
            nonce: seed.map(|seed| format!("01JA00000000000000000000{seed:02}")),
            encrypted: seed.map(wipe_payload),
            ..Default::default()
        }
    }

    /// Store a row as-is, past `insert_message`'s protected-shape check, so a
    /// fixture can hold what a buggy or hostile writer could leave behind
    async fn insert_raw(db: &crate::Database, message: &Message) {
        match db {
            crate::Database::Reference(reference) => {
                reference
                    .messages
                    .lock()
                    .await
                    .insert(message.id.clone(), message.clone());
            }
            #[cfg(feature = "mongodb")]
            crate::Database::MongoDb(mongo) => {
                mongo
                    .col::<Message>("messages")
                    .insert_one(message)
                    .await
                    .expect("raw insert");
            }
        }
    }

    async fn exists(db: &crate::Database, id: &str) -> bool {
        db.fetch_message(id).await.is_ok()
    }

    fn wipe_ids(batch: &[Message]) -> Vec<String> {
        batch.iter().map(|message| message.id.clone()).collect()
    }

    /// The wipe batch takes the rows at or below the boundary, the boundary
    /// row itself included, oldest first, never more than the limit and never
    /// nothing because of the limit; the delete reports what it removed.
    #[tokio::test]
    async fn wipe_batch_respects_the_boundary_and_the_limit() {
        database_test!(|db| async move {
            let channel = "01CHANWIPE0000000000000001";
            let rows: Vec<Message> = (1..=5u64)
                .map(|i| wipe_row(i * 1_000, 1, channel, None))
                .collect();
            // Stored newest first, so the order of an answer is the sort's
            for row in rows.iter().rev() {
                insert_raw(&db, row).await;
            }
            let id = |i: usize| rows[i].id.clone();
            let boundary = id(2);

            let batch = db
                .fetch_history_wipe_batch(channel, &boundary, 100)
                .await
                .unwrap();
            assert_eq!(
                wipe_ids(&batch),
                vec![id(0), id(1), id(2)],
                "the row at B is in the batch, the rows above it are not"
            );

            let batch = db
                .fetch_history_wipe_batch(channel, &boundary, 2)
                .await
                .unwrap();
            assert_eq!(wipe_ids(&batch), vec![id(0), id(1)], "oldest first");

            for limit in [0, -5] {
                let batch = db
                    .fetch_history_wipe_batch(channel, &boundary, limit)
                    .await
                    .unwrap();
                assert_eq!(
                    wipe_ids(&batch),
                    vec![id(0)],
                    "limit {limit} is clamped to 1"
                );
            }

            // Just below the B row's id leaves that row out
            let below = ulid::Ulid::from_parts(3_000, 0).to_string();
            let batch = db
                .fetch_history_wipe_batch(channel, &below, 100)
                .await
                .unwrap();
            assert_eq!(wipe_ids(&batch), vec![id(0), id(1)]);

            let listed = [id(0), id(1), id(2)];
            assert_eq!(
                db.delete_messages_by_ids(channel, &boundary, &listed)
                    .await
                    .unwrap(),
                3
            );
            assert_eq!(
                db.delete_messages_by_ids(channel, &boundary, &listed)
                    .await
                    .unwrap(),
                0,
                "a repeat deletes nothing"
            );
            assert_eq!(
                db.delete_messages_by_ids(channel, &boundary, &[])
                    .await
                    .unwrap(),
                0
            );
            assert!(db
                .fetch_history_wipe_batch(channel, &boundary, 100)
                .await
                .unwrap()
                .is_empty());
            for i in [3, 4] {
                assert!(exists(&db, &id(i)).await, "row {i} above B was touched");
            }
        });
    }

    /// The hostile fixture (design 11 "Backend, wipe"): a row carrying
    /// `encrypted` with an id at or below B is never returned or deleted, not
    /// even when the delete lists it, and neither is another channel's row
    /// whose id is listed.
    #[tokio::test]
    async fn wipe_never_touches_an_encrypted_row_or_another_channel() {
        database_test!(|db| async move {
            let channel = "01CHANWIPE0000000000000002";
            let other = "01CHANWIPE0000000000000003";
            let oldest = wipe_row(1_000, 1, channel, None);
            let injected = wipe_row(1_500, 1, channel, Some(1));
            let at_boundary = wipe_row(2_000, 1, channel, None);
            let above = wipe_row(2_500, 1, channel, Some(2));
            let elsewhere = wipe_row(1_200, 1, other, None);
            for row in [&oldest, &injected, &at_boundary, &above, &elsewhere] {
                insert_raw(&db, row).await;
            }
            let boundary = at_boundary.id.clone();

            let batch = db
                .fetch_history_wipe_batch(channel, &boundary, 100)
                .await
                .unwrap();
            assert_eq!(
                wipe_ids(&batch),
                vec![oldest.id.clone(), at_boundary.id.clone()],
                "the encrypted row at or below B must never be in a batch"
            );

            // A wrong list: every id of the fixture
            let listed = [
                oldest.id.clone(),
                injected.id.clone(),
                at_boundary.id.clone(),
                above.id.clone(),
                elsewhere.id.clone(),
            ];
            assert_eq!(
                db.delete_messages_by_ids(channel, &boundary, &listed)
                    .await
                    .unwrap(),
                2,
                "only the channel's two plaintext rows may go"
            );
            assert!(!exists(&db, &oldest.id).await);
            assert!(!exists(&db, &at_boundary.id).await);
            assert!(
                exists(&db, &injected.id).await,
                "an encrypted row at or below B was deleted"
            );
            assert!(
                exists(&db, &above.id).await,
                "an encrypted row above B was deleted"
            );
            assert!(
                exists(&db, &elsewhere.id).await,
                "another channel's listed row was deleted"
            );

            assert!(db
                .fetch_history_wipe_batch(channel, &boundary, 100)
                .await
                .unwrap()
                .is_empty());
            let theirs = db
                .fetch_history_wipe_batch(other, &boundary, 100)
                .await
                .unwrap();
            assert_eq!(wipe_ids(&theirs), vec![elsewhere.id.clone()]);
        });
    }

    /// MongoDB's `encrypted: null` also matches an explicit null, which
    /// decodes to `encrypted: None`: such a row is plaintext to the wipe as it
    /// is to the read rule. Mongo only; the Reference driver stores typed rows.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn wipe_treats_an_explicit_null_encrypted_as_plaintext() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use bson::{doc, Bson, Document};

            let channel = "01CHANWIPE0000000000000004";
            let row = wipe_row(1_000, 1, channel, None);
            let mut raw = bson::to_document(&row).expect("encode the row");
            raw.insert("encrypted", Bson::Null);
            let messages = mongo.col::<Document>("messages");
            messages.insert_one(raw).await.expect("insert the row");
            assert_eq!(
                messages
                    .count_documents(
                        doc! { "_id": row.id.as_str(), "encrypted": { "$type": "null" } }
                    )
                    .await
                    .unwrap(),
                1,
                "the fixture must store an explicit null"
            );
            assert!(db.fetch_message(&row.id).await.unwrap().encrypted.is_none());

            let batch = db
                .fetch_history_wipe_batch(channel, &row.id, 10)
                .await
                .unwrap();
            assert_eq!(wipe_ids(&batch), vec![row.id.clone()]);
            assert_eq!(
                db.delete_messages_by_ids(channel, &row.id, std::slice::from_ref(&row.id))
                    .await
                    .unwrap(),
                1
            );
        });
    }

    /// A row the batch cannot decode fails the call instead of vanishing from
    /// it: a batch that silently loses rows could come back empty while
    /// plaintext is left. Mongo only; the Reference driver stores typed rows.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn wipe_batch_fails_closed_on_an_undecodable_row() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use bson::{doc, Document};
            use revolt_result::ErrorType;

            let channel = "01CHANWIPE0000000000000005";
            let good = wipe_row(1_000, 1, channel, None);
            insert_raw(&db, &good).await;
            // An Int32 author cannot decode into `Message.author: String`
            let bad_id = ulid::Ulid::from_parts(2_000, 1).to_string();
            mongo
                .col::<Document>("messages")
                .insert_one(doc! { "_id": bad_id.as_str(), "channel": channel, "author": 5_i32 })
                .await
                .expect("insert the poisoned row");

            let err = db
                .fetch_history_wipe_batch(channel, &bad_id, 10)
                .await
                .expect_err("an undecodable row must fail the batch, not be skipped");
            assert!(
                matches!(
                    &err.error_type,
                    ErrorType::DatabaseError { operation, collection }
                        if operation == "find" && collection == "messages"
                ),
                "{err:?}"
            );

            // With the poisoned row out of range the same call goes through
            let batch = db
                .fetch_history_wipe_batch(channel, &good.id, 10)
                .await
                .unwrap();
            assert_eq!(wipe_ids(&batch), vec![good.id.clone()]);
        });
    }

    /// The newest row decides `last_message_id` after a wipe: an encrypted
    /// row counts, another channel's does not, and an emptied channel has none.
    #[tokio::test]
    async fn wipe_newest_message_id_follows_the_newest_row() {
        database_test!(|db| async move {
            let channel = "01CHANWIPE0000000000000006";
            let other = "01CHANWIPE0000000000000007";
            assert_eq!(db.fetch_newest_message_id(channel).await.unwrap(), None);

            let first = wipe_row(1_000, 1, channel, None);
            let newest = wipe_row(3_000, 1, channel, Some(3));
            let middle = wipe_row(2_000, 1, channel, None);
            let elsewhere = wipe_row(9_000, 1, other, None);
            for row in [&first, &newest, &middle, &elsewhere] {
                insert_raw(&db, row).await;
            }

            assert_eq!(
                db.fetch_newest_message_id(channel).await.unwrap(),
                Some(newest.id.clone())
            );
            db.delete_message(&newest.id).await.unwrap();
            assert_eq!(
                db.fetch_newest_message_id(channel).await.unwrap(),
                Some(middle.id.clone())
            );
            db.delete_messages_by_ids(channel, &middle.id, &[first.id.clone(), middle.id.clone()])
                .await
                .unwrap();
            assert_eq!(db.fetch_newest_message_id(channel).await.unwrap(), None);
            assert_eq!(
                db.fetch_newest_message_id(other).await.unwrap(),
                Some(elsewhere.id.clone())
            );
        });
    }

    /// The delete is bounded by B too: a plaintext stray ABOVE B is never
    /// deleted, not even when the list names it, and the count leaves it out;
    /// the row exactly at B goes. An empty boundary deletes nothing.
    ///
    /// Controls: the bound dropped from either driver -> the stray goes and
    /// the count is 3; `$lt` / `<` -> the row at B stays and the count is 1.
    #[tokio::test]
    async fn wipe_delete_never_goes_above_the_boundary() {
        database_test!(|db| async move {
            let channel = "01CHANWIPE0000000000000008";
            let oldest = wipe_row(1_000, 1, channel, None);
            let at_boundary = wipe_row(2_000, 1, channel, None);
            // Plaintext just above B, in the same millisecond: a stray the
            // read rule hides, which the wipe has no mandate to delete
            let stray = wipe_row(2_000, 2, channel, None);
            let newer = wipe_row(3_000, 1, channel, None);
            for row in [&oldest, &at_boundary, &stray, &newer] {
                insert_raw(&db, row).await;
            }
            let boundary = at_boundary.id.clone();
            assert!(stray.id > boundary && newer.id > stray.id);

            let listed = [
                newer.id.clone(),
                stray.id.clone(),
                at_boundary.id.clone(),
                oldest.id.clone(),
            ];
            assert_eq!(
                db.delete_messages_by_ids(channel, &boundary, &listed)
                    .await
                    .unwrap(),
                2,
                "the count must leave out the listed rows above B"
            );
            assert!(!exists(&db, &oldest.id).await, "a row below B was kept");
            assert!(
                !exists(&db, &at_boundary.id).await,
                "the row exactly at B must be deleted"
            );
            assert!(
                exists(&db, &stray.id).await,
                "a listed plaintext stray above B was deleted"
            );
            assert!(
                exists(&db, &newer.id).await,
                "a listed plaintext row above B was deleted"
            );

            let above = [stray.id.clone(), newer.id.clone()];
            assert_eq!(
                db.delete_messages_by_ids(channel, &boundary, &above)
                    .await
                    .unwrap(),
                0,
                "a list of rows above B deletes nothing"
            );
            assert_eq!(
                db.delete_messages_by_ids(channel, "", &above)
                    .await
                    .unwrap(),
                0,
                "an empty boundary deletes nothing"
            );
            assert!(exists(&db, &stray.id).await);
            assert!(exists(&db, &newer.id).await);
        });
    }

    fn read_view(boundary: Option<&Message>, wiped: bool) -> crate::ProtectedReadView {
        crate::ProtectedReadView {
            protected: true,
            boundary: boundary.map(|row| row.id.clone()),
            wiped,
        }
    }

    fn history_page(
        channel: &str,
        limit: i64,
        before: Option<&Message>,
        sort: v0::MessageSort,
    ) -> crate::MessageQuery {
        crate::MessageQuery {
            limit: Some(limit),
            filter: crate::MessageFilter {
                channel: Some(channel.to_string()),
                ..Default::default()
            },
            time_period: crate::MessageTimePeriod::Absolute {
                before: before.map(|row| row.id.clone()),
                after: None,
                sort: Some(sort),
            },
        }
    }

    async fn servable_ids(
        db: &crate::Database,
        query: crate::MessageQuery,
        view: &crate::ProtectedReadView,
    ) -> Vec<String> {
        wipe_ids(
            &db.fetch_servable_messages(query, view)
                .await
                .expect("a servable read"),
        )
    }

    /// Design 7.5 "S4" (S4-PA-15): the history query itself carries the
    /// servable predicate, so the limit counts only served rows and a page
    /// is full around strays sitting in the MIDDLE of the history (just
    /// after B), in both directions and for a `nearby` read. An encrypted
    /// row is served whatever its id; from `Requested` on no plaintext row
    /// is. On MongoDB an explicit `encrypted: null` is plaintext, as for the
    /// wipe job.
    ///
    /// Control: the filter dropped from either driver -> pages come back
    /// with strays in them.
    #[tokio::test]
    async fn servable_query_keeps_full_pages_around_strays() {
        use v0::MessageSort::{Latest, Oldest};

        database_test!(|db| async move {
            let channel = "01CHANREAD0000000000000001";
            // Oldest first: ciphertext below B, two pre-protect rows (the
            // second is B), a stray, ciphertext, a stray, ciphertext
            let e0 = wipe_row(500, 1, channel, Some(1));
            let p1 = wipe_row(1_000, 1, channel, None);
            let b = wipe_row(2_000, 1, channel, None);
            let s1 = wipe_row(3_000, 1, channel, None);
            let c1 = wipe_row(4_000, 1, channel, Some(2));
            let s2 = wipe_row(5_000, 1, channel, None);
            let c2 = wipe_row(6_000, 1, channel, Some(3));
            for row in [&c2, &s2, &c1, &s1, &b, &p1, &e0] {
                insert_raw(&db, row).await;
            }
            let ids = |rows: &[&Message]| -> Vec<String> {
                rows.iter().map(|row| row.id.clone()).collect()
            };

            #[cfg(feature = "mongodb")]
            if let crate::Database::MongoDb(mongo) = &db {
                use bson::{Bson, Document};

                let null = wipe_row(5_500, 1, channel, None);
                let mut raw = bson::to_document(&null).expect("encode the row");
                raw.insert("encrypted", Bson::Null);
                mongo
                    .col::<Document>("messages")
                    .insert_one(raw)
                    .await
                    .expect("insert the explicit null row");
            }

            let kept = read_view(Some(&b), false);
            for (query, expected) in [
                (history_page(channel, 2, None, Latest), ids(&[&c2, &c1])),
                (history_page(channel, 2, Some(&c1), Latest), ids(&[&b, &p1])),
                (history_page(channel, 2, Some(&p1), Latest), ids(&[&e0])),
                (
                    history_page(channel, 4, None, Oldest),
                    ids(&[&e0, &p1, &b, &c1]),
                ),
            ] {
                assert_eq!(servable_ids(&db, query, &kept).await, expected);
            }

            // Wipe pending, and a channel protected without a boundary:
            // ciphertext only
            for view in [read_view(Some(&b), true), read_view(None, false)] {
                assert_eq!(
                    servable_ids(&db, history_page(channel, 50, None, Latest), &view).await,
                    ids(&[&c2, &c1, &e0]),
                    "{view:?}"
                );
            }

            // Both directions of a `nearby` read (the Reference driver
            // neither sorts nor limits it)
            let nearby = crate::MessageQuery {
                limit: Some(50),
                filter: crate::MessageFilter {
                    channel: Some(channel.to_string()),
                    ..Default::default()
                },
                time_period: crate::MessageTimePeriod::Relative {
                    nearby: s1.id.clone(),
                },
            };
            let mut around = servable_ids(&db, nearby, &kept).await;
            around.sort();
            assert_eq!(around, ids(&[&e0, &p1, &b, &c1, &c2]));

            // The fixture really interleaves: read unprotected, the first
            // page holds a stray
            let open = crate::ProtectedReadView::unprotected();
            let first = servable_ids(&db, history_page(channel, 2, None, Latest), &open).await;
            assert_eq!(first[0], c2.id);
            assert_ne!(first[1], c1.id, "a plaintext row sits between c1 and c2");
            assert_eq!(
                wipe_ids(
                    &db.fetch_messages(history_page(channel, 2, None, Latest))
                        .await
                        .unwrap()
                ),
                first,
                "fetch_messages is the unprotected read"
            );
        });
    }

    /// O-12: a content search on a protected channel answers nothing, even
    /// with pre-boundary plaintext matching it, and reads no row (on MongoDB
    /// a `$text` query would fail without the text index, which this
    /// database lacks)
    #[tokio::test]
    async fn servable_query_answers_a_protected_content_search_with_nothing() {
        database_test!(|db| async move {
            let channel = "01CHANREAD0000000000000002";
            let b = wipe_row(1_000, 1, channel, None);
            insert_raw(&db, &b).await;

            let search = || crate::MessageQuery {
                limit: Some(50),
                filter: crate::MessageFilter {
                    channel: Some(channel.to_string()),
                    query: Some("before".to_string()),
                    ..Default::default()
                },
                time_period: crate::MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            };
            for view in [read_view(Some(&b), false), read_view(None, false)] {
                assert_eq!(
                    db.fetch_servable_messages(search(), &view)
                        .await
                        .expect("no read, no error"),
                    vec![],
                    "{view:?}"
                );
            }

            if matches!(db, crate::Database::Reference(_)) {
                assert_eq!(
                    servable_ids(&db, search(), &crate::ProtectedReadView::unprotected()).await,
                    vec![b.id.clone()],
                    "the same search unprotected matches the row"
                );
            }
        });
    }
}

/// Pulling a file out of forwarded snapshots (Take It Down copies).
#[cfg(test)]
mod forwarded_attachment_tests {
    use crate::{File, ForwardedSnapshot, Message, Metadata};

    const CHANNEL_A: &str = "01FWDCHANNELA0000000000001";
    const CHANNEL_B: &str = "01FWDCHANNELB0000000000001";
    const TARGET: &str = "01FWDTARGETFILE00000000001";
    const SIBLING: &str = "01FWDSIBLINGFILE0000000001";

    fn file(id: &str) -> File {
        File {
            id: id.to_string(),
            tag: "attachments".to_string(),
            filename: "image.png".to_string(),
            hash: Some("hash-fwd".to_string()),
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

    fn forward(id: &str, channel: &str, attachments: &[&str]) -> Message {
        Message {
            id: id.to_string(),
            channel: channel.to_string(),
            author: "01FWDAUTHOR000000000000001".to_string(),
            forwarded: Some(ForwardedSnapshot {
                message_id: "01FWDSOURCE000000000000001".to_string(),
                channel_id: "01FWDSOURCECHANNEL00000001".to_string(),
                server_id: None,
                author_id: None,
                content: Some("look".to_string()),
                attachments: attachments.iter().map(|id| file(id)).collect(),
                original_sent_at: 0,
            }),
            ..Default::default()
        }
    }

    fn forwarded_ids(message: &Message) -> Vec<String> {
        message
            .forwarded
            .as_ref()
            .map(|forwarded| forwarded.attachments.iter().map(|f| f.id.clone()).collect())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn remove_forwarded_attachment_pulls_only_that_file() {
        database_test!(|db| async move {
            let both = forward("01FWDMESSAGE00000000000001", CHANNEL_A, &[TARGET, SIBLING]);
            let only = forward("01FWDMESSAGE00000000000002", CHANNEL_B, &[TARGET]);
            let unrelated = forward("01FWDMESSAGE00000000000003", CHANNEL_A, &[SIBLING]);
            // The same id as a plain attachment is not a forwarded copy
            let plain = Message {
                id: "01FWDMESSAGE00000000000004".to_string(),
                channel: CHANNEL_A.to_string(),
                author: "01FWDAUTHOR000000000000001".to_string(),
                content: Some("plain".to_string()),
                attachments: Some(vec![file(TARGET)]),
                ..Default::default()
            };
            for message in [&both, &only, &unrelated, &plain] {
                db.insert_message(message).await.unwrap();
            }

            let touched = db.remove_forwarded_attachment(TARGET).await.unwrap();
            assert_eq!(
                touched,
                vec![
                    (CHANNEL_A.to_string(), both.id.clone()),
                    (CHANNEL_B.to_string(), only.id.clone()),
                ]
            );

            let both_after = db.fetch_message(&both.id).await.unwrap();
            assert_eq!(forwarded_ids(&both_after), vec![SIBLING.to_string()]);
            assert_eq!(both_after.edited, None, "a removal is not an edit");
            let forwarded = both_after.forwarded.as_ref().unwrap();
            assert_eq!(forwarded.content.as_deref(), Some("look"));
            assert_eq!(forwarded.message_id, "01FWDSOURCE000000000000001");

            let only_after = db.fetch_message(&only.id).await.unwrap();
            assert!(forwarded_ids(&only_after).is_empty());
            assert!(only_after.forwarded.is_some(), "the snapshot itself stays");
            assert_eq!(only_after.edited, None);

            let unrelated_after = db.fetch_message(&unrelated.id).await.unwrap();
            assert_eq!(forwarded_ids(&unrelated_after), vec![SIBLING.to_string()]);
            let plain_after = db.fetch_message(&plain.id).await.unwrap();
            assert_eq!(
                plain_after
                    .attachments
                    .unwrap_or_default()
                    .into_iter()
                    .map(|f| f.id)
                    .collect::<Vec<_>>(),
                vec![TARGET.to_string()]
            );

            // Nothing left to pull
            assert!(db
                .remove_forwarded_attachment(TARGET)
                .await
                .unwrap()
                .is_empty());
            assert!(db
                .remove_forwarded_attachment("01FWDNOSUCHFILE00000000001")
                .await
                .unwrap()
                .is_empty());
        });
    }

    /// `remove_message_attachment` pulls a forwarded copy by id on both
    /// drivers, from that message only, and is not an edit.
    ///
    /// Control: the REFERENCE driver at 09b77abc only pulled from
    /// `attachments`, so the first forwarded assertion fails there.
    #[tokio::test]
    async fn remove_message_attachment_pulls_a_forwarded_copy() {
        database_test!(|db| async move {
            const PLAIN: &str = "01FWDPLAINFILE000000000001";

            let mut target = forward("01FWDMESSAGE00000000000011", CHANNEL_A, &[TARGET, SIBLING]);
            target.attachments = Some(vec![file(PLAIN)]);
            // Another message carrying the same id keeps it: the call is per message
            let other = forward("01FWDMESSAGE00000000000012", CHANNEL_B, &[TARGET]);
            for message in [&target, &other] {
                db.insert_message(message).await.unwrap();
            }

            db.remove_message_attachment(&target.id, TARGET)
                .await
                .unwrap();

            let after = db.fetch_message(&target.id).await.unwrap();
            assert_eq!(forwarded_ids(&after), vec![SIBLING.to_string()]);
            assert_eq!(
                after
                    .attachments
                    .as_ref()
                    .map(|files| files.iter().map(|f| f.id.clone()).collect::<Vec<_>>()),
                Some(vec![PLAIN.to_string()])
            );
            assert_eq!(after.edited, None, "a removal is not an edit");
            let forwarded = after.forwarded.as_ref().unwrap();
            assert_eq!(forwarded.content.as_deref(), Some("look"));
            assert_eq!(forwarded.message_id, "01FWDSOURCE000000000000001");

            let other_after = db.fetch_message(&other.id).await.unwrap();
            assert_eq!(forwarded_ids(&other_after), vec![TARGET.to_string()]);

            // A plain attachment still goes the same way
            db.remove_message_attachment(&target.id, PLAIN)
                .await
                .unwrap();
            let after = db.fetch_message(&target.id).await.unwrap();
            assert!(after.attachments.as_ref().map_or(true, |files| files.is_empty()));
            assert_eq!(forwarded_ids(&after), vec![SIBLING.to_string()]);

            // Idempotent: a repeat, an unknown file and an unknown message are Ok
            db.remove_message_attachment(&target.id, TARGET)
                .await
                .unwrap();
            db.remove_message_attachment(&target.id, "01FWDNOSUCHFILE00000000001")
                .await
                .unwrap();
            db.remove_message_attachment("01FWDNOSUCHMESSAGE00000001", TARGET)
                .await
                .unwrap();
            assert_eq!(
                forwarded_ids(&db.fetch_message(&target.id).await.unwrap()),
                vec![SIBLING.to_string()]
            );
        });
    }
}

/// `insert_message` in a voice channel without a text chat. Runs on whichever
/// driver `TEST_DB` names.
#[cfg(test)]
mod no_text_tests {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    use revolt_result::ErrorType;
    use serde_json::{json, Value};

    use crate::{Channel, EncryptedPayload, Message, Server, SystemMessage};

    const SERVER: &str = "01NTXTSERVER00000000000000";
    const NO_TEXT: &str = "01NTXTVOICE000000000000000";
    const ORDINARY: &str = "01NTXTORDINARY000000000000";
    const UNDER_NO_TEXT: &str = "01NTXTTHREAD00000000000001";
    const UNDER_ORDINARY: &str = "01NTXTTHREAD00000000000002";
    const USER: &str = "01NTXTUSER0000000000000000";

    /// An ordinary server, so the insert takes every kind of channel
    fn server() -> Server {
        serde_json::from_value(json!({
            "_id": SERVER,
            "owner": USER,
            "name": "server",
            "channels": [],
            "default_permissions": 0,
        }))
        .expect("server fixture")
    }

    fn channel(id: &str, more: Value) -> Channel {
        let mut row = json!({
            "_id": id,
            "server": SERVER,
            "name": "channel",
        });
        for (key, value) in more.as_object().expect("an object") {
            row[key] = value.clone();
        }
        serde_json::from_value(row).expect("channel fixture")
    }

    fn voice(id: &str, no_text: bool) -> Channel {
        channel(
            id,
            json!({
                "channel_type": "TextChannel",
                "voice": { "e2ee_mode": "EncryptedOnly" },
                "no_text": no_text,
            }),
        )
    }

    fn thread(id: &str, parent: &str) -> Channel {
        channel(
            id,
            json!({
                "channel_type": "Thread",
                "parent_channel": parent,
                "creator": USER,
            }),
        )
    }

    /// A plain message, an encrypted one and a system one for `channel_id`
    fn messages(n: u32, channel_id: &str) -> Vec<(&'static str, Message)> {
        let row = |kind: u32| Message {
            id: format!("01NTXTMESSAGE{n:06}{kind:07}"),
            channel: channel_id.to_string(),
            author: USER.to_string(),
            ..Default::default()
        };
        let encoded = |len: usize| STANDARD_NO_PAD.encode(vec![7_u8; len]);

        vec![
            (
                "plain",
                Message {
                    content: Some("hi".to_string()),
                    ..row(1)
                },
            ),
            (
                "encrypted",
                Message {
                    nonce: Some("01JA0000000000000000000N01".to_string()),
                    encrypted: Some(EncryptedPayload {
                        v: EncryptedPayload::VERSION,
                        group_id: "ab".repeat(32),
                        epoch: 0,
                        sender_device_id: "cd".repeat(16),
                        nonce: encoded(EncryptedPayload::NONCE_BYTES),
                        ciphertext: encoded(EncryptedPayload::CIPHERTEXT_MIN_BYTES),
                        sig: encoded(EncryptedPayload::SIG_BYTES),
                        franking: None,
                    }),
                    ..row(2)
                },
            ),
            (
                "system",
                Message {
                    system: Some(SystemMessage::UserJoined {
                        id: USER.to_string(),
                    }),
                    ..row(3)
                },
            ),
        ]
    }

    /// Plain, encrypted and system messages are all refused with
    /// `ChannelProtected`, in the channel and in a thread under it, and none
    /// is stored. An ordinary voice channel, and a thread under it, still
    /// take plain and system messages.
    ///
    /// Controls (each driver): `refuse_no_text` dropped on the channel; the
    /// same dropped on the thread's parent. Without them the plain and the
    /// system message are stored, and the encrypted one is refused with
    /// another error.
    #[tokio::test]
    async fn a_channel_without_a_text_chat_takes_no_message() {
        database_test!(|db| async move {
            db.insert_server(&server()).await.expect("insert");
            for row in [
                voice(NO_TEXT, true),
                voice(ORDINARY, false),
                thread(UNDER_NO_TEXT, NO_TEXT),
                thread(UNDER_ORDINARY, ORDINARY),
            ] {
                db.insert_channel(&row).await.expect("insert");
            }

            for (n, channel_id) in [(1, NO_TEXT), (2, UNDER_NO_TEXT)] {
                for (kind, message) in messages(n, channel_id) {
                    let result = db.insert_message(&message).await;
                    assert!(
                        matches!(
                            &result,
                            Err(error) if matches!(error.error_type, ErrorType::ChannelProtected)
                        ),
                        "{kind} in {channel_id}: {result:?}"
                    );
                    assert!(
                        db.fetch_message(&message.id).await.is_err(),
                        "{kind} in {channel_id} was stored"
                    );
                }
            }

            for (n, channel_id) in [(3, ORDINARY), (4, UNDER_ORDINARY)] {
                for (kind, message) in messages(n, channel_id) {
                    let result = db.insert_message(&message).await;
                    if kind == "encrypted" {
                        assert!(result.is_err(), "ciphertext in {channel_id}");
                        continue;
                    }
                    result.unwrap_or_else(|error| panic!("{kind} in {channel_id}: {error:?}"));
                    assert!(
                        db.fetch_message(&message.id).await.is_ok(),
                        "{kind} in {channel_id} was not stored"
                    );
                }
            }
        });
    }

    /// `Channel::refuse_no_text` refuses exactly the voice channel without a
    /// text chat. A protected channel passes: what it takes is decided
    /// elsewhere. Control: `no_text: true` widened to any `TextChannel`
    #[test]
    fn only_a_channel_without_a_text_chat_is_refused() {
        let error = voice(NO_TEXT, true)
            .refuse_no_text()
            .expect_err("no text chat");
        assert!(
            matches!(error.error_type, ErrorType::ChannelProtected),
            "{error:?}"
        );

        for other in [
            voice(ORDINARY, false),
            channel(ORDINARY, json!({ "channel_type": "TextChannel" })),
            channel(
                ORDINARY,
                json!({ "channel_type": "TextChannel", "protected": true }),
            ),
            channel(ORDINARY, json!({ "channel_type": "Forum" })),
            thread(UNDER_ORDINARY, ORDINARY),
        ] {
            assert!(other.refuse_no_text().is_ok(), "{other:?}");
        }
    }
}
