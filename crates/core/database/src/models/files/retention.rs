//! Retention of large message attachments
//!
//! One policy, two readers: the cleanup job, which removes a large message
//! attachment once it is past its window, and the message serializer, which
//! tells clients when that will happen (`expires_at` on the wire file).

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use iso8601_timestamp::Timestamp;
use revolt_models::v0::{self, UserPerks};

use crate::{now_ms, Channel, Database, File, Message, PERK_RETENTION_DAYS};

/// Message attachments larger than this many bytes are pruned once older than `MAX_AGE`.
pub const SIZE_THRESHOLD: usize = 20_000_000; // 20 MB
/// How long a large message attachment is retained before it is pruned.
pub const MAX_AGE: Duration = Duration::from_secs(60 * 60 * 24); // 24 hours
/// Retention for a large attachment whose uploader currently has the upload perk.
pub const PERK_MAX_AGE: Duration = Duration::from_secs(60 * 60 * 24 * PERK_RETENTION_DAYS as u64);

/// Servers whose message attachments are exempt from pruning (kept indefinitely).
/// - `01KX3JTSZETQ5MQDGEJ3PVAZGJ` = "Sloga Official"
pub const EXEMPT_SERVER_IDS: &[&str] = &["01KX3JTSZETQ5MQDGEJ3PVAZGJ"];

/// Whether a large attachment of this age has outlived its retention window.
pub fn past_retention(age: Duration, uploader_has_perk: bool) -> bool {
    if uploader_has_perk {
        age > PERK_MAX_AGE
    } else {
        age > MAX_AGE
    }
}

/// The retention window of a large attachment
pub fn retention_window(uploader_has_perk: bool) -> Duration {
    if uploader_has_perk {
        PERK_MAX_AGE
    } else {
        MAX_AGE
    }
}

/// Whether a file of this size is large enough to be pruned at all
///
/// Strictly over the threshold, as the cleanup job's query is.
pub fn is_large_attachment_size(size: isize) -> bool {
    usize::try_from(size).is_ok_and(|size| size > SIZE_THRESHOLD)
}

/// The exact instant a large attachment's retention window ends:
/// `uploaded_at` plus the window, not rounded
///
/// `past_retention(now - uploaded_at, perk)` is true exactly when `now` is
/// after this instant. `None` when the file is at or under the threshold,
/// has no `uploaded_at` (the cleanup job never prunes those), is exempt, or
/// the sum is not a representable time.
pub fn large_attachment_deadline_exact(
    size: isize,
    uploaded_at: Option<Timestamp>,
    uploader_has_perk: bool,
    exempt: bool,
) -> Option<Timestamp> {
    if exempt || !is_large_attachment_size(size) {
        return None;
    }

    let window = iso8601_timestamp::Duration::try_from(retention_window(uploader_has_perk)).ok()?;
    uploaded_at?.checked_add(window)
}

/// When a large attachment will be removed, as told to clients:
/// [`large_attachment_deadline_exact`] rounded UP to the whole minute
///
/// Rounded up so the value never promises less time than the cleanup job
/// gives, and so the exact second of the upload is not disclosed. `None`
/// means the file is not removed by the job.
pub fn large_attachment_deadline(
    size: isize,
    uploaded_at: Option<Timestamp>,
    uploader_has_perk: bool,
    exempt: bool,
) -> Option<Timestamp> {
    round_up_to_minute(large_attachment_deadline_exact(
        size,
        uploaded_at,
        uploader_has_perk,
        exempt,
    )?)
}

/// `at`, or the next whole minute when it is not one
fn round_up_to_minute(at: Timestamp) -> Option<Timestamp> {
    const MINUTE_NS: i128 = 60 * 1_000_000_000;

    let past_the_minute = at
        .duration_since(Timestamp::UNIX_EPOCH)
        .whole_nanoseconds()
        .rem_euclid(MINUTE_NS);
    if past_the_minute == 0 {
        return Some(at);
    }

    at.checked_add(iso8601_timestamp::Duration::nanoseconds(
        (MINUTE_NS - past_the_minute) as i64,
    ))
}

/// Whether the cleanup job could ever prune this file: over the threshold
/// and carrying an upload time
fn is_prunable(file: &File) -> bool {
    is_large_attachment_size(file.size) && file.uploaded_at.is_some()
}

/// Whether this channel belongs to a server whose attachments are kept
///
/// A direct message, a group and Saved Notes have no server and are never
/// exempt.
fn is_exempt_channel(channel: &Channel) -> bool {
    channel
        .server()
        .is_some_and(|server| EXEMPT_SERVER_IDS.contains(&server))
}

fn has_upload_perk(user: &crate::User, now_ms: i64) -> bool {
    user.perks(now_ms) & UserPerks::UploadPerk as u32 != 0
}

impl Message {
    /// Whether this message, or the snapshot it forwards, holds an
    /// attachment the cleanup job could prune
    pub fn holds_large_attachment(&self) -> bool {
        self.attachments.iter().flatten().any(is_prunable)
            || self
                .forwarded
                .as_ref()
                .is_some_and(|forwarded| forwarded.attachments.iter().any(is_prunable))
    }
}

/// Authors whose upload perk decides a deadline on this page: the distinct
/// `author` of every message that holds a large attachment, in the order
/// they first appear
///
/// Empty when no message holds one, so a page without large files costs no
/// user lookup. A webhook-authored message contributes its webhook id, which
/// matches no user and so gets the plain window, as in the cleanup job.
pub fn authors_needing_perk(messages: &[Message]) -> Vec<String> {
    let mut seen = HashSet::new();
    messages
        .iter()
        .filter(|message| message.holds_large_attachment())
        .filter(|message| seen.insert(message.author.as_str()))
        .map(|message| message.author.clone())
        .collect()
}

/// What decides the deadline of one message's attachments
///
/// Built per message when it is converted to its wire form; never stored.
/// The perk is the message AUTHOR's (the uploader of its attachments on
/// every send path), never the `uploader_id` embedded in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentExpiry {
    /// Whether the message author holds the upload perk right now
    pub uploader_has_perk: bool,
    /// Whether no deadline applies: the message is in an exempt server, or
    /// this context was built without looking anything up
    pub exempt: bool,
}

impl AttachmentExpiry {
    /// The context that puts no deadline on any file
    ///
    /// Only for a conversion that can carry no attachments or must not pay
    /// for a lookup (push payloads, report snapshots, tests). A conversion
    /// that carries `attachments` or `forwarded` to a client takes
    /// [`AttachmentExpiry::for_message`] instead, or the countdown on its
    /// files disappears.
    pub const fn none() -> Self {
        Self {
            uploader_has_perk: false,
            exempt: true,
        }
    }

    /// The context for one message
    ///
    /// Looks nothing up unless the message holds a large attachment. Then
    /// the server comes from `channel` when it is the message's channel, or
    /// from one `fetch_channel` otherwise; the perk from one `fetch_users`
    /// on the author, skipped in an exempt server.
    ///
    /// Infallible: when a lookup fails, the error is logged and the result
    /// is [`AttachmentExpiry::none`]. A deadline can be missing; it is
    /// never wrong, and the caller never fails because of it.
    pub async fn for_message(db: &Database, message: &Message, channel: Option<&Channel>) -> Self {
        if !message.holds_large_attachment() {
            return Self::none();
        }

        let exempt = match channel.filter(|channel| channel.id() == message.channel) {
            Some(channel) => is_exempt_channel(channel),
            None => match db.fetch_channel(&message.channel).await {
                Ok(channel) => is_exempt_channel(&channel),
                Err(error) => {
                    log::warn!(
                        "attachment expiry: no channel {} for message {}: {error:?}",
                        message.channel,
                        message.id
                    );
                    return Self::none();
                }
            },
        };
        if exempt {
            return Self::none();
        }

        match db.fetch_users(std::slice::from_ref(&message.author)).await {
            Ok(users) => {
                let now = now_ms();
                Self {
                    uploader_has_perk: users
                        .iter()
                        .any(|user| user.id == message.author && has_upload_perk(user, now)),
                    exempt: false,
                }
            }
            Err(error) => {
                log::warn!(
                    "attachment expiry: no author lookup for message {}: {error:?}",
                    message.id
                );
                Self::none()
            }
        }
    }

    /// The contexts for a list of messages, with one `fetch_users` for
    /// [`authors_needing_perk`] and none when the list holds no large
    /// attachment
    ///
    /// `channels` are the channels the caller already holds; a message
    /// whose channel is not among them has it fetched (one `fetch_channels`
    /// for all of those), only when it holds a large attachment.
    ///
    /// Infallible like [`AttachmentExpiry::for_message`]: after a failed
    /// lookup the affected messages get [`AttachmentExpiry::none`].
    pub async fn for_messages(
        db: &Database,
        messages: &[Message],
        channels: &[Channel],
    ) -> AttachmentExpiries {
        let authors = authors_needing_perk(messages);
        if authors.is_empty() {
            return AttachmentExpiries::default();
        }

        let mut exempt_by_channel: HashMap<String, bool> = HashMap::new();
        let mut unknown: Vec<String> = Vec::new();
        for message in messages.iter().filter(|m| m.holds_large_attachment()) {
            if exempt_by_channel.contains_key(&message.channel)
                || unknown.contains(&message.channel)
            {
                continue;
            }
            match channels.iter().find(|c| c.id() == message.channel) {
                Some(channel) => {
                    exempt_by_channel.insert(message.channel.clone(), is_exempt_channel(channel));
                }
                None => unknown.push(message.channel.clone()),
            }
        }

        if !unknown.is_empty() {
            match db.fetch_channels(&unknown).await {
                Ok(fetched) => {
                    for channel in &fetched {
                        exempt_by_channel
                            .insert(channel.id().to_string(), is_exempt_channel(channel));
                    }
                }
                Err(error) => {
                    log::warn!("attachment expiry: no channels {unknown:?}: {error:?}");
                }
            }
        }

        let perk_authors = match db.fetch_users(&authors).await {
            Ok(users) => {
                let now = now_ms();
                users
                    .into_iter()
                    .filter(|user| has_upload_perk(user, now))
                    .map(|user| user.id)
                    .collect()
            }
            Err(error) => {
                log::warn!("attachment expiry: no author lookup for {authors:?}: {error:?}");
                return AttachmentExpiries::default();
            }
        };

        AttachmentExpiries {
            exempt_by_channel,
            perk_authors,
        }
    }

    /// When `file`, an attachment of the message this context was built
    /// for, will be removed; `None` when it will not be
    pub fn deadline(&self, file: &File) -> Option<Timestamp> {
        large_attachment_deadline(
            file.size,
            file.uploaded_at,
            self.uploader_has_perk,
            self.exempt,
        )
    }
}

/// The contexts of a list of messages, from [`AttachmentExpiry::for_messages`]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttachmentExpiries {
    /// Whether each resolved channel is exempt; a channel that is absent
    /// was not resolved and gets no deadline
    exempt_by_channel: HashMap<String, bool>,
    /// Authors holding the upload perk
    perk_authors: HashSet<String>,
}

impl AttachmentExpiries {
    /// The context of one of the messages the lookup was built from
    pub fn get(&self, message: &Message) -> AttachmentExpiry {
        if !message.holds_large_attachment() {
            return AttachmentExpiry::none();
        }

        match self.exempt_by_channel.get(&message.channel) {
            Some(false) => AttachmentExpiry {
                uploader_has_perk: self.perk_authors.contains(&message.author),
                exempt: false,
            },
            Some(true) | None => AttachmentExpiry::none(),
        }
    }
}

impl File {
    /// Convert a message attachment to its wire form, with the time the
    /// cleanup job will remove it
    ///
    /// Every other use of a file (avatars, icons, embed media) converts
    /// with `From`, which never sets `expires_at`.
    pub fn into_attachment(self, expiry: AttachmentExpiry) -> v0::File {
        let expires_at = expiry.deadline(&self);
        v0::File {
            expires_at,
            ..self.into()
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // fixtures are stored directly
mod tests {
    use super::*;
    use crate::{ForwardedSnapshot, Metadata};

    const HOUR: Duration = Duration::from_secs(60 * 60);
    const DAY: Duration = Duration::from_secs(60 * 60 * 24);
    const LARGE: isize = SIZE_THRESHOLD as isize + 1;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("a timestamp")
    }

    fn file(id: &str, size: isize, uploaded_at: Option<Timestamp>) -> File {
        File {
            id: id.to_string(),
            tag: "attachments".to_string(),
            filename: "video.mp4".to_string(),
            hash: Some(format!("hash-{id}")),
            uploaded_at,
            // Deliberately a stranger: the perk is read from the message
            // author, never from here
            uploader_id: Some("01AEUPLOADERIDNEVERREAD001".to_string()),
            used_for: None,
            deleted: None,
            reported: None,
            metadata: Metadata::File,
            content_type: "video/mp4".to_string(),
            size,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        }
    }

    fn message(id: &str, channel: &str, author: &str, attachments: Vec<File>) -> Message {
        Message {
            id: id.to_string(),
            channel: channel.to_string(),
            author: author.to_string(),
            attachments: Some(attachments),
            ..Default::default()
        }
    }

    fn forward(id: &str, channel: &str, author: &str, attachments: Vec<File>) -> Message {
        Message {
            id: id.to_string(),
            channel: channel.to_string(),
            author: author.to_string(),
            forwarded: Some(ForwardedSnapshot {
                message_id: "01AEORIGINMESSAGE000000001".to_string(),
                channel_id: "01AEORIGINCHANNEL000000001".to_string(),
                server_id: None,
                author_id: Some("01AEORIGINAUTHOR0000000001".to_string()),
                content: None,
                attachments,
                original_sent_at: 1_767_225_600_000,
            }),
            ..Default::default()
        }
    }

    fn text_channel(id: &str, server: &str) -> Channel {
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

    fn direct_message(id: &str, a: &str, b: &str) -> Channel {
        Channel::DirectMessage {
            id: id.to_string(),
            active: true,
            recipients: vec![a.to_string(), b.to_string()],
            last_message_id: None,
        }
    }

    // ---- The policy ---------------------------------------------------------

    #[test]
    fn retention_boundaries_are_strict() {
        assert!(!past_retention(MAX_AGE, false));
        assert!(past_retention(MAX_AGE + Duration::from_nanos(1), false));
        assert!(!past_retention(PERK_MAX_AGE, true));
        assert!(past_retention(PERK_MAX_AGE + Duration::from_nanos(1), true));
        assert!(past_retention(HOUR * 25, false));
        assert!(!past_retention(DAY * 3, true));
        assert_eq!(PERK_MAX_AGE, DAY * PERK_RETENTION_DAYS as u32);
        assert_eq!(MAX_AGE, DAY);
    }

    /// Both windows, on an upload time that is already a whole minute: the
    /// deadline is exactly the upload time plus the window.
    #[test]
    fn deadline_is_the_upload_time_plus_the_window() {
        let uploaded = at("2026-03-01T10:15:00Z");
        assert_eq!(
            large_attachment_deadline(LARGE, Some(uploaded), false, false),
            Some(at("2026-03-02T10:15:00Z"))
        );
        assert_eq!(
            large_attachment_deadline(LARGE, Some(uploaded), true, false),
            Some(at("2026-03-08T10:15:00Z"))
        );
        assert_eq!(
            large_attachment_deadline_exact(LARGE, Some(uploaded), false, false),
            Some(at("2026-03-02T10:15:00Z"))
        );
    }

    #[test]
    fn no_deadline_at_or_under_the_threshold() {
        let uploaded = Some(at("2026-03-01T10:15:00Z"));
        let threshold = SIZE_THRESHOLD as isize;
        for size in [threshold, threshold - 1, 1, 0, -1] {
            assert_eq!(
                large_attachment_deadline(size, uploaded, false, false),
                None,
                "{size}"
            );
            assert_eq!(
                large_attachment_deadline(size, uploaded, true, false),
                None,
                "{size}"
            );
            assert_eq!(
                large_attachment_deadline_exact(size, uploaded, false, false),
                None,
                "{size}"
            );
        }
        assert!(large_attachment_deadline(threshold + 1, uploaded, false, false).is_some());
    }

    #[test]
    fn no_deadline_without_an_upload_time_or_when_exempt() {
        let uploaded = Some(at("2026-03-01T10:15:00Z"));
        assert_eq!(large_attachment_deadline(LARGE, None, false, false), None);
        assert_eq!(large_attachment_deadline(LARGE, None, true, false), None);
        assert_eq!(
            large_attachment_deadline(LARGE, uploaded, false, true),
            None
        );
        assert_eq!(large_attachment_deadline(LARGE, uploaded, true, true), None);
        assert_eq!(
            large_attachment_deadline_exact(LARGE, uploaded, true, true),
            None
        );
    }

    /// Control: rounding down (or not rounding) fails the first three
    /// assertions; rounding a whole minute up to the next fails the last.
    #[test]
    fn deadline_rounds_up_to_the_whole_minute() {
        let cases = [
            ("2026-03-01T10:15:00.001Z", "2026-03-02T10:16:00Z"),
            ("2026-03-01T10:15:29.5Z", "2026-03-02T10:16:00Z"),
            ("2026-03-01T10:15:59.999Z", "2026-03-02T10:16:00Z"),
            ("2026-03-01T23:59:30Z", "2026-03-03T00:00:00Z"),
            ("2026-03-01T10:15:00Z", "2026-03-02T10:15:00Z"),
        ];
        for (uploaded, expected) in cases {
            assert_eq!(
                large_attachment_deadline(LARGE, Some(at(uploaded)), false, false),
                Some(at(expected)),
                "{uploaded}"
            );
        }
    }

    /// The parity the cleanup job relies on: a file is past retention
    /// exactly when now is after the exact deadline, and the served value
    /// is never earlier than the exact one and less than a minute later.
    #[test]
    fn served_deadline_is_never_earlier_than_the_pruning_instant() {
        let minute = iso8601_timestamp::Duration::minutes(1);
        let nanosecond = iso8601_timestamp::Duration::nanoseconds(1);

        for uploaded in [
            "2026-03-01T10:15:00Z",
            "2026-03-01T10:15:00.000000001Z",
            "2026-03-01T10:15:42.123456789Z",
        ] {
            let uploaded = at(uploaded);
            for perk in [false, true] {
                let exact = large_attachment_deadline_exact(LARGE, Some(uploaded), perk, false)
                    .expect("exact");
                let served =
                    large_attachment_deadline(LARGE, Some(uploaded), perk, false).expect("served");

                assert!(served >= exact, "{uploaded:?} {perk}");
                assert!(served.duration_since(exact) < minute, "{uploaded:?} {perk}");
                assert_eq!(
                    served
                        .duration_since(Timestamp::UNIX_EPOCH)
                        .whole_nanoseconds()
                        % 60_000_000_000,
                    0
                );

                let age =
                    |now: Timestamp| Duration::try_from(now.duration_since(uploaded)).unwrap();
                assert!(!past_retention(age(exact), perk), "at the deadline");
                assert!(
                    past_retention(age(exact.checked_add(nanosecond).unwrap()), perk),
                    "just after the deadline"
                );
            }
        }
    }

    // ---- Which messages need a lookup ---------------------------------------

    #[test]
    fn holds_large_attachment_reads_attachments_and_the_forwarded_snapshot() {
        let uploaded = Some(at("2026-03-01T10:15:00Z"));
        let small = file("small", 1_000, uploaded);
        let at_threshold = file("threshold", SIZE_THRESHOLD as isize, uploaded);
        let undated = file("undated", LARGE, None);
        let large = file("large", LARGE, uploaded);

        assert!(!Message::default().holds_large_attachment());
        assert!(!message("m", "c", "a", vec![]).holds_large_attachment());
        assert!(!message(
            "m",
            "c",
            "a",
            vec![small.clone(), at_threshold.clone(), undated.clone()]
        )
        .holds_large_attachment());
        assert!(message("m", "c", "a", vec![small.clone(), large.clone()]).holds_large_attachment());
        assert!(!forward("m", "c", "a", vec![small, undated]).holds_large_attachment());
        assert!(forward("m", "c", "a", vec![large]).holds_large_attachment());
    }

    #[test]
    fn authors_needing_perk_on_mixed_pages() {
        let uploaded = Some(at("2026-03-01T10:15:00Z"));
        let small = || file("small", 1_000, uploaded);
        let large = || file("large", LARGE, uploaded);

        // No large file anywhere: nobody, so no lookup
        let quiet = vec![
            message("m1", "c", "alice", vec![small()]),
            message("m2", "c", "bob", vec![]),
            Message {
                id: "m3".to_string(),
                channel: "c".to_string(),
                author: "carol".to_string(),
                ..Default::default()
            },
            forward("m4", "c", "dave", vec![small()]),
            message("m5", "c", "erin", vec![file("undated", LARGE, None)]),
        ];
        assert_eq!(authors_needing_perk(&quiet), Vec::<String>::new());
        assert_eq!(authors_needing_perk(&[]), Vec::<String>::new());

        // Several authors; only those with a large file, once each, in
        // first-seen order; a forwarded snapshot counts for the forwarder
        let mixed = vec![
            message("m1", "c", "alice", vec![small()]),
            message("m2", "c", "bob", vec![small(), large()]),
            message("m3", "c", "carol", vec![]),
            forward("m4", "c", "dave", vec![large()]),
            message("m5", "c", "bob", vec![large()]),
            message("m6", "c", "webhook", vec![large()]),
            message("m7", "c", "alice", vec![small()]),
        ];
        assert_eq!(authors_needing_perk(&mixed), vec!["bob", "dave", "webhook"]);
    }

    // ---- The serializer, on both drivers ------------------------------------

    const SERVER: &str = "01AESERVER0000000000000001";
    const CHANNEL: &str = "01AECHANNEL000000000000001";
    const EXEMPT_CHANNEL: &str = "01AECHANNELEXEMPT000000001";
    const DM: &str = "01AEDM00000000000000000001";
    const PLAIN: &str = "01AEAUTHORPLAIN00000000001";
    const PERK: &str = "01AEAUTHORPERK000000000001";
    const WEBHOOK: &str = "01AEWEBHOOK000000000000001";

    const UPLOADED: &str = "2026-03-01T10:15:30Z";
    const PLAIN_DEADLINE: &str = "2026-03-02T10:16:00Z";
    const PERK_DEADLINE: &str = "2026-03-08T10:16:00Z";

    async fn store_user(db: &Database, id: &str, referrals: i32) {
        db.insert_user(&crate::User {
            id: id.to_string(),
            username: id.to_lowercase(),
            discriminator: "0001".to_string(),
            referral_count: Some(referrals),
            ..Default::default()
        })
        .await
        .expect("user");
    }

    /// Two users (one with enough referrals for the upload perk, checked
    /// here so the fixture cannot silently stop granting it), a channel in
    /// an ordinary server, one in the exempt server, and a direct message
    async fn fixture(db: &Database) {
        store_user(db, PLAIN, 0).await;
        store_user(db, PERK, 1_000).await;
        let users = db
            .fetch_users(&[PLAIN.to_string(), PERK.to_string()])
            .await
            .expect("users");
        let perks: HashMap<&str, bool> = users
            .iter()
            .map(|user| (user.id.as_str(), has_upload_perk(user, now_ms())))
            .collect();
        assert_eq!(perks, HashMap::from([(PLAIN, false), (PERK, true)]));

        for channel in [
            text_channel(CHANNEL, SERVER),
            text_channel(EXEMPT_CHANNEL, EXEMPT_SERVER_IDS[0]),
            direct_message(DM, PLAIN, PERK),
        ] {
            db.insert_channel(&channel).await.expect("channel");
        }
    }

    fn large_file(id: &str) -> File {
        file(id, LARGE, Some(at(UPLOADED)))
    }

    fn small_file(id: &str) -> File {
        file(id, 1_000, Some(at(UPLOADED)))
    }

    /// `(file id, expires_at)` of each file in a list
    type Dated = Vec<(String, Option<Timestamp>)>;

    /// The deadlines of a wire message's own attachments
    fn deadlines(message: &v0::Message) -> Dated {
        message
            .attachments
            .iter()
            .flatten()
            .map(|file| (file.id.clone(), file.expires_at))
            .collect()
    }

    fn forwarded_deadlines(message: &v0::Message) -> Dated {
        message
            .forwarded
            .iter()
            .flat_map(|forwarded| forwarded.attachments.iter())
            .map(|file| (file.id.clone(), file.expires_at))
            .collect()
    }

    async fn serialize(db: &Database, message: &Message, channel: Option<&Channel>) -> v0::Message {
        let expiry = AttachmentExpiry::for_message(db, message, channel).await;
        message.clone().into_model(None, None, expiry)
    }

    #[tokio::test]
    async fn serializer_dates_large_files_by_the_authors_perk() {
        database_test!(|db| async move {
            fixture(&db).await;
            let plain_deadline = Some(at(PLAIN_DEADLINE));
            let perk_deadline = Some(at(PERK_DEADLINE));

            // Without the perk: 24 hours, on the large file only
            let by_plain = message("m1", CHANNEL, PLAIN, vec![small_file("s"), large_file("l")]);
            assert_eq!(
                AttachmentExpiry::for_message(&db, &by_plain, None).await,
                AttachmentExpiry {
                    uploader_has_perk: false,
                    exempt: false
                }
            );
            assert_eq!(
                deadlines(&serialize(&db, &by_plain, None).await),
                vec![("s".to_string(), None), ("l".to_string(), plain_deadline)]
            );

            // With the perk: the perk window
            let by_perk = message("m2", CHANNEL, PERK, vec![large_file("l")]);
            assert_eq!(
                AttachmentExpiry::for_message(&db, &by_perk, None).await,
                AttachmentExpiry {
                    uploader_has_perk: true,
                    exempt: false
                }
            );
            assert_eq!(
                deadlines(&serialize(&db, &by_perk, None).await),
                vec![("l".to_string(), perk_deadline)]
            );

            // A webhook author matches no user: 24 hours
            let by_webhook = message("m3", CHANNEL, WEBHOOK, vec![large_file("l")]);
            assert_eq!(
                deadlines(&serialize(&db, &by_webhook, None).await),
                vec![("l".to_string(), plain_deadline)]
            );

            // A forwarded snapshot's files follow the FORWARDER's perk
            let forwarded = forward("m4", CHANNEL, PERK, vec![small_file("s"), large_file("l")]);
            assert_eq!(
                forwarded_deadlines(&serialize(&db, &forwarded, None).await),
                vec![("s".to_string(), None), ("l".to_string(), perk_deadline)]
            );
            let forwarded = forward("m5", CHANNEL, PLAIN, vec![large_file("l")]);
            assert_eq!(
                forwarded_deadlines(&serialize(&db, &forwarded, None).await),
                vec![("l".to_string(), plain_deadline)]
            );

            // A direct message is never exempt
            let in_dm = message("m6", DM, PERK, vec![large_file("l")]);
            assert_eq!(
                deadlines(&serialize(&db, &in_dm, None).await),
                vec![("l".to_string(), perk_deadline)]
            );

            // The supplied channel gives the same answer as the fetched one
            let channel = db.fetch_channel(CHANNEL).await.expect("channel");
            assert_eq!(
                deadlines(&serialize(&db, &by_perk, Some(&channel)).await),
                vec![("l".to_string(), perk_deadline)]
            );

            // The wire form carries it as `expires_at`, and omits it when absent
            let json = serde_json::to_value(serialize(&db, &by_plain, None).await).expect("json");
            assert_eq!(json["attachments"][0].get("expires_at"), None);
            assert_eq!(
                json["attachments"][1]["expires_at"],
                serde_json::json!("2026-03-02T10:16:00.000Z")
            );
        });
    }

    #[tokio::test]
    async fn serializer_puts_no_deadline_in_an_exempt_server() {
        database_test!(|db| async move {
            fixture(&db).await;

            for author in [PLAIN, PERK, WEBHOOK] {
                let own = message("m1", EXEMPT_CHANNEL, author, vec![large_file("l")]);
                assert_eq!(
                    AttachmentExpiry::for_message(&db, &own, None).await,
                    AttachmentExpiry::none(),
                    "{author}"
                );
                assert_eq!(
                    deadlines(&serialize(&db, &own, None).await),
                    vec![("l".to_string(), None)],
                    "{author}"
                );

                let forwarded = forward("m2", EXEMPT_CHANNEL, author, vec![large_file("l")]);
                assert_eq!(
                    forwarded_deadlines(&serialize(&db, &forwarded, None).await),
                    vec![("l".to_string(), None)],
                    "{author}"
                );
            }

            // A supplied channel that is not the message's is not trusted:
            // the message's own channel is read instead
            let wrong = db.fetch_channel(CHANNEL).await.expect("channel");
            let own = message("m3", EXEMPT_CHANNEL, PLAIN, vec![large_file("l")]);
            assert_eq!(
                deadlines(&serialize(&db, &own, Some(&wrong)).await),
                vec![("l".to_string(), None)]
            );
            let exempt = db.fetch_channel(EXEMPT_CHANNEL).await.expect("channel");
            let ordinary = message("m4", CHANNEL, PLAIN, vec![large_file("l")]);
            assert_eq!(
                deadlines(&serialize(&db, &ordinary, Some(&exempt)).await),
                vec![("l".to_string(), Some(at(PLAIN_DEADLINE)))]
            );
        });
    }

    /// A failed lookup gives no deadline rather than a wrong one: the
    /// channel of this message does not exist.
    #[tokio::test]
    async fn serializer_puts_no_deadline_when_the_channel_is_unknown() {
        database_test!(|db| async move {
            fixture(&db).await;
            let lost = message(
                "m1",
                "01AECHANNELMISSING00000001",
                PERK,
                vec![large_file("l")],
            );

            assert_eq!(
                AttachmentExpiry::for_message(&db, &lost, None).await,
                AttachmentExpiry::none()
            );
            assert_eq!(
                AttachmentExpiry::for_messages(&db, std::slice::from_ref(&lost), &[])
                    .await
                    .get(&lost),
                AttachmentExpiry::none()
            );
        });
    }

    #[tokio::test]
    async fn list_lookup_matches_the_single_lookup() {
        database_test!(|db| async move {
            fixture(&db).await;

            let page = vec![
                message("m1", CHANNEL, PLAIN, vec![small_file("s")]),
                message("m2", CHANNEL, PLAIN, vec![large_file("l")]),
                message("m3", CHANNEL, PERK, vec![large_file("l")]),
                message("m4", CHANNEL, WEBHOOK, vec![large_file("l")]),
                forward("m5", CHANNEL, PERK, vec![large_file("l")]),
                message("m6", EXEMPT_CHANNEL, PERK, vec![large_file("l")]),
                message("m7", DM, PERK, vec![large_file("l")]),
                message("m8", CHANNEL, PERK, vec![small_file("s")]),
            ];
            let dated = |perk| AttachmentExpiry {
                uploader_has_perk: perk,
                exempt: false,
            };
            let expected = [
                AttachmentExpiry::none(),
                dated(false),
                dated(true),
                dated(false),
                dated(true),
                AttachmentExpiry::none(),
                dated(true),
                AttachmentExpiry::none(),
            ];

            // No channel supplied, one supplied, all supplied
            let known = db.fetch_channel(CHANNEL).await.expect("channel");
            let all = db
                .fetch_channels(&[
                    CHANNEL.to_string(),
                    EXEMPT_CHANNEL.to_string(),
                    DM.to_string(),
                ])
                .await
                .expect("channels");
            for channels in [&[][..], std::slice::from_ref(&known), &all[..]] {
                let lookup = AttachmentExpiry::for_messages(&db, &page, channels).await;
                for (message, expected) in page.iter().zip(expected) {
                    assert_eq!(lookup.get(message), expected, "{}", message.id);
                    assert_eq!(
                        AttachmentExpiry::for_message(&db, message, None).await,
                        expected,
                        "{}",
                        message.id
                    );
                }
            }

            // A page without a large file builds the empty lookup
            let quiet = vec![message("m1", CHANNEL, PERK, vec![small_file("s")])];
            assert_eq!(
                AttachmentExpiry::for_messages(&db, &quiet, &[]).await,
                AttachmentExpiries::default()
            );
        });
    }

    // ---- Published events (need Redis at `REDIS_URI`) -----------------------

    use crate::events::client::EventV1;

    fn fresh_id() -> String {
        ulid::Ulid::new().to_string()
    }

    /// Every event published on `topics` until `done` says the last
    /// expected one arrived, then one more second for anything after it.
    /// Run `act` only after subscribing.
    async fn published<F, Fut>(
        topics: &[&str],
        act: F,
        done: impl Fn(&EventV1) -> bool,
    ) -> Vec<EventV1>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        use futures::StreamExt;

        let mut pubsub = redis_kiss::open_pubsub_connection()
            .await
            .expect("pubsub connection");
        for topic in topics {
            pubsub.subscribe(*topic).await.expect("subscribe");
        }
        let mut stream = pubsub.on_message();

        act().await;

        let mut seen = Vec::new();
        let mut finished = false;
        loop {
            let wait = Duration::from_secs(if finished { 1 } else { 5 });
            let msg = match tokio::time::timeout(wait, stream.next()).await {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(_) if finished => break,
                Err(_) => panic!(
                    "positive control: the expected event never arrived (is Redis at REDIS_URI up?); saw {seen:?}"
                ),
            };
            let event = redis_kiss::decode_payload::<EventV1>(&msg)
                .expect("undecodable payload on a channel topic");
            finished |= done(&event);
            seen.push(event);
        }
        seen
    }

    /// The live `Message` event of a send into the exempt server carries no
    /// `expires_at`, with nobody handing the send path a channel: it reads
    /// the server itself. The same send into an ordinary server is the
    /// positive control and carries the deadline.
    ///
    /// Control: `for_message` treating an unsupplied channel as "no
    /// server" -> the exempt event carries a deadline.
    #[tokio::test]
    async fn live_message_event_in_an_exempt_server_carries_no_deadline() {
        database_test!(|db| async move {
            fixture(&db).await;
            // Fresh channel ids, so nothing else publishes on these topics
            let exempt_channel = fresh_id();
            let ordinary_channel = fresh_id();
            db.insert_channel(&text_channel(&exempt_channel, EXEMPT_SERVER_IDS[0]))
                .await
                .expect("channel");
            db.insert_channel(&text_channel(&ordinary_channel, SERVER))
                .await
                .expect("channel");

            let exempt_id = fresh_id();
            let ordinary_id = fresh_id();
            let mut in_exempt = message(&exempt_id, &exempt_channel, PLAIN, vec![large_file("l")]);
            let mut in_ordinary = message(
                &ordinary_id,
                &ordinary_channel,
                PLAIN,
                vec![large_file("l")],
            );

            let send_db = db.clone();
            let events = published(
                &[&exempt_channel, &ordinary_channel],
                || async move {
                    // The ordinary one last, so its event comes after
                    for message in [&mut in_exempt, &mut in_ordinary] {
                        message
                            .send_without_notifications(&send_db, None, None, false, false, true)
                            .await
                            .expect("send");
                    }
                },
                |event| matches!(event, EventV1::Message(message) if message.id == ordinary_id),
            )
            .await;

            let sent: Vec<(String, Dated)> = events
                .iter()
                .filter_map(|event| match event {
                    EventV1::Message(message) => Some((message.id.clone(), deadlines(message))),
                    _ => None,
                })
                .collect();
            assert_eq!(
                sent,
                vec![
                    (exempt_id.clone(), vec![("l".to_string(), None)]),
                    (
                        ordinary_id.clone(),
                        vec![("l".to_string(), Some(at(PLAIN_DEADLINE)))]
                    ),
                ]
            );
        });
    }

    /// After a strip, the update lists the files that remain and each
    /// remaining large file still carries its `expires_at`, in the
    /// message's own attachments and in its forwarded snapshot.
    ///
    /// Control: the partial converted with `AttachmentExpiry::none()` ->
    /// both remaining files lose their deadline.
    #[tokio::test]
    async fn update_after_a_strip_keeps_the_deadline_of_what_remains() {
        database_test!(|db| async move {
            fixture(&db).await;
            let channel = fresh_id();
            db.insert_channel(&text_channel(&channel, SERVER))
                .await
                .expect("channel");

            let own_id = fresh_id();
            let own = message(
                &own_id,
                &channel,
                PERK,
                vec![large_file("gone"), small_file("small"), large_file("kept")],
            );
            let forward_id = fresh_id();
            let forwarded = forward(
                &forward_id,
                &channel,
                PLAIN,
                vec![large_file("gone"), large_file("kept")],
            );
            for message in [&own, &forwarded] {
                db.insert_message(message).await.expect("message");
                db.remove_message_attachment(&message.id, "gone")
                    .await
                    .expect("strip");
            }

            let publish_db = db.clone();
            let ids = [own_id.clone(), forward_id.clone()];
            let events = published(
                &[&channel],
                || async move {
                    for id in ids {
                        publish_db
                            .fetch_message(&id)
                            .await
                            .expect("message")
                            .publish_attachments_changed(&publish_db)
                            .await;
                    }
                },
                |event| matches!(event, EventV1::MessageUpdate { id, .. } if *id == forward_id),
            )
            .await;

            /// `(message id, attachments, forwarded attachments, clear)`
            type Update = (String, Option<Dated>, Option<Dated>, Vec<v0::FieldsMessage>);
            let updates: Vec<Update> = events
                .into_iter()
                .map(|event| match event {
                    EventV1::MessageUpdate {
                        id, data, clear, ..
                    } => {
                        let dated = |files: Vec<v0::File>| -> Dated {
                            files
                                .into_iter()
                                .map(|file| (file.id, file.expires_at))
                                .collect()
                        };
                        // Only the two lists are sent, and nothing marks an edit
                        assert_eq!(data.edited, None, "{id}");
                        assert_eq!(data.content, None, "{id}");
                        (
                            id,
                            data.attachments.map(dated),
                            data.forwarded.map(|forwarded| dated(forwarded.attachments)),
                            clear,
                        )
                    }
                    other => panic!("unexpected event {other:?}"),
                })
                .collect();

            assert_eq!(
                updates,
                vec![
                    (
                        own_id.clone(),
                        Some(vec![
                            ("small".to_string(), None),
                            ("kept".to_string(), Some(at(PERK_DEADLINE))),
                        ]),
                        None,
                        vec![],
                    ),
                    (
                        forward_id.clone(),
                        Some(vec![]),
                        Some(vec![("kept".to_string(), Some(at(PLAIN_DEADLINE)))]),
                        vec![],
                    ),
                ]
            );
        });
    }

    // ---- The wire field is output only --------------------------------------

    /// A client-supplied `expires_at` does not survive the conversion to
    /// the stored type, and converting back sets none.
    #[test]
    fn a_supplied_expires_at_is_discarded() {
        let supplied: v0::File = serde_json::from_value(serde_json::json!({
            "_id": "01AEFILE000000000000000001",
            "tag": "attachments",
            "filename": "video.mp4",
            "metadata": { "type": "File" },
            "content_type": "video/mp4",
            "size": LARGE,
            "expires_at": "2099-01-01T00:00:00.000Z"
        }))
        .expect("a wire file");
        assert_eq!(supplied.expires_at, Some(at("2099-01-01T00:00:00Z")));

        let stored: File = supplied.into();
        assert_eq!(stored.uploaded_at, None);
        let stored_json = serde_json::to_value(&stored).expect("json");
        assert_eq!(stored_json.get("expires_at"), None, "{stored_json}");

        let back: v0::File = stored.clone().into();
        assert_eq!(back.expires_at, None);
        for expiry in [
            AttachmentExpiry::none(),
            AttachmentExpiry {
                uploader_has_perk: false,
                exempt: false,
            },
            AttachmentExpiry {
                uploader_has_perk: true,
                exempt: false,
            },
        ] {
            assert_eq!(stored.clone().into_attachment(expiry).expires_at, None);
        }
        let back_json = serde_json::to_value(&back).expect("json");
        assert_eq!(back_json.get("expires_at"), None, "{back_json}");
    }

    /// `none()` dates nothing, whatever the file.
    #[test]
    fn the_none_context_dates_nothing() {
        let large = large_file("l");
        assert_eq!(AttachmentExpiry::none().deadline(&large), None);
        assert_eq!(
            large
                .clone()
                .into_attachment(AttachmentExpiry::none())
                .expires_at,
            None
        );
        assert_eq!(
            large
                .into_attachment(AttachmentExpiry {
                    uploader_has_perk: false,
                    exempt: false
                })
                .expires_at,
            Some(at(PLAIN_DEADLINE))
        );
    }
}
