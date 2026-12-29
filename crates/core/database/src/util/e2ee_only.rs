//! Encrypted-only accounts and groups.
//!
//! An account can ask that its direct messages and groups only ever carry
//! end-to-end encrypted messages (`User::e2ee_only`), and a group created
//! with such a member is marked the same way (`Channel::Group::e2ee_only`).
//! Encrypted messages never pass through the message routes, so every write
//! those routes would store in such a conversation is a plain one, and the
//! checks here refuse it with `EncryptionRequired`.
//!
//! The checks are a safety net behind the apps, which decide for themselves
//! and never send a plain message there in the first place.
//!
//! `[features.e2ee] only_enforced = false` lifts every encrypted-only
//! refusal at once and leaves the stored flags alone.
//!
//! A direct message can also carry the encrypted mark (`E2EEDmMark`), which
//! apps set when they send it an encrypted text message. While
//! `[features.e2ee] dm_mark` is on, a plain write into a marked direct
//! message needs a session bound to one of the author's devices; without
//! one it is refused with `dm`, unless neither account has a published
//! device. The mark has its own switch: `only_enforced` does not lift it,
//! and with `dm_mark` off stored marks refuse nothing. A plain message sent
//! from a device-bound session clears the mark
//! ([`dm_mark_clear_after_plain_send`]), since the conversation is then no
//! longer encrypted.

use revolt_config::E2EEFeatures;
use revolt_result::{Error, ErrorType, Result};

use crate::{Channel, Database, E2EEIdentity, Session, User};

/// The author's own account is encrypted-only
pub const SIDE_SENDER: &str = "sender";

/// The other account in the direct message (or the account joining a group)
/// is encrypted-only
pub const SIDE_RECIPIENT: &str = "recipient";

/// The group is marked encrypted-only
pub const SIDE_GROUP: &str = "group";

/// An account to be added to a marked group cannot take encrypted messages
pub const SIDE_MEMBER: &str = "member";

/// The direct message is marked encrypted and the write did not come from a
/// session bound to one of the author's devices. The way out is to write
/// from an app session bound to one of the author's devices or, with no
/// device left on the account, to clear the mark with
/// `DELETE /e2ee/dm_marks/{channel_id}`.
pub const SIDE_DM: &str = "dm";

/// Most members a group marked encrypted-only may have
pub const E2EE_GROUP_MAX: usize = 24;

/// File tag message attachments are uploaded under (see
/// `File::use_attachment`)
const ATTACHMENTS_TAG: &str = "attachments";

/// Whether the encrypted-only refusals are switched on.
///
/// The single source of truth for every encrypted-only gate, like
/// `antispam::dm_pause_enforced`. The direct message mark has its own
/// switch, `dm_mark`.
pub fn enforced(cfg: &E2EEFeatures) -> bool {
    cfg.only_enforced
}

/// The refusal, naming which side requires encryption (one of the `SIDE_*`
/// constants).
pub fn refused(side: &str) -> Error {
    create_error!(EncryptionRequired {
        side: side.to_string()
    })
}

/// Whether `author` may write a plain message (or any other plain content)
/// into `channel` from `session`.
///
/// The encrypted-only rule ([`only_rule`]) decides first, so its refusals
/// (`sender`, `recipient`, `group`) win; then the direct message mark rule:
///
/// - Only while `[features.e2ee] dm_mark` is on (whatever `only_enforced`
///   says) and only for a direct message; nothing else is read.
/// - A direct message with no mark: allowed. A failed mark read is
///   returned, so it never lets a plain write through.
/// - A `session` bound to one of the author's devices: allowed.
/// - Otherwise (no session, as for a bot or crond, or a session bound to
///   none of the author's devices): refused with `dm` when the author's
///   stored `has_devices` is set, with no further read. When it is not
///   set, the devices are read: refused with `dm` if the author or the
///   other account has one, allowed when neither has.
///
/// A `dm` refusal is left by writing from an app session bound to one of
/// the author's devices or, with no device left on the account, by clearing
/// the mark with `DELETE /e2ee/dm_marks/{channel_id}`.
pub async fn plain_write_allowed(
    db: &Database,
    cfg: &E2EEFeatures,
    author: &User,
    channel: &Channel,
    peer: Option<&User>,
    session: Option<&Session>,
) -> Result<()> {
    only_rule(db, cfg, author, channel, peer).await?;
    dm_mark_rule(db, cfg, author, channel, session).await
}

/// The encrypted-only rule of [`plain_write_allowed`], without the direct
/// message mark. The send funnel (`Message::e2ee_only_send_allowed`) calls
/// this alone: it holds no session, and the routes and crond have already
/// decided the mark.
///
/// - Always allowed while the refusals are switched off.
/// - Saved Notes and every server channel: allowed.
/// - Direct message: refused with `sender` if the author is encrypted-only,
///   else with `recipient` if the other account is. `peer` saves the lookup
///   when the caller already holds the other account; without it the other
///   id in `recipients` is fetched. A peer that does not exist is allowed
///   through (the route's own checks fail it); any other database error is
///   returned, so a failed lookup never lets a plain write through.
/// - Group: refused with `group` if the group is marked, else with `sender`
///   if the author is encrypted-only.
pub(crate) async fn only_rule(
    db: &Database,
    cfg: &E2EEFeatures,
    author: &User,
    channel: &Channel,
    peer: Option<&User>,
) -> Result<()> {
    if !enforced(cfg) {
        return Ok(());
    }

    match channel {
        Channel::DirectMessage { recipients, .. } => {
            if author.e2ee_only {
                return Err(refused(SIDE_SENDER));
            }

            let peer_requires = match peer {
                Some(peer) => peer.e2ee_only,
                None => match recipients.iter().find(|id| *id != &author.id) {
                    Some(peer_id) => match db.fetch_user(peer_id).await {
                        Ok(peer) => peer.e2ee_only,
                        Err(Error {
                            error_type: ErrorType::NotFound,
                            ..
                        }) => false,
                        Err(error) => return Err(error),
                    },
                    None => false,
                },
            };

            if peer_requires {
                return Err(refused(SIDE_RECIPIENT));
            }

            Ok(())
        }
        Channel::Group {
            e2ee_only: true, ..
        } => Err(refused(SIDE_GROUP)),
        Channel::Group { .. } => {
            if author.e2ee_only {
                return Err(refused(SIDE_SENDER));
            }

            Ok(())
        }
        Channel::SavedMessages { .. }
        | Channel::TextChannel { .. }
        | Channel::Thread { .. }
        | Channel::Forum { .. } => Ok(()),
    }
}

/// The direct message mark rule of [`plain_write_allowed`]
async fn dm_mark_rule(
    db: &Database,
    cfg: &E2EEFeatures,
    author: &User,
    channel: &Channel,
    session: Option<&Session>,
) -> Result<()> {
    if !cfg.dm_mark {
        return Ok(());
    }

    let Channel::DirectMessage { id, recipients, .. } = channel else {
        return Ok(());
    };

    if db.fetch_e2ee_dm_mark(id).await?.is_none() {
        return Ok(());
    }

    if session_is_device_bound(db, &author.id, session).await? {
        return Ok(());
    }

    if author.has_devices {
        return Err(refused(SIDE_DM));
    }

    // The stored flag is not trusted when it says no device: read them
    let mut ids = vec![author.id.clone()];
    ids.extend(recipients.iter().filter(|id| *id != &author.id).cloned());
    if db.fetch_e2ee_user_ids_with_identity(&ids).await?.is_empty() {
        Ok(())
    } else {
        Err(refused(SIDE_DM))
    }
}

/// Whether `session` is bound to one of `author_id`'s devices. No session
/// is not bound; a session with an empty id is not bound either (an empty
/// id would match a device row that is bound to no session). Any error
/// other than "not bound" is returned.
///
/// The one bound-session test of the direct message mark: the guard, the
/// clear after a plain send and the mark clear route
/// (`DELETE /e2ee/dm_marks/{channel_id}`) all decide through it.
pub async fn session_is_device_bound(
    db: &Database,
    author_id: &str,
    session: Option<&Session>,
) -> Result<bool> {
    let session_id = match session {
        Some(session) if !session.id.is_empty() => &session.id,
        _ => return Ok(false),
    };

    match E2EEIdentity::require_device_bound_session(db, author_id, session_id).await {
        Ok(()) => Ok(true),
        Err(error) if matches!(error.error_type, ErrorType::NotAuthenticated) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Clear the direct message mark after `author` stored a plain message in
/// `channel` from `session`: the app sent plain text from a device-bound
/// session, so the conversation is no longer encrypted.
///
/// Only while `[features.e2ee] dm_mark` is on, for a direct message that
/// has a mark, and for a session bound to one of the author's devices;
/// anything else is left alone. Best effort: an error is reported and the
/// mark stays. Called by the message send route after the message is
/// stored, and by nothing else.
pub async fn dm_mark_clear_after_plain_send(
    db: &Database,
    cfg: &E2EEFeatures,
    author: &User,
    channel: &Channel,
    session: Option<&Session>,
) {
    if !cfg.dm_mark {
        return;
    }

    let Channel::DirectMessage { id, .. } = channel else {
        return;
    };

    match db.fetch_e2ee_dm_mark(id).await {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(error) => {
            revolt_config::capture_error(&error);
            return;
        }
    }

    match session_is_device_bound(db, &author.id, session).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            revolt_config::capture_error(&error);
            return;
        }
    }

    if let Err(error) = db.clear_e2ee_dm_mark(id).await {
        revolt_config::capture_error(&error);
    }
}

/// Whether a plain write with no user account behind it (a webhook) may go
/// into `channel`.
///
/// Refused with `group` only while the refusals are switched on and the
/// channel is a group marked encrypted-only.
pub fn plain_write_allowed_unauthored(cfg: &E2EEFeatures, channel: &Channel) -> Result<()> {
    if !enforced(cfg) {
        return Ok(());
    }

    match channel {
        Channel::Group {
            e2ee_only: true, ..
        } => Err(refused(SIDE_GROUP)),
        _ => Ok(()),
    }
}

/// Mark the attachments named by a refused request as deleted, so a plain
/// file uploaded for a message the server refused does not stay in storage
/// until the dangling file sweep.
///
/// Best effort and never fails the request. A file is marked only when all
/// of these hold; anything else is left alone:
///
/// - it is a message attachment upload,
/// - no message has claimed it (no `used_for`),
/// - it was uploaded by `author_id`.
///
/// The check and the mark are two steps, as in the dangling file sweep.
pub async fn release_refused_attachments(db: &Database, author_id: &str, ids: &[String]) {
    for id in ids {
        let file = match db.fetch_attachment(ATTACHMENTS_TAG, id).await {
            Ok(file) => file,
            Err(_) => continue,
        };

        if file.used_for.is_some()
            || file.deleted.is_some_and(|v| v)
            || file.uploader_id.as_deref() != Some(author_id)
        {
            continue;
        }

        if let Err(err) = db.mark_attachment_as_deleted(&file.id).await {
            revolt_config::capture_error(&err);
        }
    }
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::Timestamp;
    use ulid::Ulid;

    use super::*;
    use crate::{E2EEDmMark, E2EESignedKey, File, FileUsedFor, FileUsedForType, Message, Metadata};

    fn config(only_enforced: bool) -> E2EEFeatures {
        E2EEFeatures {
            only_enforced,
            ..Default::default()
        }
    }

    fn mark_config(only_enforced: bool, dm_mark: bool) -> E2EEFeatures {
        E2EEFeatures {
            only_enforced,
            dm_mark,
            ..Default::default()
        }
    }

    /// An open account whose stored device flag is `has_devices`
    fn flagged(has_devices: bool) -> User {
        User {
            has_devices,
            ..user(false)
        }
    }

    /// A session of `user_id` with the id `id`
    fn session(user_id: &str, id: &str) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        }
    }

    /// Publish a device for `user_id` bound to `session_id` (`""` is a device
    /// bound to no session)
    async fn publish(db: &Database, user_id: &str, session_id: &str) {
        let device_id = Ulid::new().to_string().to_lowercase();
        let unique = format!("{user_id}{device_id}");
        db.insert_e2ee_identity(&E2EEIdentity {
            id: E2EEIdentity::composite_id(user_id, &device_id),
            user_id: user_id.to_string(),
            device_id,
            protocol_version: 1,
            ed25519_key: format!("ed{unique}"),
            curve25519_key: format!("cv{unique}"),
            signature: "signature".to_string(),
            fallback_key: E2EESignedKey {
                key_id: "fallback0".to_string(),
                key: format!("fb{unique}"),
                signature: "signature".to_string(),
            },
            previous_fallback_key: None,
            created_at: Timestamp::now_utc(),
            last_seen_at: Timestamp::now_utc(),
            last_session_id: session_id.to_string(),
            features: 0,
            features_signature: None,
        })
        .await
        .unwrap();
    }

    /// Store the encrypted mark under `channel`'s id, whatever its kind
    async fn mark(db: &Database, channel: &Channel) {
        let recipients = match channel {
            Channel::DirectMessage { recipients, .. } | Channel::Group { recipients, .. } => {
                recipients.clone()
            }
            _ => vec![],
        };
        let stored = E2EEDmMark {
            id: channel.id().to_string(),
            recipients,
            marked_at: Timestamp::from_unix_timestamp_ms(
                Timestamp::now_utc().to_unix_timestamp_ms(),
            ),
        };
        assert!(db.set_e2ee_dm_mark(&stored).await.unwrap());
    }

    async fn is_marked(db: &Database, channel: &Channel) -> bool {
        db.fetch_e2ee_dm_mark(channel.id()).await.unwrap().is_some()
    }

    fn user(e2ee_only: bool) -> User {
        let id = Ulid::new().to_string();
        User {
            username: format!("u{}", &id[16..]),
            discriminator: "0001".to_string(),
            id,
            e2ee_only,
            ..Default::default()
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Kind {
        SavedMessages,
        DirectMessage,
        Group,
        TextChannel,
        Thread,
        Forum,
    }

    const KINDS: [Kind; 6] = [
        Kind::SavedMessages,
        Kind::DirectMessage,
        Kind::Group,
        Kind::TextChannel,
        Kind::Thread,
        Kind::Forum,
    ];

    /// A channel of `kind` between `author` and `peer`. `marked` only means
    /// something for a group.
    fn channel(kind: Kind, author: &str, peer: &str, marked: bool) -> Channel {
        let id = Ulid::new().to_string();
        let server = "01E2EEONLYSERVER".to_string();

        match kind {
            Kind::SavedMessages => Channel::SavedMessages {
                id,
                user: author.to_string(),
            },
            Kind::DirectMessage => Channel::DirectMessage {
                id,
                active: true,
                recipients: vec![author.to_string(), peer.to_string()],
                last_message_id: None,
            },
            Kind::Group => Channel::Group {
                id,
                name: "group".to_string(),
                owner: author.to_string(),
                description: None,
                recipients: vec![author.to_string(), peer.to_string()],
                icon: None,
                last_message_id: None,
                permissions: None,
                nsfw: false,
                spoiler: false,
                voice: None,
                e2ee_only: marked,
            },
            Kind::TextChannel => Channel::TextChannel {
                id,
                server,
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
            },
            Kind::Thread => Channel::Thread {
                id,
                server,
                parent_channel: "01E2EEONLYPARENT".to_string(),
                name: "thread".to_string(),
                creator: author.to_string(),
                origin_message_id: None,
                last_message_id: None,
                archived: false,
                archived_timestamp: None,
                auto_archive_minutes: Channel::default_auto_archive_minutes(),
                locked: false,
                applied_tags: vec![],
            },
            Kind::Forum => Channel::Forum {
                id,
                server,
                name: "forum".to_string(),
                description: None,
                icon: None,
                last_message_id: None,
                default_permissions: None,
                role_permissions: Default::default(),
                nsfw: false,
                spoiler: false,
                tags: vec![],
                require_tag: false,
                default_sort: Default::default(),
                force_sort: false,
                default_layout: Default::default(),
                default_auto_archive_minutes: Channel::default_forum_auto_archive_minutes(),
            },
        }
    }

    /// The side a result refuses with, or `None` when it allows. Any other
    /// error fails the test.
    fn side_of(result: Result<()>) -> Option<String> {
        match result {
            Ok(()) => None,
            Err(Error {
                error_type: ErrorType::EncryptionRequired { side },
                ..
            }) => Some(side),
            Err(other) => panic!("expected EncryptionRequired, got {other:?}"),
        }
    }

    #[test]
    fn sides_and_cap_are_pinned() {
        assert_eq!(SIDE_SENDER, "sender");
        assert_eq!(SIDE_RECIPIENT, "recipient");
        assert_eq!(SIDE_GROUP, "group");
        assert_eq!(SIDE_MEMBER, "member");
        assert_eq!(SIDE_DM, "dm");
        assert_eq!(E2EE_GROUP_MAX, 24);
    }

    #[test]
    fn refused_names_the_side() {
        for side in [
            SIDE_SENDER,
            SIDE_RECIPIENT,
            SIDE_GROUP,
            SIDE_MEMBER,
            SIDE_DM,
        ] {
            assert_eq!(side_of(Err(refused(side))).as_deref(), Some(side));
        }
    }

    #[test]
    fn enforced_follows_the_config_switch() {
        assert!(enforced(&config(true)));
        assert!(!enforced(&config(false)));
        // On unless switched off
        assert!(enforced(&E2EEFeatures::default()));
    }

    /// Every channel kind, with the author flag, the peer flag, the group
    /// mark and the switch each on and off. Direct messages are asked both
    /// with the peer handed in and with the peer fetched.
    #[tokio::test]
    async fn plain_write_allowed_table() {
        database_test!(|db| async move {
            let peers = [user(false), user(true)];
            for peer in &peers {
                db.insert_user(peer).await.unwrap();
            }

            let mut refusals = 0;
            for only_enforced in [false, true] {
                let cfg = config(only_enforced);
                for author_only in [false, true] {
                    let author = user(author_only);
                    for peer in &peers {
                        for marked in [false, true] {
                            for kind in KINDS {
                                let expected =
                                    match (only_enforced, kind, marked, author_only, peer.e2ee_only)
                                    {
                                        (false, ..) => None,
                                        (true, Kind::Group, true, _, _) => Some(SIDE_GROUP),
                                        (true, Kind::Group, false, true, _) => Some(SIDE_SENDER),
                                        (true, Kind::DirectMessage, _, true, _) => {
                                            Some(SIDE_SENDER)
                                        }
                                        (true, Kind::DirectMessage, _, false, true) => {
                                            Some(SIDE_RECIPIENT)
                                        }
                                        _ => None,
                                    };
                                let case = format!(
                                    "enforced={only_enforced} kind={kind:?} marked={marked} \
                                     author_only={author_only} peer_only={}",
                                    peer.e2ee_only
                                );

                                let channel = channel(kind, &author.id, &peer.id, marked);

                                let handed = plain_write_allowed(
                                    &db,
                                    &cfg,
                                    &author,
                                    &channel,
                                    Some(peer),
                                    None,
                                )
                                .await;
                                assert_eq!(side_of(handed).as_deref(), expected, "{case} (handed)");

                                let fetched =
                                    plain_write_allowed(&db, &cfg, &author, &channel, None, None)
                                        .await;
                                assert_eq!(
                                    side_of(fetched).as_deref(),
                                    expected,
                                    "{case} (fetched)"
                                );

                                if expected.is_some() {
                                    refusals += 1;
                                }
                            }
                        }
                    }
                }
            }

            // Direct message: 2 marks x (2 sender + 1 recipient) = 6.
            // Group: 4 marked + 2 unmarked with an encrypted-only author = 6.
            assert_eq!(refusals, 12);
        });
    }

    /// The cases the table computes, written out once by hand.
    #[tokio::test]
    async fn plain_write_allowed_named_cases() {
        database_test!(|db| async move {
            let on = config(true);
            let off = config(false);
            let open = user(false);
            let only = user(true);
            db.insert_user(&open).await.unwrap();
            db.insert_user(&only).await.unwrap();
            let other_open = user(false);

            let dm_with_only = channel(Kind::DirectMessage, &open.id, &only.id, false);
            let dm_open = channel(Kind::DirectMessage, &open.id, &other_open.id, false);
            let marked_group = channel(Kind::Group, &open.id, &other_open.id, true);
            let open_group = channel(Kind::Group, &open.id, &only.id, false);

            // An encrypted-only author is refused as the sender, whoever the
            // peer is
            let result =
                plain_write_allowed(&db, &on, &only, &dm_with_only, Some(&open), None).await;
            assert_eq!(side_of(result).as_deref(), Some("sender"));

            // An open author writing to an encrypted-only peer is refused
            // for the recipient, with the peer handed in or fetched
            let result =
                plain_write_allowed(&db, &on, &open, &dm_with_only, Some(&only), None).await;
            assert_eq!(side_of(result).as_deref(), Some("recipient"));
            let result = plain_write_allowed(&db, &on, &open, &dm_with_only, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some("recipient"));

            // Two open accounts
            let result =
                plain_write_allowed(&db, &on, &open, &dm_open, Some(&other_open), None).await;
            assert_eq!(side_of(result), None);

            // A marked group refuses everyone, and names the group even for
            // an encrypted-only author
            let result = plain_write_allowed(&db, &on, &open, &marked_group, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some("group"));
            let result = plain_write_allowed(&db, &on, &only, &marked_group, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some("group"));

            // An unmarked group refuses only an encrypted-only author; an
            // encrypted-only member does not close it for the others
            let result = plain_write_allowed(&db, &on, &only, &open_group, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some("sender"));
            let result = plain_write_allowed(&db, &on, &open, &open_group, None, None).await;
            assert_eq!(side_of(result), None);

            // Saved Notes and server channels never refuse
            for kind in [
                Kind::SavedMessages,
                Kind::TextChannel,
                Kind::Thread,
                Kind::Forum,
            ] {
                let elsewhere = channel(kind, &only.id, &only.id, true);
                let result =
                    plain_write_allowed(&db, &on, &only, &elsewhere, Some(&only), None).await;
                assert_eq!(side_of(result), None, "{kind:?}");
            }

            // The switch lifts every refusal
            for refused_channel in [&dm_with_only, &marked_group, &open_group] {
                let result =
                    plain_write_allowed(&db, &off, &only, refused_channel, None, None).await;
                assert_eq!(side_of(result), None);
                let result =
                    plain_write_allowed(&db, &off, &open, refused_channel, Some(&only), None).await;
                assert_eq!(side_of(result), None);
            }
        });
    }

    #[tokio::test]
    async fn direct_message_peer_lookup() {
        database_test!(|db| async move {
            let on = config(true);
            let author = user(false);

            // A peer that does not exist is allowed through
            let ghost = Ulid::new().to_string();
            let dm = channel(Kind::DirectMessage, &author.id, &ghost, false);
            let result = plain_write_allowed(&db, &on, &author, &dm, None, None).await;
            assert_eq!(side_of(result), None);

            // A handed-in peer is used as it is, with no lookup: this one is
            // not stored at all
            let unstored = user(true);
            let dm = channel(Kind::DirectMessage, &author.id, &unstored.id, false);
            let result = plain_write_allowed(&db, &on, &author, &dm, Some(&unstored), None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_RECIPIENT));

            // The peer is the other id wherever it sits in `recipients`
            let stored = user(true);
            db.insert_user(&stored).await.unwrap();
            let dm = Channel::DirectMessage {
                id: Ulid::new().to_string(),
                active: true,
                recipients: vec![stored.id.clone(), author.id.clone()],
                last_message_id: None,
            };
            let result = plain_write_allowed(&db, &on, &author, &dm, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_RECIPIENT));

            // No other id in `recipients`: nothing to refuse for
            let alone = Channel::DirectMessage {
                id: Ulid::new().to_string(),
                active: true,
                recipients: vec![author.id.clone()],
                last_message_id: None,
            };
            let result = plain_write_allowed(&db, &on, &author, &alone, None, None).await;
            assert_eq!(side_of(result), None);

            // The stored flag is what counts: switching it off reopens the
            // conversation
            let mut reopened = stored.clone();
            reopened.e2ee_only = false;
            let dm = channel(Kind::DirectMessage, &author.id, &reopened.id, false);
            let result = plain_write_allowed(&db, &on, &author, &dm, Some(&reopened), None).await;
            assert_eq!(side_of(result), None);
        });
    }

    /// How a write reaches the guard
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Via {
        /// A session bound to one of the author's devices
        Bound,
        /// A session bound to none of the author's devices
        Unbound,
        /// No session at all
        Sessionless,
    }

    /// One row of [`dm_mark_table`], on fresh accounts and a fresh direct
    /// message. `author_live` and `peer_live` publish a device; a bound
    /// author's device is bound to the calling session, any other device to
    /// a session of its own.
    async fn dm_mark_row(
        db: &Database,
        cfg: &E2EEFeatures,
        marked: bool,
        via: Via,
        stored: bool,
        author_live: bool,
        peer_live: bool,
    ) -> Option<String> {
        let author = flagged(stored);
        let peer = user(false);
        let dm = channel(Kind::DirectMessage, &author.id, &peer.id, false);
        if marked {
            mark(db, &dm).await;
        }

        let calling_id = Ulid::new().to_string();
        if author_live {
            let bound_to = match via {
                Via::Bound => calling_id.clone(),
                Via::Unbound | Via::Sessionless => Ulid::new().to_string(),
            };
            publish(db, &author.id, &bound_to).await;
        }
        if peer_live {
            publish(db, &peer.id, &Ulid::new().to_string()).await;
        }

        let calling = session(&author.id, &calling_id);
        let calling = match via {
            Via::Bound | Via::Unbound => Some(&calling),
            Via::Sessionless => None,
        };

        side_of(plain_write_allowed(db, cfg, &author, &dm, Some(&peer), calling).await)
    }

    /// The direct message mark across both switches, the mark, the session,
    /// the stored device flag and the devices actually published.
    ///
    /// Controls, each failing a row: the mark rule gated by `only_enforced`
    /// (the `only_enforced` off rows allow); the mark rule run with `dm_mark`
    /// off, or with the mark read skipped (the off or unmarked rows refuse);
    /// the bound-session step removed (the bound rows refuse); the stored flag
    /// step removed (stored true with nothing published allows); the live
    /// read removed or reading only one of the two accounts (stored false
    /// with only that account's device allows).
    #[tokio::test]
    async fn dm_mark_table() {
        database_test!(|db| async move {
            let mut refusals = 0;
            let mut rows = 0;
            for only_enforced in [false, true] {
                for dm_mark in [false, true] {
                    let cfg = mark_config(only_enforced, dm_mark);
                    for marked in [false, true] {
                        for via in [Via::Bound, Via::Unbound, Via::Sessionless] {
                            for stored in [false, true] {
                                for author_live in [false, true] {
                                    // A bound session means a published device
                                    if via == Via::Bound && !author_live {
                                        continue;
                                    }

                                    for peer_live in [false, true] {
                                        let expected = (dm_mark
                                            && marked
                                            && via != Via::Bound
                                            && (stored || author_live || peer_live))
                                            .then_some(SIDE_DM);
                                        let case = format!(
                                            "only_enforced={only_enforced} dm_mark={dm_mark} \
                                             marked={marked} via={via:?} stored={stored} \
                                             author_live={author_live} peer_live={peer_live}"
                                        );

                                        let side = dm_mark_row(
                                            &db,
                                            &cfg,
                                            marked,
                                            via,
                                            stored,
                                            author_live,
                                            peer_live,
                                        )
                                        .await;
                                        assert_eq!(side.as_deref(), expected, "{case}");

                                        rows += 1;
                                        if expected.is_some() {
                                            refusals += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2 x 2 x 2 x (bound 4 + unbound 8 + sessionless 8)
            assert_eq!(rows, 160);
            // Per `only_enforced`, marked with `dm_mark` on: unbound and
            // sessionless each refuse 7 of 8 (all but "nothing published,
            // stored false")
            assert_eq!(refusals, 28);
        });
    }

    /// The mark rule's named cases, and how it sits with the encrypted-only
    /// rule.
    #[tokio::test]
    async fn dm_mark_named_cases() {
        database_test!(|db| async move {
            let on = mark_config(true, true);
            let mark_alone = mark_config(false, true);
            let off = mark_config(true, false);

            // Both accounts have a device, the author's flag is stored
            let author = flagged(true);
            let peer = user(false);
            let dm = channel(Kind::DirectMessage, &author.id, &peer.id, false);
            mark(&db, &dm).await;
            publish(&db, &author.id, "01NAMEDAPPSESSION").await;
            publish(&db, &peer.id, "01NAMEDPEERSESSION").await;
            let app = session(&author.id, "01NAMEDAPPSESSION");
            let web = session(&author.id, "01NAMEDWEBSESSION");

            // Switched off, a stored mark refuses nothing.
            // Control: the `dm_mark` check removed.
            for via in [None, Some(&web), Some(&app)] {
                let result = plain_write_allowed(&db, &off, &author, &dm, Some(&peer), via).await;
                assert_eq!(side_of(result), None);
            }

            // Switched on, only the app session writes; no session counts as
            // a session bound to no device.
            // Controls: the bound-session step removed; `None` treated as bound.
            let result = plain_write_allowed(&db, &on, &author, &dm, Some(&peer), None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));
            let result = plain_write_allowed(&db, &on, &author, &dm, Some(&peer), Some(&web)).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));
            let result = plain_write_allowed(&db, &on, &author, &dm, Some(&peer), Some(&app)).await;
            assert_eq!(side_of(result), None);

            // The mark has its own switch: `only_enforced` off does not lift it.
            // Control: the mark rule behind `enforced(cfg)`.
            let result =
                plain_write_allowed(&db, &mark_alone, &author, &dm, Some(&peer), Some(&web)).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            // The encrypted-only rule alone (the send funnel's) never reads
            // the mark. Control: `only_rule` calling the mark rule.
            let result = only_rule(&db, &on, &author, &dm, Some(&peer)).await;
            assert_eq!(side_of(result), None);

            // Encrypted-only refusals win over the mark, on either side.
            // Control: the mark rule run before `only_rule`.
            let only_author = User {
                has_devices: true,
                ..user(true)
            };
            let dm_only_author = channel(Kind::DirectMessage, &only_author.id, &peer.id, false);
            mark(&db, &dm_only_author).await;
            let result =
                plain_write_allowed(&db, &on, &only_author, &dm_only_author, Some(&peer), None)
                    .await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_SENDER));
            let only_peer = user(true);
            let dm_only_peer = channel(Kind::DirectMessage, &author.id, &only_peer.id, false);
            mark(&db, &dm_only_peer).await;
            let result =
                plain_write_allowed(&db, &on, &author, &dm_only_peer, Some(&only_peer), None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_RECIPIENT));
            // With the encrypted-only refusals off, the mark speaks instead
            let result = plain_write_allowed(
                &db,
                &mark_alone,
                &only_author,
                &dm_only_author,
                Some(&peer),
                None,
            )
            .await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            // Stored flag set, nothing published: refused on the stored flag
            // alone (the live read would allow). That no device is read on
            // this path is not observable here.
            // Control: the stored-flag step removed.
            let stale = flagged(true);
            let quiet = user(false);
            let dm_stale = channel(Kind::DirectMessage, &stale.id, &quiet.id, false);
            mark(&db, &dm_stale).await;
            let result = plain_write_allowed(&db, &on, &stale, &dm_stale, Some(&quiet), None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            // Stored flag clear, no device on either side: allowed.
            // Control: the live read replaced by a refusal.
            let fresh = flagged(false);
            let dm_fresh = channel(Kind::DirectMessage, &fresh.id, &quiet.id, false);
            mark(&db, &dm_fresh).await;
            let result = plain_write_allowed(&db, &on, &fresh, &dm_fresh, Some(&quiet), None).await;
            assert_eq!(side_of(result), None);

            // Stored flag clear, the peer has a device: refused, wherever the
            // peer sits in `recipients`.
            // Control: the live read of the author only, or of `recipients[1]`.
            let first = user(false);
            publish(&db, &first.id, "01NAMEDFIRSTSESSION").await;
            let second = flagged(false);
            let dm_first = Channel::DirectMessage {
                id: Ulid::new().to_string(),
                active: true,
                recipients: vec![first.id.clone(), second.id.clone()],
                last_message_id: None,
            };
            mark(&db, &dm_first).await;
            let result = plain_write_allowed(&db, &on, &second, &dm_first, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            // A session with an empty id is not bound, even to a device row
            // bound to no session.
            // Control: the empty-id check removed.
            let unbound_row = flagged(false);
            publish(&db, &unbound_row.id, "").await;
            let dm_unbound = channel(Kind::DirectMessage, &unbound_row.id, &quiet.id, false);
            mark(&db, &dm_unbound).await;
            let empty = session(&unbound_row.id, "");
            let result =
                plain_write_allowed(&db, &on, &unbound_row, &dm_unbound, None, Some(&empty)).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            // Only the author's devices bind: the peer's device bound to the
            // calling session id does not.
            // Control: the binding check run over `recipients`.
            let borrower = flagged(false);
            let lender = user(false);
            publish(&db, &lender.id, "01NAMEDLENTSESSION").await;
            let dm_lent = channel(Kind::DirectMessage, &borrower.id, &lender.id, false);
            mark(&db, &dm_lent).await;
            let lent = session(&borrower.id, "01NAMEDLENTSESSION");
            let result =
                plain_write_allowed(&db, &on, &borrower, &dm_lent, Some(&lender), Some(&lent))
                    .await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            // An unmarked direct message is not touched by another one's mark.
            // Control: the mark read ignoring the channel id.
            let dm_unmarked = channel(Kind::DirectMessage, &author.id, &quiet.id, false);
            let result =
                plain_write_allowed(&db, &on, &author, &dm_unmarked, Some(&quiet), None).await;
            assert_eq!(side_of(result), None);
        });
    }

    /// A mark stored under the id of any other kind of channel is never
    /// read: not by the guard, not by the clear.
    ///
    /// Control: the mark rule (or the clear) run for every channel kind.
    #[tokio::test]
    async fn dm_mark_is_never_read_outside_direct_messages() {
        database_test!(|db| async move {
            for only_enforced in [false, true] {
                let cfg = mark_config(only_enforced, true);
                for kind in KINDS {
                    if kind == Kind::DirectMessage {
                        continue;
                    }

                    let author = flagged(true);
                    let peer = user(false);
                    let calling = Ulid::new().to_string();
                    publish(&db, &author.id, &calling).await;
                    publish(&db, &peer.id, &Ulid::new().to_string()).await;
                    let app = session(&author.id, &calling);

                    let elsewhere = channel(kind, &author.id, &peer.id, false);
                    mark(&db, &elsewhere).await;

                    let case = format!("only_enforced={only_enforced} kind={kind:?}");
                    let result =
                        plain_write_allowed(&db, &cfg, &author, &elsewhere, Some(&peer), None)
                            .await;
                    assert_eq!(side_of(result), None, "{case}");

                    dm_mark_clear_after_plain_send(&db, &cfg, &author, &elsewhere, Some(&app))
                        .await;
                    assert!(is_marked(&db, &elsewhere).await, "{case}: cleared");
                }
            }
        });
    }

    /// The send funnel applies the encrypted-only rule only: a write the
    /// routes refuse for the mark goes through it, since the routes and
    /// crond decide the mark with the session.
    ///
    /// Control: the funnel calling `plain_write_allowed` (with no session).
    #[tokio::test]
    async fn the_send_funnel_leaves_the_mark_to_the_routes() {
        database_test!(|db| async move {
            let cfg = mark_config(true, true);
            let author = flagged(true);
            let peer = user(false);
            db.insert_user(&author).await.unwrap();
            db.insert_user(&peer).await.unwrap();
            publish(&db, &peer.id, "01FUNNELPEERSESSION").await;
            let dm = channel(Kind::DirectMessage, &author.id, &peer.id, false);
            mark(&db, &dm).await;

            // The routes refuse this write
            let result = plain_write_allowed(&db, &cfg, &author, &dm, None, None).await;
            assert_eq!(side_of(result).as_deref(), Some(SIDE_DM));

            let message = Message {
                id: Ulid::new().to_string(),
                channel: dm.id().to_string(),
                author: author.id.clone(),
                content: Some("hello".to_string()),
                ..Default::default()
            };
            let result = message
                .e2ee_only_send_allowed(&db, &cfg, Some(&dm), None)
                .await;
            assert_eq!(side_of(result), None);
        });
    }

    /// The clear after a plain send removes the mark only with the switch on,
    /// in a direct message, from a session bound to one of the author's
    /// devices, and only that direct message's mark. A second call with
    /// nothing to clear is harmless. (The error paths only report and return;
    /// no failure can be injected into the store here.)
    ///
    /// Controls: the `dm_mark` check removed (the switched-off call clears);
    /// the bound-session check removed (no session or a web session clears);
    /// the empty-id check removed (the empty session clears, the author has a
    /// device row bound to no session); a clear that ignores the channel id
    /// (the other mark goes).
    #[tokio::test]
    async fn dm_mark_clear_after_plain_send_needs_a_bound_session() {
        database_test!(|db| async move {
            let on = mark_config(true, true);
            let off = mark_config(true, false);
            let author = flagged(true);
            publish(&db, &author.id, "01CLEARAPPSESSION").await;
            publish(&db, &author.id, "").await;
            let app = session(&author.id, "01CLEARAPPSESSION");
            let web = session(&author.id, "01CLEARWEBSESSION");
            let empty = session(&author.id, "");

            let dm = channel(Kind::DirectMessage, &author.id, &user(false).id, false);
            let other_dm = channel(Kind::DirectMessage, &author.id, &user(false).id, false);
            mark(&db, &dm).await;
            mark(&db, &other_dm).await;

            dm_mark_clear_after_plain_send(&db, &off, &author, &dm, Some(&app)).await;
            assert!(is_marked(&db, &dm).await, "cleared with the switch off");

            for via in [None, Some(&web), Some(&empty)] {
                dm_mark_clear_after_plain_send(&db, &on, &author, &dm, via).await;
                assert!(is_marked(&db, &dm).await, "cleared from {via:?}");
            }

            dm_mark_clear_after_plain_send(&db, &on, &author, &dm, Some(&app)).await;
            assert!(!is_marked(&db, &dm).await, "the app session did not clear");
            assert!(is_marked(&db, &other_dm).await, "another mark was cleared");

            dm_mark_clear_after_plain_send(&db, &on, &author, &dm, Some(&app)).await;
            assert!(!is_marked(&db, &dm).await);
            assert!(is_marked(&db, &other_dm).await);
        });
    }

    #[test]
    fn unauthored_writes_are_refused_only_in_marked_groups() {
        let on = config(true);
        let off = config(false);

        for kind in KINDS {
            for marked in [false, true] {
                let channel = channel(kind, "01AUTHOR", "01PEER", marked);
                let expected = (kind == Kind::Group && marked).then_some(SIDE_GROUP);

                assert_eq!(
                    side_of(plain_write_allowed_unauthored(&on, &channel)).as_deref(),
                    expected,
                    "{kind:?} marked={marked}"
                );
                assert_eq!(
                    side_of(plain_write_allowed_unauthored(&off, &channel)),
                    None,
                    "{kind:?} marked={marked} with the switch off"
                );
            }
        }
    }

    fn file(id: &str, tag: &str, uploader: Option<&str>, used_for: Option<&str>) -> File {
        File {
            id: id.to_string(),
            tag: tag.to_string(),
            filename: "file.png".to_string(),
            hash: None,
            uploaded_at: None,
            uploader_id: uploader.map(|uploader| uploader.to_string()),
            used_for: used_for.map(|id| FileUsedFor {
                object_type: FileUsedForType::Message,
                id: id.to_string(),
            }),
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

    #[tokio::test]
    async fn release_refused_attachments_marks_only_own_unclaimed_files() {
        database_test!(|db| async move {
            const AUTHOR: &str = "01RELEASEAUTHOR00000000001";
            const OTHER: &str = "01RELEASEOTHER000000000001";
            const MESSAGE: &str = "01RELEASEMESSAGE0000000001";

            const OWN_UNCLAIMED: &str = "01RELEASEFILEA000000000001";
            const OWN_CLAIMED: &str = "01RELEASEFILEB000000000001";
            const FOREIGN_UNCLAIMED: &str = "01RELEASEFILEC000000000001";
            const NO_UPLOADER: &str = "01RELEASEFILED000000000001";
            const OWN_AVATAR: &str = "01RELEASEFILEE000000000001";
            const OWN_UNLISTED: &str = "01RELEASEFILEF000000000001";
            const OWN_SECOND: &str = "01RELEASEFILEG000000000001";

            let files = [
                file(OWN_UNCLAIMED, "attachments", Some(AUTHOR), None),
                file(OWN_CLAIMED, "attachments", Some(AUTHOR), Some(MESSAGE)),
                file(FOREIGN_UNCLAIMED, "attachments", Some(OTHER), None),
                file(NO_UPLOADER, "attachments", None, None),
                // Own and unclaimed, but not a message attachment upload
                file(OWN_AVATAR, "avatars", Some(AUTHOR), None),
                // Own and unclaimed, but the request never named it
                file(OWN_UNLISTED, "attachments", Some(AUTHOR), None),
                file(OWN_SECOND, "attachments", Some(AUTHOR), None),
            ];
            for file in &files {
                db.insert_attachment(file).await.unwrap();
            }

            // Nothing named: nothing marked
            release_refused_attachments(&db, AUTHOR, &[]).await;
            assert!(db.fetch_deleted_attachments().await.unwrap().is_empty());

            // An id that does not exist does not stop the ones after it
            release_refused_attachments(
                &db,
                AUTHOR,
                &[
                    OWN_UNCLAIMED.to_string(),
                    OWN_CLAIMED.to_string(),
                    FOREIGN_UNCLAIMED.to_string(),
                    NO_UPLOADER.to_string(),
                    OWN_AVATAR.to_string(),
                    "01RELEASENOSUCHFILE0000001".to_string(),
                    OWN_SECOND.to_string(),
                ],
            )
            .await;

            let mut deleted: Vec<String> = db
                .fetch_deleted_attachments()
                .await
                .unwrap()
                .into_iter()
                .map(|file| file.id)
                .collect();
            deleted.sort();
            assert_eq!(
                deleted,
                vec![OWN_UNCLAIMED.to_string(), OWN_SECOND.to_string()]
            );

            for (id, tag) in [
                (OWN_CLAIMED, "attachments"),
                (FOREIGN_UNCLAIMED, "attachments"),
                (NO_UPLOADER, "attachments"),
                (OWN_AVATAR, "avatars"),
                (OWN_UNLISTED, "attachments"),
            ] {
                let untouched = db.fetch_attachment(tag, id).await.unwrap();
                assert_eq!(untouched.deleted, None, "{id} was touched");
            }

            // The claimed file keeps its claim
            let claimed = db
                .fetch_attachment("attachments", OWN_CLAIMED)
                .await
                .unwrap();
            assert_eq!(claimed.used_for, files[1].used_for);

            // Repeating the call is harmless
            release_refused_attachments(&db, AUTHOR, &[OWN_UNCLAIMED.to_string()]).await;
            assert_eq!(db.fetch_deleted_attachments().await.unwrap().len(), 2);
        });
    }
}
