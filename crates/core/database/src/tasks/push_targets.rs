//! Who gets the direct push for each message of an ack batch, when push
//! follows each user's notification setting
//! (`features.push_follows_notify_settings`).
//!
//! The named recipients (mentions, DM and group members, joined thread
//! members) are filtered by their own setting, and the members who set "All
//! messages" on the channel (or its server; a thread only on itself) and can
//! see it are added, once per batch. The online filter in
//! `AMQP::message_sent` still applies afterwards.
//!
//! A message deleted while the batch waited in the debounce window is pushed
//! to nobody.
//!
//! Every read here falls back instead of failing the batch: unreadable
//! settings keep today's named recipients, a failed lookup of the "all"
//! members adds nobody, and if the batch's messages cannot be looked up they
//! are treated as still there. Extra ("all") pushes always fail closed on
//! visibility; joined thread members fall back to their join rows, as before.

use std::collections::{HashMap, HashSet};

use revolt_models::v0::{MessageFlags, PushNotification};

use crate::{
    util::bulk_permissions::BulkDatabasePermissionQuery, Database, Message, MessageFlagsValue,
    NotificationPrefs, Presence, PushScope, PushScopeKind, RelationshipStatus,
};

/// One ack batch: push, message, named recipients, silenced
pub(crate) type Batch = [(Option<PushNotification>, Message, Vec<String>, bool)];

/// A member who can see the batch's channel, with their roles (a role
/// mention reaches its holders through pushd instead)
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Viewer {
    pub user: String,
    pub roles: Vec<String>,
}

fn mentions_everyone(message: &Message) -> bool {
    message
        .flags
        .is_some_and(|flags| MessageFlagsValue(flags).has(MessageFlags::MentionsEveryone))
}

/// Whether the message mentions `user` as the client's `Message.mentioned`
/// reads it (@everyone, @online, or by id). A role mention is left out: its
/// holders are reached through pushd's mass-mention fan-out
fn mentions_user(message: &Message, user: &str) -> bool {
    let online = message
        .flags
        .is_some_and(|flags| MessageFlagsValue(flags).has(MessageFlags::MentionsOnline));

    mentions_everyone(message)
        || online
        || message
            .mentions
            .as_ref()
            .is_some_and(|mentions| mentions.iter().any(|id| id == user))
}

/// The direct push targets of every message in `batch`, in order. A batch
/// with no push to send, or whose channel is not one settings apply to,
/// keeps its named recipients unchanged.
pub(crate) async fn push_targets(db: &Database, batch: &Batch, now_ms: i64) -> Vec<Vec<String>> {
    let unchanged = || batch.iter().map(|(_, _, named, _)| named.clone()).collect();

    if !batch
        .iter()
        .any(|(push, _, _, silenced)| push.is_some() && !silenced)
    {
        return unchanged();
    }

    // A batch is one channel, so any push's channel copy stands for all
    let Some(scope) = batch
        .iter()
        .find_map(|(push, ..)| push.as_ref())
        .and_then(|push| PushScope::from_channel(&push.channel))
    else {
        return unchanged();
    };

    // The named recipients' settings, one query for the batch. Unreadable
    // settings fall back to today's behaviour: the named still get pushed.
    let mut named: Vec<String> = batch
        .iter()
        .flat_map(|(_, _, named, _)| named.iter().cloned())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    named.sort_unstable();
    let prefs: HashMap<String, NotificationPrefs> = match db.fetch_notification_prefs(&named).await
    {
        Ok(rows) => rows.into_iter().map(|row| (row.id.clone(), row)).collect(),
        Err(error) => {
            revolt_config::capture_error(&error);
            HashMap::new()
        }
    };

    // Joined thread members are kept by their join row alone, which
    // outlives a lost view of the parent channel: only those who can still
    // see it are pushed. If the members cannot be read, the join rows stand
    // as before.
    let named_visible: Option<HashSet<String>> =
        if scope.kind == PushScopeKind::Thread && !named.is_empty() {
            viewers(db, &scope, &named)
                .await
                .map(|viewers| viewers.into_iter().map(|viewer| viewer.user).collect())
        } else {
            None
        };

    // Messages deleted since they were queued (a moderator or bot removing
    // spam within seconds) must not reach a lock screen
    let ids: Vec<String> = batch
        .iter()
        .filter(|(push, ..)| push.is_some())
        .map(|(_, message, ..)| message.id.clone())
        .collect();
    let gone: HashSet<String> = match db.fetch_messages_by_id(&ids).await {
        Ok(found) => {
            let found: HashSet<String> = found.into_iter().map(|message| message.id).collect();
            ids.into_iter().filter(|id| !found.contains(id)).collect()
        }
        Err(error) => {
            revolt_config::capture_error(&error);
            HashSet::new()
        }
    };

    let extras = every_message_viewers(db, &scope, now_ms).await;

    // Users who blocked the author, or whom the author blocked: the client
    // shows nothing from a blocked author. One fetch per user author.
    let mut blocks: HashMap<String, HashSet<String>> = HashMap::new();
    if !named.is_empty() || !extras.is_empty() {
        for (_, message, _, _) in batch {
            if message.webhook.is_some()
                || message.system.is_some()
                || blocks.contains_key(&message.author)
            {
                continue;
            }

            let blocked = match db.fetch_user(&message.author).await {
                Ok(author) => author
                    .relations
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|relation| {
                        matches!(
                            relation.status,
                            RelationshipStatus::Blocked | RelationshipStatus::BlockedOther
                        )
                    })
                    .map(|relation| relation.id)
                    .collect(),
                Err(_) => HashSet::new(),
            };
            blocks.insert(message.author.clone(), blocked);
        }
    }

    let none = HashSet::new();
    let blocked_for = |message: &Message| blocks.get(&message.author).unwrap_or(&none);

    let mut targets: Vec<Vec<String>> = batch
        .iter()
        .map(|(push, message, named, _)| {
            if push.is_none() {
                return named.clone();
            }
            if gone.contains(&message.id) {
                return vec![];
            }

            let blocked = blocked_for(message);
            named
                .iter()
                .filter(|user| !blocked.contains(*user))
                .filter(|user| {
                    named_visible
                        .as_ref()
                        .is_none_or(|visible| visible.contains(*user))
                })
                .filter(|user| {
                    prefs.get(*user).is_none_or(|prefs| {
                        prefs.allows_named_push(&scope, mentions_user(message, user), now_ms)
                    })
                })
                .cloned()
                .collect()
        })
        .collect();

    // Each "all" member gets one push per batch, for the latest message that
    // may reach them; none at all when a message of the batch already pushes
    // to them. An @everyone reaches every viewer through pushd's mass
    // fan-out, and a role mention reaches the role's holders the same way.
    let pushed_already: HashSet<String> = batch
        .iter()
        .zip(&targets)
        .filter(|((push, _, _, silenced), _)| push.is_some() && !silenced)
        .flat_map(|(_, targets)| targets.iter().cloned())
        .collect();

    for viewer in &extras {
        if pushed_already.contains(&viewer.user) {
            continue;
        }

        let latest = batch
            .iter()
            .enumerate()
            .rev()
            .find(|(_, (push, message, _, silenced))| {
                let roles = message.role_mentions.as_deref().unwrap_or_default();
                push.is_some()
                    && !silenced
                    && !gone.contains(&message.id)
                    && !mentions_everyone(message)
                    && viewer.user != message.author
                    && !blocked_for(message).contains(&viewer.user)
                    && !viewer.roles.iter().any(|role| roles.contains(role))
            });

        if let Some((index, _)) = latest {
            targets[index].push(viewer.user.clone());
        }
    }

    targets
}

/// The members who want every message in `scope`, are still members, can
/// see it, and are not Busy or Focused (the client shows them nothing that
/// is not a mention). Found through the notification_prefs "all" indexes,
/// never a member scan: in a server channel "all" on the channel or its
/// server, in a thread "all" on the thread itself (the client only hears
/// threads it joined, and joined members are already named). Empty outside a
/// server, and on any read failure (reported): adding nobody is today's
/// behaviour.
pub(crate) async fn every_message_viewers(
    db: &Database,
    scope: &PushScope,
    now_ms: i64,
) -> Vec<Viewer> {
    let Some(server) = scope.server.as_deref() else {
        return vec![];
    };

    let server_branch = match scope.kind {
        PushScopeKind::Thread => None,
        PushScopeKind::ServerChannel | PushScopeKind::Private => Some(server),
    };

    let candidates = match db
        .fetch_notify_all_candidates(server_branch, std::slice::from_ref(&scope.channel))
        .await
    {
        Ok(candidates) => candidates,
        Err(error) => {
            revolt_config::capture_error(&error);
            return vec![];
        }
    };

    let mut wanted: Vec<String> = candidates
        .into_iter()
        .filter(|prefs| prefs.wants_every_message(scope, now_ms))
        .map(|prefs| prefs.id)
        .collect();
    if wanted.is_empty() {
        return vec![];
    }
    wanted.sort_unstable();

    let mut viewers = viewers(db, scope, &wanted).await.unwrap_or_default();
    if viewers.is_empty() {
        return viewers;
    }

    let ids: Vec<String> = viewers.iter().map(|viewer| viewer.user.clone()).collect();
    match db.fetch_users(&ids).await {
        Ok(users) => {
            let quiet: HashSet<String> = users
                .into_iter()
                .filter(|user| {
                    matches!(
                        user.status
                            .as_ref()
                            .and_then(|status| status.presence.as_ref()),
                        Some(Presence::Busy | Presence::Focus)
                    )
                })
                .map(|user| user.id)
                .collect();
            viewers.retain(|viewer| !quiet.contains(&viewer.user));
        }
        Err(error) => {
            revolt_config::capture_error(&error);
        }
    }

    viewers
}

/// Which of `users` are members of the scope's server and can see its
/// channel (a thread is answered through its parent, guests are kept out of
/// threads, a server or channel that is gone denies everyone). `None` when
/// the members cannot be read (reported), so the caller picks its fallback.
async fn viewers(db: &Database, scope: &PushScope, users: &[String]) -> Option<Vec<Viewer>> {
    let server = scope.server.as_deref()?;

    // Ex-members are not returned
    let members = match db.fetch_members(server, users).await {
        Ok(members) => members,
        Err(error) => {
            revolt_config::capture_error(&error);
            return None;
        }
    };
    if members.is_empty() {
        return Some(vec![]);
    }

    let mut query = BulkDatabasePermissionQuery::from_server_id(db, server)
        .await
        .from_channel_id(scope.channel.clone())
        .await
        .members(&members);
    let visible = query.members_can_see_channel().await;

    let mut viewers: Vec<Viewer> = members
        .iter()
        .filter(|member| visible.get(&member.id.user) == Some(&true))
        .map(|member| Viewer {
            user: member.id.user.clone(),
            roles: member.roles.clone(),
        })
        .collect();
    viewers.sort_by(|a, b| a.user.cmp(&b.user));
    Some(viewers)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::collections::HashMap;

    use iso8601_timestamp::Timestamp;
    use revolt_models::v0::{DataCreateServer, MessageFlags, PushNotification};
    use revolt_permissions::{ChannelPermission, OverrideField};
    use ulid::Ulid;

    use super::{push_targets, Batch};
    use crate::{
        AttachmentExpiry, Channel, Database, GuestInfo, Member, MemberCompositeKey, Message,
        NotificationPrefs, Presence, Relationship, RelationshipStatus, Role, Server, User,
        UserStatus,
    };

    const NOW: i64 = 1_766_000_000_000;

    fn id() -> String {
        Ulid::new().to_string()
    }

    async fn insert(db: &Database, user: User) -> User {
        db.insert_user(&user).await.expect("`User`");
        user
    }

    fn blank_user() -> User {
        let id = id();
        User {
            username: format!("u{}", &id[20..]),
            id,
            discriminator: "0001".to_string(),
            ..Default::default()
        }
    }

    async fn user(db: &Database) -> User {
        insert(db, blank_user()).await
    }

    async fn user_with(db: &Database, presence: Presence) -> User {
        insert(
            db,
            User {
                status: Some(UserStatus {
                    text: None,
                    presence: Some(presence),
                    activity: None,
                }),
                ..blank_user()
            },
        )
        .await
    }

    async fn member(db: &Database, server: &Server, user: &User, roles: Vec<String>) {
        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: server.id.clone(),
                user: user.id.clone(),
            },
            roles,
            ..Default::default()
        })
        .await
        .expect("`Member`");
    }

    async fn prefs(db: &Database, user: &User, json: &str) {
        let prefs = NotificationPrefs::from_settings_json(&user.id, json, NOW).expect("prefs");
        db.set_notification_prefs(&prefs).await.expect("set prefs");
    }

    fn text_channel(
        server: &Server,
        default_permissions: Option<OverrideField>,
        role_permissions: HashMap<String, OverrideField>,
    ) -> Channel {
        Channel::TextChannel {
            id: id(),
            server: server.id.clone(),
            name: "general".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions,
            role_permissions,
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

    fn deny_view() -> OverrideField {
        OverrideField {
            a: 0,
            d: ChannelPermission::ViewChannel as i64,
        }
    }

    /// A server and a member author; a visible text channel that the
    /// `hide` role cannot see, a channel the default role cannot see, and a
    /// thread under the visible one
    struct World {
        server: Server,
        author: User,
        hide: String,
        visible: Channel,
        hidden: Channel,
        thread: Channel,
    }

    async fn world(db: &Database) -> World {
        let owner = user(db).await;
        let server = Server::create(
            db,
            DataCreateServer {
                name: "push".to_string(),
                description: None,
                nsfw: None,
                protected_mode: None,
            },
            &owner,
            false,
        )
        .await
        .expect("`Server`")
        .0;
        member(db, &server, &owner, vec![]).await;
        let hide = Role::create(db, &server, "hide".to_string())
            .await
            .expect("`Role`")
            .id;

        let author = user(db).await;
        member(db, &server, &author, vec![]).await;

        let visible = text_channel(&server, None, HashMap::from([(hide.clone(), deny_view())]));
        let hidden = text_channel(&server, Some(deny_view()), HashMap::new());
        let thread = Channel::Thread {
            id: id(),
            server: server.id.clone(),
            parent_channel: visible.id().to_string(),
            name: "thread".to_string(),
            creator: author.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        };
        for channel in [&visible, &hidden, &thread] {
            db.insert_channel(channel).await.expect("`Channel`");
        }

        World {
            server,
            author,
            hide,
            visible,
            hidden,
            thread,
        }
    }

    /// One queued entry; its message is stored, as `Message::send` stores it
    /// before queueing
    async fn entry(
        db: &Database,
        channel: &Channel,
        author: &User,
        mentions: &[&User],
        named: &[&User],
        flags: Option<u32>,
        role_mentions: Option<Vec<String>>,
    ) -> (Option<PushNotification>, Message, Vec<String>, bool) {
        let message = Message {
            id: id(),
            channel: channel.id().to_string(),
            author: author.id.clone(),
            content: Some("hello".to_string()),
            mentions: (!mentions.is_empty())
                .then(|| mentions.iter().map(|user| user.id.clone()).collect()),
            role_mentions,
            flags,
            ..Default::default()
        };
        db.insert_message(&message).await.expect("`Message`");
        let push = PushNotification::from(
            message
                .clone()
                .into_model(None, None, AttachmentExpiry::none()),
            None,
            channel.clone().into(),
        )
        .await;
        (
            Some(push),
            message,
            named.iter().map(|user| user.id.clone()).collect(),
            false,
        )
    }

    async fn plain(
        db: &Database,
        channel: &Channel,
        author: &User,
    ) -> (Option<PushNotification>, Message, Vec<String>, bool) {
        entry(db, channel, author, &[], &[], None, None).await
    }

    async fn targets_of(db: &Database, batch: &Batch) -> Vec<Vec<String>> {
        push_targets(db, batch, NOW)
            .await
            .into_iter()
            .map(|mut targets| {
                targets.sort_unstable();
                targets
            })
            .collect()
    }

    fn sorted(users: &[&User]) -> Vec<String> {
        let mut ids: Vec<String> = users.iter().map(|user| user.id.clone()).collect();
        ids.sort_unstable();
        ids
    }

    fn server_all(server: &Server) -> String {
        format!(r#"{{"server":{{"{}":"all"}}}}"#, server.id)
    }

    /// A server set to "all" pushes a plain message to that member; a member
    /// at the default ("mention"), a channel override back to "mention", a
    /// mute, a non-member and the author get nothing; a channel set to "all"
    /// under a server left at "mention" pushes too
    #[tokio::test]
    async fn server_all_pushes_plain_messages_and_overrides_win() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let s = &w.server.id;
            let c = w.visible.id();

            let all = user(&db).await;
            let default = user(&db).await;
            let lowered = user(&db).await;
            let muted = user(&db).await;
            let gone = user(&db).await;
            for u in [&all, &default, &lowered, &muted] {
                member(&db, &w.server, u, vec![]).await;
            }
            prefs(&db, &all, &server_all(&w.server)).await;
            prefs(
                &db,
                &lowered,
                &format!(r#"{{"server":{{"{s}":"all"}},"channel":{{"{c}":"mention"}}}}"#),
            )
            .await;
            prefs(
                &db,
                &muted,
                &format!(r#"{{"server":{{"{s}":"all"}},"server_mutes":{{"{s}":{{}}}}}}"#),
            )
            .await;
            prefs(&db, &gone, &server_all(&w.server)).await;
            prefs(&db, &w.author, &server_all(&w.server)).await;

            let batch = vec![plain(&db, &w.visible, &w.author).await];
            assert_eq!(targets_of(&db, &batch).await, vec![sorted(&[&all])]);

            prefs(&db, &default, &format!(r#"{{"channel":{{"{c}":"all"}}}}"#)).await;
            assert_eq!(
                targets_of(&db, &batch).await,
                vec![sorted(&[&all, &default])]
            );
        });
    }

    /// "All" never reaches a member who cannot see the channel: hidden from
    /// everyone, hidden from one of their roles, or a channel that is gone
    #[tokio::test]
    async fn no_push_from_a_channel_the_member_cannot_see() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let all = user(&db).await;
            let hidden_by_role = user(&db).await;
            member(&db, &w.server, &all, vec![]).await;
            member(&db, &w.server, &hidden_by_role, vec![w.hide.clone()]).await;
            for u in [&all, &hidden_by_role] {
                prefs(&db, u, &server_all(&w.server)).await;
            }

            let hidden = vec![plain(&db, &w.hidden, &w.author).await];
            assert_eq!(targets_of(&db, &hidden).await, vec![Vec::<String>::new()]);

            let visible = vec![plain(&db, &w.visible, &w.author).await];
            assert_eq!(targets_of(&db, &visible).await, vec![sorted(&[&all])]);

            // Never stored (deleted mid-batch): the permission query denies all
            let gone = text_channel(&w.server, None, HashMap::new());
            let gone = vec![plain(&db, &gone, &w.author).await];
            assert_eq!(targets_of(&db, &gone).await, vec![Vec::<String>::new()]);
        });
    }

    /// Mute and "none" drop a named (mentioned) recipient; "mention" and no
    /// stored setting keep it
    #[tokio::test]
    async fn mute_and_none_suppress_even_a_mention() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let s = &w.server.id;
            let c = w.visible.id();
            let muted = user(&db).await;
            let none = user(&db).await;
            let channel_muted = user(&db).await;
            let mention = user(&db).await;
            let unset = user(&db).await;
            for u in [&muted, &none, &channel_muted, &mention, &unset] {
                member(&db, &w.server, u, vec![]).await;
            }
            prefs(
                &db,
                &muted,
                &format!(r#"{{"server_mutes":{{"{s}":{{}}}}}}"#),
            )
            .await;
            prefs(&db, &none, &format!(r#"{{"server":{{"{s}":"none"}}}}"#)).await;
            prefs(
                &db,
                &channel_muted,
                &format!(
                    r#"{{"channel_mutes":{{"{c}":{{"until":{}}}}}}}"#,
                    NOW + 60_000
                ),
            )
            .await;
            prefs(
                &db,
                &mention,
                &format!(r#"{{"server":{{"{s}":"mention"}}}}"#),
            )
            .await;

            let everyone = [&muted, &none, &channel_muted, &mention, &unset];
            let batch =
                vec![entry(&db, &w.visible, &w.author, &everyone, &everyone, None, None).await];
            assert_eq!(
                targets_of(&db, &batch).await,
                vec![sorted(&[&mention, &unset])]
            );
        });
    }

    /// Named lists are per message; an "all" member gets one push per
    /// batch, on the latest message, and none when a message names them
    #[tokio::test]
    async fn an_all_member_gets_one_push_per_batch() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let all = user(&db).await;
            let named_all = user(&db).await;
            let mentioned = user(&db).await;
            for u in [&all, &named_all, &mentioned] {
                member(&db, &w.server, u, vec![]).await;
            }
            for u in [&all, &named_all] {
                prefs(&db, u, &server_all(&w.server)).await;
            }

            let first = plain(&db, &w.visible, &w.author).await;
            let ping = entry(
                &db,
                &w.visible,
                &w.author,
                &[&mentioned],
                &[&mentioned],
                None,
                None,
            )
            .await;
            let mut no_push = entry(
                &db,
                &w.visible,
                &w.author,
                &[&mentioned],
                &[&mentioned],
                None,
                None,
            )
            .await;
            no_push.0 = None;
            let names_all = entry(
                &db,
                &w.visible,
                &w.author,
                &[&named_all],
                &[&named_all],
                None,
                None,
            )
            .await;
            let mut silenced_last = plain(&db, &w.visible, &w.author).await;
            silenced_last.3 = true;

            let batch = vec![first, ping, no_push, names_all, silenced_last];
            assert_eq!(
                targets_of(&db, &batch).await,
                vec![
                    vec![],
                    sorted(&[&mentioned]),
                    sorted(&[&mentioned]),
                    sorted(&[&all, &named_all]),
                    vec![],
                ]
            );
        });
    }

    /// @everyone reaches "all" members through pushd only; a role mention
    /// leaves out the role's holders the same way
    #[tokio::test]
    async fn mass_mentions_do_not_double_push() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let role = id();
            let holder = user(&db).await;
            let other = user(&db).await;
            member(&db, &w.server, &holder, vec![role.clone()]).await;
            member(&db, &w.server, &other, vec![]).await;
            for u in [&holder, &other] {
                prefs(&db, u, &server_all(&w.server)).await;
            }

            let everyone = 1u32 << (MessageFlags::MentionsEveryone as u32);
            let only_everyone =
                vec![entry(&db, &w.visible, &w.author, &[], &[], Some(everyone), None).await];
            assert_eq!(
                targets_of(&db, &only_everyone).await,
                vec![Vec::<String>::new()]
            );

            let role_ping = vec![
                entry(
                    &db,
                    &w.visible,
                    &w.author,
                    &[],
                    &[],
                    None,
                    Some(vec![role.clone()]),
                )
                .await,
            ];
            assert_eq!(targets_of(&db, &role_ping).await, vec![sorted(&[&other])]);
        });
    }

    /// A member who blocked the author, or whom the author blocked, gets
    /// nothing from them, named or not
    #[tokio::test]
    async fn blocked_authors_push_nothing() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let blocker = user(&db).await;
            let blocked = user(&db).await;
            let fine = user(&db).await;
            for u in [&blocker, &blocked, &fine] {
                member(&db, &w.server, u, vec![]).await;
                prefs(&db, u, &server_all(&w.server)).await;
            }

            let relations = Some(vec![
                Relationship {
                    id: blocker.id.clone(),
                    status: RelationshipStatus::BlockedOther,
                    note: None,
                },
                Relationship {
                    id: blocked.id.clone(),
                    status: RelationshipStatus::Blocked,
                    note: None,
                },
            ]);
            db.update_user(
                &w.author.id,
                &crate::PartialUser {
                    relations,
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("relations");

            let batch = vec![
                entry(
                    &db,
                    &w.visible,
                    &w.author,
                    &[&blocker],
                    &[&blocker],
                    None,
                    None,
                )
                .await,
            ];
            assert_eq!(targets_of(&db, &batch).await, vec![sorted(&[&fine])]);
        });
    }

    /// Busy and Focus members hear no "all" message (the client shows them
    /// only mentions, or nothing)
    #[tokio::test]
    async fn busy_and_focus_members_get_no_all_push() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let busy = user_with(&db, Presence::Busy).await;
            let focus = user_with(&db, Presence::Focus).await;
            let idle = user_with(&db, Presence::Idle).await;
            for u in [&busy, &focus, &idle] {
                member(&db, &w.server, u, vec![]).await;
                prefs(&db, u, &server_all(&w.server)).await;
            }

            let batch = vec![plain(&db, &w.visible, &w.author).await];
            assert_eq!(targets_of(&db, &batch).await, vec![sorted(&[&idle])]);
        });
    }

    /// In a thread, "all" counts only when set on the thread itself; joined
    /// members keep their push unless they set the thread lower, are muted
    /// through the parent, or can no longer see the parent. Guests are kept
    /// out of threads.
    #[tokio::test]
    async fn threads_follow_their_own_setting_and_visibility() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let s = &w.server.id;
            let c = w.visible.id();
            let t = w.thread.id();
            let thread_all = user(&db).await;
            let parent_all = user(&db).await;
            let joined = user(&db).await;
            let joined_quiet = user(&db).await;
            let parent_muted = user(&db).await;
            let joined_hidden = user(&db).await;
            let guest = insert(
                &db,
                User {
                    guest: Some(GuestInfo {
                        expires_at: Timestamp::parse("2099-01-01T00:00:00.000Z").unwrap(),
                        server: s.clone(),
                        upgrading: None,
                    }),
                    ..blank_user()
                },
            )
            .await;
            for u in [
                &thread_all,
                &parent_all,
                &joined,
                &joined_quiet,
                &parent_muted,
                &guest,
            ] {
                member(&db, &w.server, u, vec![]).await;
            }
            member(&db, &w.server, &joined_hidden, vec![w.hide.clone()]).await;

            for u in [&thread_all, &guest] {
                prefs(&db, u, &format!(r#"{{"channel":{{"{t}":"all"}}}}"#)).await;
            }
            prefs(
                &db,
                &parent_all,
                &format!(r#"{{"channel":{{"{c}":"all"}}}}"#),
            )
            .await;
            prefs(
                &db,
                &joined_quiet,
                &format!(r#"{{"channel":{{"{t}":"mention"}}}}"#),
            )
            .await;
            prefs(
                &db,
                &parent_muted,
                &format!(r#"{{"server":{{"{s}":"all"}},"channel_mutes":{{"{c}":{{}}}}}}"#),
            )
            .await;

            let named = [&joined, &joined_quiet, &parent_muted, &joined_hidden];
            let batch = vec![entry(&db, &w.thread, &w.author, &[], &named, None, None).await];
            assert_eq!(
                targets_of(&db, &batch).await,
                vec![sorted(&[&joined, &thread_all])]
            );
        });
    }

    /// A DM or group set to "mention" pushes only a mention; a muted one
    /// nothing
    #[tokio::test]
    async fn direct_messages_follow_their_own_setting() {
        database_test!(|db| async move {
            let author = user(&db).await;
            let quiet = user(&db).await;
            let muted = user(&db).await;
            let loud = user(&db).await;
            let group: Channel = serde_json::from_value(serde_json::json!({
                "channel_type": "Group",
                "_id": id(),
                "name": "group",
                "owner": author.id,
                "recipients": [author.id, quiet.id, muted.id, loud.id],
            }))
            .expect("a group");
            db.insert_channel(&group).await.expect("`Channel`");
            let g = group.id();
            prefs(
                &db,
                &quiet,
                &format!(r#"{{"channel":{{"{g}":"mention"}}}}"#),
            )
            .await;
            prefs(
                &db,
                &muted,
                &format!(r#"{{"channel_mutes":{{"{g}":{{}}}}}}"#),
            )
            .await;

            let named = [&quiet, &muted, &loud];
            let batch = vec![
                entry(&db, &group, &author, &[], &named, None, None).await,
                entry(&db, &group, &author, &[&quiet, &muted], &named, None, None).await,
            ];
            assert_eq!(
                targets_of(&db, &batch).await,
                vec![sorted(&[&loud]), sorted(&[&quiet, &loud])]
            );
        });
    }

    /// A silenced batch is left as it was: no "all" member is added
    #[tokio::test]
    async fn silenced_batches_are_untouched() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let all = user(&db).await;
            member(&db, &w.server, &all, vec![]).await;
            prefs(&db, &all, &server_all(&w.server)).await;

            let mut silenced = plain(&db, &w.visible, &w.author).await;
            silenced.3 = true;
            assert_eq!(
                targets_of(&db, &[silenced]).await,
                vec![Vec::<String>::new()]
            );
        });
    }

    /// Send a plain message through `Message::send` with the switch set to
    /// `on`, and take what it queued for the ack task
    async fn send_plain(
        db: &Database,
        author: &User,
        channel: &Channel,
        on: bool,
    ) -> Vec<(Option<PushNotification>, Message, Vec<String>, bool)> {
        let model_author = author.clone().into_self(true).await;
        let mut message = Message {
            id: id(),
            channel: channel.id().to_string(),
            author: author.id.clone(),
            content: Some("hello".to_string()),
            ..Default::default()
        };
        crate::PUSH_FOLLOWS_NOTIFY_SETTINGS
            .scope(on, async {
                message
                    .send(
                        db,
                        None,
                        revolt_models::v0::MessageAuthor::User(&model_author),
                        None,
                        None,
                        channel,
                        false,
                    )
                    .await
            })
            .await
            .expect("send");
        crate::tasks::ack::take_process_messages(channel.id())
    }

    /// The switch ships off; off, a plain message in a text channel or a
    /// thread nobody joined is not queued (as before), on it is queued with
    /// nobody named, for the ack task to add the "All messages" members
    #[tokio::test]
    async fn the_switch_decides_whether_plain_messages_are_queued() {
        database_test!(|db| async move {
            assert!(
                !revolt_config::config()
                    .await
                    .features
                    .push_follows_notify_settings
            );
            let w = world(&db).await;

            for channel in [&w.visible, &w.thread] {
                assert!(send_plain(&db, &w.author, channel, false).await.is_empty());

                let queued = send_plain(&db, &w.author, channel, true).await;
                let [(Some(_), _, named, false)] = queued.as_slice() else {
                    panic!("one unsilenced push expected, got {}", queued.len());
                };
                assert!(named.is_empty());
            }
        });
    }

    /// Routed through the ack task's plan: with the switch on a plain
    /// message reaches the "all" member as a direct push; off, it is
    /// dropped as before, and the named list is what goes out
    #[tokio::test]
    async fn the_ack_plan_routes_on_the_targets() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let all = user(&db).await;
            member(&db, &w.server, &all, vec![]).await;
            prefs(&db, &all, &server_all(&w.server)).await;
            let batch = vec![plain(&db, &w.visible, &w.author).await];

            let on = crate::tasks::ack::push_plan(&db, &batch, true, NOW).await;
            let [Some((targets, route))] = on.as_slice() else {
                panic!("one routed push expected, got {on:?}");
            };
            assert_eq!(targets, &vec![all.id.clone()]);
            assert!(route.direct);
            assert!(!route.mass_mention);

            let off = crate::tasks::ack::push_plan(&db, &batch, false, NOW).await;
            assert_eq!(off, vec![None]);
        });
    }

    /// A message deleted while its batch waited is pushed to nobody, named
    /// or "all"; the "all" member's one push goes to a message still there
    #[tokio::test]
    async fn a_message_deleted_before_the_batch_runs_is_not_pushed() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let all = user(&db).await;
            let mentioned = user(&db).await;
            for u in [&all, &mentioned] {
                member(&db, &w.server, u, vec![]).await;
            }
            prefs(&db, &all, &server_all(&w.server)).await;

            let kept = plain(&db, &w.visible, &w.author).await;
            let deleted = entry(
                &db,
                &w.visible,
                &w.author,
                &[&mentioned],
                &[&mentioned],
                None,
                None,
            )
            .await;
            db.delete_message(&deleted.1.id).await.expect("delete");

            let batch = vec![kept, deleted];
            assert_eq!(targets_of(&db, &batch).await, vec![sorted(&[&all]), vec![]]);
        });
    }

    /// A member who blocked one author still gets their "All messages" push
    /// for another author's message in the same batch
    #[tokio::test]
    async fn a_block_on_one_author_keeps_the_push_for_another() {
        database_test!(|db| async move {
            let w = world(&db).await;
            let other = user(&db).await;
            let blocker = user(&db).await;
            for u in [&other, &blocker] {
                member(&db, &w.server, u, vec![]).await;
            }
            prefs(&db, &blocker, &server_all(&w.server)).await;
            db.update_user(
                &w.author.id,
                &crate::PartialUser {
                    relations: Some(vec![Relationship {
                        id: blocker.id.clone(),
                        status: RelationshipStatus::BlockedOther,
                        note: None,
                    }]),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("relations");

            let batch = vec![
                plain(&db, &w.visible, &other).await,
                entry(
                    &db,
                    &w.visible,
                    &w.author,
                    &[&blocker],
                    &[&blocker],
                    None,
                    None,
                )
                .await,
            ];
            assert_eq!(
                targets_of(&db, &batch).await,
                vec![sorted(&[&blocker]), vec![]]
            );
        });
    }
}
