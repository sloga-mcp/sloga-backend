use std::{collections::HashMap, hash::RandomState};

use revolt_permissions::{
    ChannelPermission, ChannelType, Override, OverrideField, PermissionValue, ALLOW_IN_TIMEOUT,
    DEFAULT_PERMISSION_DIRECT_MESSAGE, GUEST_MASK,
};

use crate::{Channel, Database, Member, Server, User};

use super::protected_access::staff_shortcut;

#[derive(Clone)]
pub struct BulkDatabasePermissionQuery<'a> {
    #[allow(dead_code)]
    database: &'a Database,

    /// `None` when the server could not be fetched (deleted between queue and
    /// drain) — the calculation then fails closed (deny-all).
    server: Option<Server>,
    channel: Option<Channel>,
    users: Option<Vec<User>>,
    members: Option<Vec<Member>>,

    // In case the users or members are fetched as part of the permissions checking operation
    pub(crate) cached_users: Option<Vec<User>>,
    pub(crate) cached_members: Option<Vec<Member>>,

    cached_member_perms: Option<HashMap<String, PermissionValue>>,

    /// Whether the question is about a thread. A thread is answered through
    /// its parent channel, so once the parent has been substituted this is
    /// the only record that the channel is one guests are kept out of.
    asked_about_thread: bool,
}

impl<'z, 'x> BulkDatabasePermissionQuery<'x> {
    pub async fn members_can_see_channel(&'z mut self) -> HashMap<String, bool>
    where
        'z: 'x,
    {
        let member_perms = if self.cached_member_perms.is_some() {
            // This isn't done as an if let to prevent borrow checker errors with the mut self call when the perms aren't cached.
            let perms = self.cached_member_perms.as_ref().unwrap();
            perms
                .iter()
                .map(|(m, p)| {
                    (
                        m.clone(),
                        p.has_channel_permission(ChannelPermission::ViewChannel),
                    )
                })
                .collect()
        } else {
            calculate_members_permissions(self)
                .await
                .iter()
                .map(|(m, p)| {
                    (
                        m.clone(),
                        p.has_channel_permission(ChannelPermission::ViewChannel),
                    )
                })
                .collect()
        };
        member_perms
    }
}

impl<'z> BulkDatabasePermissionQuery<'z> {
    pub fn new(database: &Database, server: Server) -> BulkDatabasePermissionQuery<'_> {
        BulkDatabasePermissionQuery {
            database,
            server: Some(server),
            channel: None,
            users: None,
            members: None,
            cached_members: None,
            cached_users: None,
            cached_member_perms: None,
            asked_about_thread: false,
        }
    }

    pub async fn from_server_id<'a>(
        db: &'a Database,
        server: &str,
    ) -> BulkDatabasePermissionQuery<'a> {
        // The server may have been deleted between queue time and drain time;
        // fail closed (deny-all downstream) rather than panicking the caller.
        let server = match db.fetch_server(server).await {
            Ok(server) => Some(server),
            Err(_) => {
                revolt_config::capture_message(
                    "Bulk permission query on a missing server; denying all",
                    revolt_config::Level::Error,
                );
                None
            }
        };

        BulkDatabasePermissionQuery {
            database: db,
            server,
            channel: None,
            users: None,
            members: None,
            cached_members: None,
            cached_users: None,
            cached_member_perms: None,
            asked_about_thread: false,
        }
    }

    pub fn channel(self, channel: &'z Channel) -> BulkDatabasePermissionQuery<'z> {
        let is_thread = matches!(channel, Channel::Thread { .. });

        BulkDatabasePermissionQuery {
            channel: Some(channel.clone()),
            asked_about_thread: self.asked_about_thread || is_thread,
            ..self
        }
    }

    /// Record the channel the question is really about, for a caller that
    /// swapped a thread for its parent itself (`Channel::permission_target`)
    /// and passed the parent to [`Self::channel`]. Guests are kept out of
    /// threads, and the parent alone does not say that a thread was meant.
    /// Passing anything other than a thread changes nothing.
    pub fn asked_about(self, channel: &Channel) -> BulkDatabasePermissionQuery<'z> {
        let is_thread = matches!(channel, Channel::Thread { .. });

        BulkDatabasePermissionQuery {
            asked_about_thread: self.asked_about_thread || is_thread,
            ..self
        }
    }

    pub async fn from_channel_id(self, channel_id: String) -> BulkDatabasePermissionQuery<'z> {
        // The channel may have been deleted between queue time and drain time
        // (threads especially: they cascade-delete with their parent). Fail
        // closed with `channel: None` — the calculation then denies everyone —
        // rather than panicking the shared worker that called us.
        let Ok(channel) = self.database.fetch_channel(channel_id.as_str()).await else {
            revolt_config::capture_message(
                "Bulk permission query on a missing channel; denying all",
                revolt_config::Level::Error,
            );

            return BulkDatabasePermissionQuery {
                channel: None,
                ..self
            };
        };

        drop(channel_id);

        // Threads delegate their permission calculus to the parent text
        // channel; substitute it here so bulk queries built from a bare id
        // (e.g. the pushd mass-mention consumer) evaluate the parent's
        // overrides. If the parent cannot be resolved the thread is kept and
        // the calculation fails closed (deny-all) instead of panicking.
        //
        // Guests are kept out of threads whatever the parent allows, so the
        // fact that a thread was asked about outlives the substitution.
        let is_thread = matches!(channel, Channel::Thread { .. });
        let channel = if is_thread {
            match channel.permission_target(self.database).await {
                Ok(parent) => parent.into_owned(),
                Err(_) => channel,
            }
        } else {
            channel
        };

        BulkDatabasePermissionQuery {
            channel: Some(channel),
            asked_about_thread: self.asked_about_thread || is_thread,
            ..self
        }
    }

    pub fn members(self, members: &'z [Member]) -> BulkDatabasePermissionQuery<'z> {
        BulkDatabasePermissionQuery {
            members: Some(members.to_owned()),
            cached_member_perms: None,
            users: None,
            cached_members: None,
            cached_users: None,
            ..self
        }
    }

    pub fn users(self, users: &'z [User]) -> BulkDatabasePermissionQuery<'z> {
        BulkDatabasePermissionQuery {
            users: Some(users.to_owned()),
            cached_member_perms: None,
            members: None,
            cached_members: None,
            cached_users: None,
            ..self
        }
    }

    /// Get the default channel permissions
    /// Group channel defaults should be mapped to an allow-only override
    #[allow(dead_code)]
    async fn get_default_channel_permissions(&mut self) -> Override {
        if let Some(channel) = &self.channel {
            match channel {
                Channel::Group { permissions, .. } => Override {
                    allow: permissions.unwrap_or(*DEFAULT_PERMISSION_DIRECT_MESSAGE as i64) as u64,
                    deny: 0,
                },
                Channel::TextChannel {
                    default_permissions,
                    ..
                }
                | Channel::Forum {
                    default_permissions,
                    ..
                } => default_permissions.unwrap_or_default().into(),
                _ => Default::default(),
            }
        } else {
            Default::default()
        }
    }

    #[allow(dead_code, deprecated)]
    fn get_channel_type(&mut self) -> ChannelType {
        if let Some(channel) = &self.channel {
            match channel {
                Channel::DirectMessage { .. } => ChannelType::DirectMessage,
                Channel::Group { .. } => ChannelType::Group,
                Channel::SavedMessages { .. } => ChannelType::SavedMessages,
                // Defensive fallback only: callers MUST substitute the parent
                // channel (Channel::permission_target) before querying.
                Channel::TextChannel { .. } | Channel::Thread { .. } | Channel::Forum { .. } => {
                    ChannelType::ServerChannel
                }
            }
        } else {
            ChannelType::Unknown
        }
    }

    /// Get the ordered role overrides (from lowest to highest) for this member in this channel
    #[allow(dead_code)]
    async fn get_channel_role_overrides(&mut self) -> &HashMap<String, OverrideField> {
        if let Some(channel) = &self.channel {
            match channel {
                Channel::TextChannel {
                    role_permissions, ..
                }
                | Channel::Forum {
                    role_permissions, ..
                } => role_permissions,
                _ => panic!("Not supported for non-server channels"),
            }
        } else {
            panic!("No channel added to query")
        }
    }
}

/// Calculate members permissions in a server channel.
///
/// This is a second copy of `revolt_permissions::calculate_channel_permissions`
/// and has to give a temporary guest the same answer: nothing in a channel
/// that is closed to guests, and at most `GUEST_MASK` anywhere else. Both
/// rules are applied in one place at the end of the loop below, after the
/// owner and staff grants, so no branch can skip them. Channels that are not
/// server channels never get as far as the loop: nobody is given anything.
///
/// A member's timeout is applied twice, as there: to the server permissions
/// and again after the channel overrides, which could otherwise hand back
/// what it took (a timed out member must not send). A value without
/// ViewChannel is cleared, as there.
///
/// One difference is left: this copy does not read the server-wide voice
/// mute and deafen, so it can hold Speak, Video or Listen for a muted or
/// deafened member where the other does not. Only ViewChannel is read from
/// the result today (`members_can_see_channel`).
async fn calculate_members_permissions<'a>(
    query: &'a mut BulkDatabasePermissionQuery<'a>,
) -> HashMap<String, PermissionValue> {
    let mut resp = HashMap::new();

    // Fail closed on a missing channel (deleted between queue and drain, or a
    // failed fetch upstream) — deny everyone rather than panicking the caller.
    let Some(channel) = query.channel.clone() else {
        revolt_config::capture_message(
            "Bulk member permissions queried with no channel assigned; denying all",
            revolt_config::Level::Error,
        );
        return resp;
    };

    let (_, channel_role_permissions, channel_default_permissions) = match channel {
        Channel::TextChannel {
            id,
            role_permissions,
            default_permissions,
            ..
        }
        | Channel::Forum {
            id,
            role_permissions,
            default_permissions,
            ..
        } => (id, role_permissions, default_permissions),
        // Fail closed: a non-server channel here is a caller bug (threads must
        // be parent-substituted before querying), but panicking would kill the
        // shared worker that called us — deny everyone instead.
        _ => {
            revolt_config::capture_message(
                "Bulk member permissions queried on a non-server channel; denying all",
                revolt_config::Level::Error,
            );
            return resp;
        }
    };

    // Fail closed if the server vanished between queue and drain time.
    let Some(server) = query.server.clone() else {
        revolt_config::capture_message(
            "Bulk member permissions queried with no server assigned; denying all",
            revolt_config::Level::Error,
        );
        return resp;
    };

    // The same for every guest in the list, so it is decided once. A missing
    // channel cannot happen here (it returned above) and reads as closed.
    let closed_to_guests = query.asked_about_thread
        || match &query.channel {
            Some(channel) => is_channel_closed_to_guests(&server, channel),
            None => true,
        };

    if query.users.is_none() {
        let ids: Vec<String> = query
            .members
            .as_ref()
            .expect("No users or members added to the query")
            .iter()
            .map(|m| m.id.user.clone())
            .collect();

        // Fail closed on a drain-time database error — deny everyone rather
        // than panicking the shared worker.
        match query.database.fetch_users(&ids[..]).await {
            Ok(users) => query.cached_users = Some(users),
            Err(err) => {
                revolt_config::capture_error(&err);
                return resp;
            }
        }

        query.users = Some(query.cached_users.as_ref().unwrap().to_vec())
    }

    let users = query.users.as_ref().unwrap();

    if query.members.is_none() {
        let ids: Vec<String> = query
            .users
            .as_ref()
            .expect("No users or members added to the query")
            .iter()
            .map(|m| m.id.clone())
            .collect();

        // Fail closed on a drain-time database error (as above).
        match query.database.fetch_members(&server.id, &ids[..]).await {
            Ok(members) => query.cached_members = Some(members),
            Err(err) => {
                revolt_config::capture_error(&err);
                return resp;
            }
        }
        query.members = Some(query.cached_members.as_ref().unwrap().to_vec())
    }

    let members: HashMap<&String, &Member, RandomState> = HashMap::from_iter(
        query
            .members
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| (&m.id.user, m)),
    );

    for user in users {
        let member = members.get(&user.id);

        // User isn't a part of the server
        if member.is_none() {
            resp.insert(user.id.clone(), 0_u64.into());
            continue;
        }

        let member = *member.unwrap();

        // Staff (not in a Protected server) and the server owner hold
        // everything. This is a value, not an early exit: the guest rules
        // below still apply to it.
        let mut permission = if staff_shortcut(user, &server) || user.id == server.owner {
            PermissionValue::from(ChannelPermission::GrantAllSafe)
        } else {
            // Get the user's server permissions
            let mut permission = calculate_server_permissions(&server, user, member);

            if let Some(defaults) = channel_default_permissions {
                permission.apply(defaults.into());
            }

            // Get the applicable role overrides
            let mut roles = channel_role_permissions
                .iter()
                .filter(|(id, _)| member.roles.contains(id))
                .filter_map(|(id, permission)| {
                    server.roles.get(id).map(|role| {
                        let v: Override = (*permission).into();
                        (role.rank, v)
                    })
                })
                .collect::<Vec<(i64, Override)>>();

            roles.sort_by(|a, b| b.0.cmp(&a.0));
            let overrides = roles.into_iter().map(|(_, v)| v);

            for role_override in overrides {
                permission.apply(role_override)
            }

            // The overrides above may have handed back what a timeout took
            if member.in_timeout() {
                permission.restrict(*ALLOW_IN_TIMEOUT);
            }

            // Whoever cannot see the channel holds nothing in it
            if !permission.has_channel_permission(ChannelPermission::ViewChannel) {
                permission.revoke_all();
            }

            permission
        };

        // Temporary guests, last of all: nothing in a channel that is closed
        // to them, and never more than the guest mask in any other. Nothing
        // above may insert a value for a member and skip this.
        if user.is_guest() {
            if closed_to_guests {
                permission.revoke_all();
            } else {
                permission.restrict(*GUEST_MASK);
            }
        }

        resp.insert(user.id.clone(), permission);
    }

    resp
}

/// Whether a server channel is closed to temporary guests.
///
/// Open: a server text or voice channel that is not marked mature, is not
/// protected, and whose server takes guests (`allow_guests`) and is not
/// marked mature. Everything else is closed: threads, forum channels, mature
/// and protected channels, every channel of a mature server or of a server
/// that does not take guests, every channel that is not a server channel
/// (groups, direct messages, saved notes) and any channel kind added later.
///
/// The single-user calculus answers the same question through
/// `PermissionQuery::is_channel_closed_to_guests`; the two must agree.
fn is_channel_closed_to_guests(server: &Server, channel: &Channel) -> bool {
    match channel {
        Channel::TextChannel {
            nsfw: false,
            protected: false,
            ..
        } => server.nsfw || !server.allow_guests,
        _ => true,
    }
}

/// Calculates a member's server permissions
///
/// A temporary guest is restricted to `GUEST_MASK` as the last step, after
/// the owner and staff grant, the roles and the timeout, and holds nothing
/// at all in a server that does not take guests (`allow_guests` off).
fn calculate_server_permissions(server: &Server, user: &User, member: &Member) -> PermissionValue {
    // Staff (not in a Protected server) and the server owner hold everything.
    // This is a value, not an early exit: the guest mask below still applies
    // to it.
    let holds_everything = staff_shortcut(user, server) || server.owner == user.id;
    let mut permissions: PermissionValue = if holds_everything {
        ChannelPermission::GrantAllSafe.into()
    } else {
        let mut permissions: PermissionValue = server.default_permissions.into();

        let mut roles = server
            .roles
            .iter()
            .filter(|(id, _)| member.roles.contains(id))
            .map(|(_, role)| {
                let v: Override = role.permissions.into();
                (role.rank, v)
            })
            .collect::<Vec<(i64, Override)>>();

        roles.sort_by(|a, b| b.0.cmp(&a.0));
        let role_overrides: Vec<Override> = roles.into_iter().map(|(_, v)| v).collect();

        for role in role_overrides {
            permissions.apply(role);
        }

        if member.in_timeout() {
            permissions.restrict(*ALLOW_IN_TIMEOUT);
        }

        permissions
    };

    if user.is_guest() {
        if server.allow_guests {
            permissions.restrict(*GUEST_MASK);
        } else {
            permissions.revoke_all();
        }
    }

    permissions
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::collections::HashMap;

    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_models::v0::DataCreateServer;
    use revolt_permissions::{
        calculate_channel_permissions, ChannelPermission, OverrideField, PermissionValue,
        ALLOW_IN_TIMEOUT, GUEST_MASK,
    };
    use ulid::Ulid;

    use super::{
        calculate_members_permissions, calculate_server_permissions, BulkDatabasePermissionQuery,
    };
    use crate::{
        util::permissions::DatabasePermissionQuery, Channel, Database, GuestInfo, Member,
        MemberCompositeKey, PartialServer, Role, Server, User,
    };

    // ---- Fixtures ----------------------------------------------------------
    //
    // Rows are written directly, as the JSON fixture loader does: this file
    // compares two permission calculations and must not depend on what the
    // join path allows a guest to do.

    /// A stored user; `guest_of` makes it a guest of that server
    async fn new_user(
        db: &Database,
        name: &str,
        guest_of: Option<&Server>,
        privileged: bool,
    ) -> User {
        let user = User {
            id: Ulid::new().to_string(),
            username: name.to_string(),
            discriminator: "0001".to_string(),
            privileged,
            guest: guest_of.map(|server| GuestInfo {
                expires_at: Timestamp::now_utc() + Duration::days(1),
                server: server.id.clone(),
                upgrading: None,
            }),
            ..Default::default()
        };

        db.insert_user(&user).await.expect("`User`");
        user
    }

    /// A stored membership, optionally with roles and a running timeout
    async fn new_member(
        db: &Database,
        server: &Server,
        user: &User,
        roles: Vec<String>,
        timed_out: bool,
    ) {
        let member = Member {
            id: MemberCompositeKey {
                server: server.id.clone(),
                user: user.id.clone(),
            },
            roles,
            timeout: timed_out.then(|| Timestamp::now_utc() + Duration::hours(1)),
            ..Default::default()
        };

        db.insert_or_merge_member(&member).await.expect("`Member`");
    }

    /// Store whether `server` takes guests, and set it on the value too:
    /// the single-user calculus reads the stored row, the bulk one the
    /// server it is handed.
    async fn set_allow_guests(db: &Database, server: &mut Server, allow_guests: bool) {
        db.update_server(
            &server.id,
            &PartialServer {
                allow_guests: Some(allow_guests),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("`Server`");

        server.allow_guests = allow_guests;
    }

    /// A stored server that takes guests, with its owner as a member and one
    /// powerful role. The returned server carries the role and the guest
    /// setting, like the stored one.
    async fn new_server(db: &Database, name: &str, mature: bool) -> (User, Server, Role) {
        let owner = new_user(db, &format!("{name}Owner"), None, false).await;

        let mut server = Server::create(
            db,
            DataCreateServer {
                name: name.to_string(),
                description: None,
                nsfw: Some(mature),
                protected_mode: None,
            },
            &owner,
            false,
        )
        .await
        .expect("`Server`")
        .0;

        let role = Role {
            id: Ulid::new().to_string(),
            name: "Moderator".to_string(),
            permissions: OverrideField {
                a: (ChannelPermission::ManageChannel
                    + ChannelPermission::ManageMessages
                    + ChannelPermission::KickMembers
                    + ChannelPermission::Video
                    + ChannelPermission::UploadFiles
                    + ChannelPermission::MentionEveryone) as i64,
                d: 0,
            },
            colour: None,
            hoist: false,
            rank: 1,
            icon: None,
        };

        db.insert_role(&server.id, &role).await.expect("`Role`");
        server.roles.insert(role.id.clone(), role.clone());

        new_member(db, &server, &owner, vec![], false).await;
        set_allow_guests(db, &mut server, true).await;

        (owner, server, role)
    }

    fn text_channel(
        server: &Server,
        name: &str,
        nsfw: bool,
        protected: bool,
        default_permissions: Option<OverrideField>,
        role_permissions: HashMap<String, OverrideField>,
    ) -> Channel {
        Channel::TextChannel {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            name: name.to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions,
            role_permissions,
            nsfw,
            spoiler: false,
            voice: None,
            slowmode: None,
            announcement: None,
            protected,
            protected_history: None,
            no_text: false,
        }
    }

    fn forum_channel(server: &Server) -> Channel {
        Channel::Forum {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            name: "forum".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: HashMap::new(),
            nsfw: false,
            spoiler: false,
            tags: vec![],
            require_tag: false,
            default_sort: Default::default(),
            force_sort: false,
            default_layout: Default::default(),
            default_auto_archive_minutes: Channel::default_forum_auto_archive_minutes(),
        }
    }

    fn thread_channel(server: &Server, parent: &Channel, creator: &User) -> Channel {
        Channel::Thread {
            id: Ulid::new().to_string(),
            server: server.id.clone(),
            parent_channel: parent.id().to_string(),
            name: "thread".to_string(),
            creator: creator.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: Channel::default_auto_archive_minutes(),
            locked: false,
            applied_tags: vec![],
        }
    }

    // ---- The two calculations ----------------------------------------------

    /// The bulk value of every one of `users` in `channel`.
    ///
    /// The public API only says who can see a channel, so whole values are
    /// read from the private calculation behind it.
    async fn bulk_values(
        db: &Database,
        server: &Server,
        channel: &Channel,
        users: &[User],
    ) -> HashMap<String, PermissionValue> {
        let mut query = BulkDatabasePermissionQuery::new(db, server.clone())
            .channel(channel)
            .users(users);

        calculate_members_permissions(&mut query).await
    }

    /// The same, asked with member rows: the users (and so their guest
    /// markers) are then read back from the database
    async fn bulk_values_from_members(
        db: &Database,
        server: &Server,
        channel: &Channel,
        members: &[Member],
    ) -> HashMap<String, PermissionValue> {
        let mut query = BulkDatabasePermissionQuery::new(db, server.clone())
            .channel(channel)
            .members(members);

        calculate_members_permissions(&mut query).await
    }

    /// What the public bulk API reports: who can see the channel
    async fn bulk_visibility(
        db: &Database,
        server: &Server,
        channel: &Channel,
        users: &[User],
    ) -> HashMap<String, bool> {
        BulkDatabasePermissionQuery::new(db, server.clone())
            .channel(channel)
            .users(users)
            .members_can_see_channel()
            .await
    }

    /// The single-user calculus, as routes ask it
    async fn single_value(db: &Database, user: &User, channel: &Channel) -> PermissionValue {
        let mut query = DatabasePermissionQuery::new(db, user).channel(channel);
        calculate_channel_permissions(&mut query).await
    }

    fn value_of(
        values: &HashMap<String, PermissionValue>,
        user: &User,
        what: &str,
    ) -> PermissionValue {
        values
            .get(&user.id)
            .copied()
            .unwrap_or_else(|| panic!("{what}: no bulk value for {}", user.username))
    }

    // ---- Parity ------------------------------------------------------------

    /// The bulk calculation is a second, hand-written copy of the single-user
    /// one. For every member and channel below the two must hold the same
    /// value, and a guest must hold nothing outside the guest mask and
    /// nothing at all in a channel that is closed to guests.
    ///
    /// Fails if: the guest rules are missing from either copy, either copy
    /// returns the owner or staff grant to a guest unmasked, the two
    /// disagree about which channels are closed to guests, a timed out
    /// member (guest or not) can send where a channel override allows it, or
    /// a guest holds anything in a thread asked through its parent.
    #[tokio::test]
    async fn bulk_calculus_matches_the_single_user_calculus() {
        database_test!(|db| async move {
            let (owner, server, role) = new_server(&db, "Parity", false).await;

            let member = new_user(&db, "Member", None, false).await;
            let moderator = new_user(&db, "Moderator", None, false).await;
            let timed_out = new_user(&db, "TimedOut", None, false).await;
            let staff = new_user(&db, "Staff", None, true).await;
            let guest = new_user(&db, "Guest", Some(&server), false).await;
            let guest_moderator = new_user(&db, "GuestModerator", Some(&server), false).await;
            let guest_timed_out = new_user(&db, "GuestTimedOut", Some(&server), false).await;
            // No real guest is staff. The grant must still not get past the
            // mask if one ever is.
            let guest_staff = new_user(&db, "GuestStaff", Some(&server), true).await;
            // In no server at all.
            let outsider = new_user(&db, "Outsider", None, false).await;

            new_member(&db, &server, &member, vec![], false).await;
            new_member(&db, &server, &moderator, vec![role.id.clone()], false).await;
            new_member(&db, &server, &timed_out, vec![], true).await;
            new_member(&db, &server, &staff, vec![], false).await;
            new_member(&db, &server, &guest, vec![], false).await;
            new_member(&db, &server, &guest_moderator, vec![role.id.clone()], false).await;
            new_member(&db, &server, &guest_timed_out, vec![], true).await;
            new_member(&db, &server, &guest_staff, vec![], false).await;

            let general = text_channel(&server, "general", false, false, None, HashMap::new());
            // Takes React from everyone; gives the role three more
            // permissions and takes SendMessage from it.
            let overridden = text_channel(
                &server,
                "overridden",
                false,
                false,
                Some(OverrideField {
                    a: 0,
                    d: ChannelPermission::React as i64,
                }),
                HashMap::from([(
                    role.id.clone(),
                    OverrideField {
                        a: (ChannelPermission::ManageWebhooks
                            + ChannelPermission::Masquerade
                            + ChannelPermission::MentionRoles) as i64,
                        d: ChannelPermission::SendMessage as i64,
                    },
                )]),
            );
            let mature = text_channel(&server, "mature", true, false, None, HashMap::new());
            let protected = text_channel(&server, "protected", false, true, None, HashMap::new());
            let forum = forum_channel(&server);
            let thread = thread_channel(&server, &overridden, &owner);
            // Gives everyone more than a timeout allows.
            let lifted = text_channel(
                &server,
                "lifted",
                false,
                false,
                Some(OverrideField {
                    a: (ChannelPermission::SendMessage
                        + ChannelPermission::React
                        + ChannelPermission::Masquerade) as i64,
                    d: 0,
                }),
                HashMap::new(),
            );

            for channel in [
                &general,
                &overridden,
                &mature,
                &protected,
                &forum,
                &thread,
                &lifted,
            ] {
                db.insert_channel(channel).await.expect("`Channel`");
            }

            let users = vec![
                owner.clone(),
                member.clone(),
                moderator.clone(),
                timed_out.clone(),
                staff.clone(),
                guest.clone(),
                guest_moderator.clone(),
                guest_timed_out.clone(),
                guest_staff.clone(),
                outsider.clone(),
            ];
            let members = db.fetch_all_members(&server.id).await.expect("members");
            assert_eq!(members.len(), users.len() - 1, "everyone but the outsider");

            // Every member in every server channel.
            for (name, channel, closed) in [
                ("general", &general, false),
                ("overridden", &overridden, false),
                ("mature", &mature, true),
                ("protected", &protected, true),
                ("forum", &forum, true),
                ("lifted", &lifted, false),
            ] {
                let by_users = bulk_values(&db, &server, channel, &users).await;
                let by_members = bulk_values_from_members(&db, &server, channel, &members).await;
                let visibility = bulk_visibility(&db, &server, channel, &users).await;

                for user in &users {
                    let what = format!("{name} / {}", user.username);
                    let bulk = value_of(&by_users, user, &what);
                    let single = single_value(&db, user, channel).await;

                    assert_eq!(bulk, single, "{what}: the two calculations disagree");

                    if user.id != outsider.id {
                        assert_eq!(
                            value_of(&by_members, user, &what),
                            bulk,
                            "{what}: asked by member rows"
                        );
                    }

                    assert_eq!(
                        visibility.get(&user.id).copied(),
                        Some(single.has_channel_permission(ChannelPermission::ViewChannel)),
                        "{what}: who can see the channel"
                    );

                    if user.is_guest() {
                        assert_eq!(
                            bulk.into_raw() & !*GUEST_MASK,
                            0,
                            "{what}: a guest got past the mask"
                        );

                        if closed {
                            assert_eq!(bulk.into_raw(), 0, "{what}: closed to guests");
                        }
                    } else if user.id != outsider.id {
                        assert!(
                            bulk.has_channel_permission(ChannelPermission::ViewChannel),
                            "{what}: the control, a member sees every channel here"
                        );
                    }
                }
            }

            // Fixed points, so the comparison above cannot pass on two
            // calculations that are wrong in the same way.
            let values = bulk_values(&db, &server, &general, &users).await;
            let all = PermissionValue::from(ChannelPermission::GrantAllSafe);
            assert_eq!(value_of(&values, &owner, "general"), all);
            assert_eq!(value_of(&values, &staff, "general"), all);
            assert!(
                value_of(&values, &member, "general")
                    .has_channel_permission(ChannelPermission::UploadFiles),
                "the control: a member holds something outside the guest mask"
            );
            assert!(
                value_of(&values, &moderator, "general")
                    .has_channel_permission(ChannelPermission::ManageChannel),
                "the control: the role is powerful"
            );
            assert_eq!(value_of(&values, &timed_out, "general").into_raw(), *ALLOW_IN_TIMEOUT);
            // The server defaults hold every bit of the mask, so a guest
            // holds exactly the mask, with or without the role, and so does
            // a guest with the staff grant.
            assert_eq!(value_of(&values, &guest, "general").into_raw(), *GUEST_MASK);
            assert_eq!(value_of(&values, &guest_moderator, "general").into_raw(), *GUEST_MASK);
            assert_eq!(value_of(&values, &guest_staff, "general").into_raw(), *GUEST_MASK);
            assert_eq!(
                value_of(&values, &guest_timed_out, "general").into_raw(),
                *ALLOW_IN_TIMEOUT
            );
            assert_eq!(value_of(&values, &outsider, "general").into_raw(), 0);

            // Overrides still take from a guest, and never give past the mask.
            let values = bulk_values(&db, &server, &overridden, &users).await;
            assert!(
                value_of(&values, &moderator, "overridden")
                    .has_channel_permission(ChannelPermission::Masquerade),
                "the control: the override gives the role more"
            );
            assert_eq!(
                value_of(&values, &guest, "overridden").into_raw(),
                *GUEST_MASK & !(ChannelPermission::React as u64)
            );
            assert_eq!(
                value_of(&values, &guest_moderator, "overridden").into_raw(),
                *GUEST_MASK
                    & !(ChannelPermission::React as u64)
                    & !(ChannelPermission::SendMessage as u64)
            );

            // A timeout takes back what a channel override hands out, in
            // both calculations: a timed out member cannot send or react,
            // and neither can a timed out guest.
            let values = bulk_values(&db, &server, &lifted, &users).await;
            assert!(
                value_of(&values, &member, "lifted")
                    .has_channel_permission(ChannelPermission::Masquerade),
                "the control: the override gives everyone more"
            );
            assert!(
                value_of(&values, &guest, "lifted")
                    .has_channel_permission(ChannelPermission::SendMessage),
                "the control: a guest that is not timed out can send"
            );
            for user in [&timed_out, &guest_timed_out] {
                let what = format!("lifted / {}", user.username);
                let bulk = value_of(&values, user, &what);

                assert_eq!(bulk.into_raw(), *ALLOW_IN_TIMEOUT, "{what}");
                assert!(
                    !bulk.has_channel_permission(ChannelPermission::SendMessage),
                    "{what}: can send while timed out"
                );
                assert!(
                    !bulk.has_channel_permission(ChannelPermission::React),
                    "{what}: can react while timed out"
                );
                assert_eq!(
                    single_value(&db, user, &lifted).await,
                    bulk,
                    "{what}: the two calculations disagree"
                );
            }

            // A thread, asked the way the mass-mention consumer asks: by id,
            // which swaps in the parent. Everyone else is answered through
            // the parent, as routes do with `Channel::permission_target`. A
            // guest holds nothing, and the single-user calculus says so when
            // it is given the thread itself.
            let by_thread = {
                let mut query = BulkDatabasePermissionQuery::from_server_id(&db, &server.id)
                    .await
                    .from_channel_id(thread.id().to_string())
                    .await
                    .users(&users);

                calculate_members_permissions(&mut query).await
            };
            let parent = thread.permission_target(&db).await.expect("parent");

            for user in &users {
                let what = format!("thread / {}", user.username);
                let bulk = value_of(&by_thread, user, &what);

                if user.is_guest() {
                    assert_eq!(bulk.into_raw(), 0, "{what}: closed to guests");
                    assert_eq!(
                        single_value(&db, user, &thread).await.into_raw(),
                        0,
                        "{what}: the single-user calculus, given the thread"
                    );
                } else {
                    assert_eq!(
                        bulk,
                        single_value(&db, user, &parent).await,
                        "{what}: the two calculations disagree"
                    );
                }
            }
            assert!(
                value_of(&by_thread, &moderator, "thread")
                    .has_channel_permission(ChannelPermission::Masquerade),
                "the control: the thread was answered through its parent"
            );

            // The same thread when the caller swapped in the parent itself
            // and says which channel it meant.
            let by_parent = {
                let mut query = BulkDatabasePermissionQuery::new(&db, server.clone())
                    .channel(&parent)
                    .asked_about(&thread)
                    .users(&users);

                calculate_members_permissions(&mut query).await
            };
            assert_eq!(by_parent, by_thread);

            // The single-user calculus asked the same way: built on the
            // parent and told which channel was meant.
            for user in &users {
                let what = format!("thread through its parent / {}", user.username);
                let mut query = DatabasePermissionQuery::new(&db, user)
                    .channel(&parent)
                    .asked_about(&thread);
                let single = calculate_channel_permissions(&mut query).await;

                assert_eq!(
                    value_of(&by_parent, user, &what),
                    single,
                    "{what}: the two calculations disagree"
                );

                if user.is_guest() {
                    assert_eq!(single.into_raw(), 0, "{what}: closed to guests");
                }
            }
            assert!(
                single_value(&db, &guest, &parent)
                    .await
                    .has_channel_permission(ChannelPermission::ViewChannel),
                "the control: the parent alone is open to the guest"
            );

            // Not a server channel: the bulk calculation gives nobody
            // anything, guests included.
            let saved = Channel::SavedMessages {
                id: Ulid::new().to_string(),
                user: guest.id.clone(),
            };
            assert!(bulk_values(&db, &server, &saved, &users).await.is_empty());
            assert!(bulk_visibility(&db, &server, &saved, &users).await.is_empty());
        });
    }

    /// A server marked mature closes every one of its channels to guests,
    /// in both calculations, and to nobody else.
    #[tokio::test]
    async fn a_mature_server_is_closed_to_guests_in_both_calculations() {
        database_test!(|db| async move {
            let (owner, server, _role) = new_server(&db, "Mature", true).await;
            assert!(server.nsfw);

            let member = new_user(&db, "Member", None, false).await;
            let guest = new_user(&db, "Guest", Some(&server), false).await;
            new_member(&db, &server, &member, vec![], false).await;
            new_member(&db, &server, &guest, vec![], false).await;

            let general = text_channel(&server, "general", false, false, None, HashMap::new());
            db.insert_channel(&general).await.expect("`Channel`");

            let users = vec![owner, member.clone(), guest.clone()];
            let values = bulk_values(&db, &server, &general, &users).await;

            for user in &users {
                assert_eq!(
                    value_of(&values, user, "general"),
                    single_value(&db, user, &general).await,
                    "{}: the two calculations disagree",
                    user.username
                );
            }

            assert!(
                value_of(&values, &member, "general")
                    .has_channel_permission(ChannelPermission::ViewChannel),
                "the control: a member sees the channel"
            );
            assert_eq!(value_of(&values, &guest, "general").into_raw(), 0);
        });
    }

    /// A server that does not take guests gives a guest nothing, in both
    /// calculations, in a channel and on the server itself, and takes
    /// nothing from anyone else.
    ///
    /// Fails if: either copy leaves a guest (plain, with a role, or marked
    /// staff) anything while `allow_guests` is off, the two disagree, or a
    /// member or the owner is narrowed by it.
    #[tokio::test]
    async fn a_server_without_guests_is_closed_to_them_in_both_calculations() {
        database_test!(|db| async move {
            let (owner, mut server, role) = new_server(&db, "NoGuests", false).await;

            let member = new_user(&db, "Member", None, false).await;
            let guest = new_user(&db, "Guest", Some(&server), false).await;
            let guest_moderator = new_user(&db, "GuestModerator", Some(&server), false).await;
            let guest_staff = new_user(&db, "GuestStaff", Some(&server), true).await;
            new_member(&db, &server, &member, vec![], false).await;
            new_member(&db, &server, &guest, vec![], false).await;
            new_member(&db, &server, &guest_moderator, vec![role.id.clone()], false).await;
            new_member(&db, &server, &guest_staff, vec![], false).await;

            let general = text_channel(&server, "general", false, false, None, HashMap::new());
            db.insert_channel(&general).await.expect("`Channel`");

            let users = vec![
                owner.clone(),
                member.clone(),
                guest.clone(),
                guest_moderator.clone(),
                guest_staff.clone(),
            ];

            // The control: while the server takes guests, a guest holds the
            // mask in both calculations.
            assert!(server.allow_guests);
            let values = bulk_values(&db, &server, &general, &users).await;
            for user in [&guest, &guest_moderator, &guest_staff] {
                assert_eq!(value_of(&values, user, "open").into_raw(), *GUEST_MASK);
                assert_eq!(single_value(&db, user, &general).await.into_raw(), *GUEST_MASK);
            }

            set_allow_guests(&db, &mut server, false).await;

            let values = bulk_values(&db, &server, &general, &users).await;
            let visibility = bulk_visibility(&db, &server, &general, &users).await;

            for user in &users {
                let what = format!("general / {}", user.username);
                let bulk = value_of(&values, user, &what);

                assert_eq!(
                    bulk,
                    single_value(&db, user, &general).await,
                    "{what}: the two calculations disagree"
                );

                if user.is_guest() {
                    assert_eq!(bulk.into_raw(), 0, "{what}: the server takes no guests");
                    assert_eq!(visibility.get(&user.id).copied(), Some(false), "{what}");

                    // The server-level value, in both copies.
                    let mut query = DatabasePermissionQuery::new(&db, user).server(&server);
                    assert_eq!(
                        revolt_permissions::calculate_server_permissions(&mut query)
                            .await
                            .into_raw(),
                        0,
                        "{what}: on the server"
                    );

                    let row = db.fetch_member(&server.id, &user.id).await.expect("`Member`");
                    assert_eq!(
                        super::calculate_server_permissions(&server, user, &row).into_raw(),
                        0,
                        "{what}: on the server, bulk copy"
                    );
                }
            }

            assert_eq!(
                value_of(&values, &owner, "general"),
                PermissionValue::from(ChannelPermission::GrantAllSafe)
            );
            assert!(
                value_of(&values, &member, "general")
                    .has_channel_permission(ChannelPermission::UploadFiles),
                "the control: a member is not narrowed"
            );
        });
    }

    /// Channel overrides that hide a channel from most members, or hand out
    /// more than a timeout allows: the two calculations hold the same value
    /// for every member, timed out or not, guest or not.
    ///
    /// The bulk copy used to leave a timed out member whatever the channel
    /// overrides gave (SendMessage included) and to keep the other bits of a
    /// member who cannot see the channel. Neither could move ViewChannel,
    /// which is all the bulk API reports, so who can see is compared as
    /// well. Nobody here is muted or deafened server-wide: that is the one
    /// thing the bulk copy still does not read.
    ///
    /// Fails if: the bulk copy does not apply the timeout after the channel
    /// overrides, or does not clear a value that lacks ViewChannel.
    #[tokio::test]
    async fn bulk_and_single_agree_under_hiding_and_lifting_overrides() {
        database_test!(|db| async move {
            let (owner, server, role) = new_server(&db, "View", false).await;

            let member = new_user(&db, "Member", None, false).await;
            let moderator = new_user(&db, "Moderator", None, false).await;
            let timed_out_moderator = new_user(&db, "TimedOutModerator", None, false).await;
            let guest = new_user(&db, "Guest", Some(&server), false).await;
            let guest_moderator = new_user(&db, "GuestModerator", Some(&server), false).await;
            let guest_timed_out_moderator =
                new_user(&db, "GuestTimedOutModerator", Some(&server), false).await;

            new_member(&db, &server, &member, vec![], false).await;
            new_member(&db, &server, &moderator, vec![role.id.clone()], false).await;
            new_member(&db, &server, &timed_out_moderator, vec![role.id.clone()], true).await;
            new_member(&db, &server, &guest, vec![], false).await;
            new_member(&db, &server, &guest_moderator, vec![role.id.clone()], false).await;
            new_member(
                &db,
                &server,
                &guest_timed_out_moderator,
                vec![role.id.clone()],
                true,
            )
            .await;

            // Hidden from everyone but the role.
            let hidden = text_channel(
                &server,
                "hidden",
                false,
                false,
                Some(OverrideField {
                    a: 0,
                    d: ChannelPermission::ViewChannel as i64,
                }),
                HashMap::from([(
                    role.id.clone(),
                    OverrideField {
                        a: ChannelPermission::ViewChannel as i64,
                        d: 0,
                    },
                )]),
            );
            // Gives everyone more than a timeout allows.
            let lifted = text_channel(
                &server,
                "lifted",
                false,
                false,
                Some(OverrideField {
                    a: (ChannelPermission::SendMessage + ChannelPermission::Masquerade) as i64,
                    d: 0,
                }),
                HashMap::new(),
            );

            for channel in [&hidden, &lifted] {
                db.insert_channel(channel).await.expect("`Channel`");
            }

            let users = vec![
                owner,
                member.clone(),
                moderator.clone(),
                timed_out_moderator.clone(),
                guest.clone(),
                guest_moderator.clone(),
                guest_timed_out_moderator.clone(),
            ];

            for (name, channel) in [("hidden", &hidden), ("lifted", &lifted)] {
                let values = bulk_values(&db, &server, channel, &users).await;
                let visibility = bulk_visibility(&db, &server, channel, &users).await;

                for user in &users {
                    let what = format!("{name} / {}", user.username);
                    let single = single_value(&db, user, channel).await;

                    assert_eq!(
                        value_of(&values, user, &what),
                        single,
                        "{what}: the two calculations disagree"
                    );

                    assert_eq!(
                        visibility.get(&user.id).copied(),
                        Some(single.has_channel_permission(ChannelPermission::ViewChannel)),
                        "{what}: who can see the channel"
                    );

                    if user.is_guest() {
                        assert_eq!(
                            value_of(&values, user, &what).into_raw() & !*GUEST_MASK,
                            0,
                            "{what}: a guest got past the mask"
                        );
                    }
                }
            }

            // Fixed points, so the comparison cannot pass on two calculations
            // that are wrong in the same way: a timeout leaves viewing and
            // reading only, and a member who cannot see holds nothing.
            let values = bulk_values(&db, &server, &lifted, &users).await;
            assert!(
                value_of(&values, &moderator, "lifted")
                    .has_channel_permission(ChannelPermission::Masquerade),
                "the control: the override gives everyone more"
            );
            for user in [&timed_out_moderator, &guest_timed_out_moderator] {
                assert_eq!(
                    value_of(&values, user, "lifted").into_raw(),
                    *ALLOW_IN_TIMEOUT,
                    "lifted / {}",
                    user.username
                );
            }

            let values = bulk_values(&db, &server, &hidden, &users).await;
            for user in [&member, &guest] {
                assert_eq!(
                    value_of(&values, user, "hidden").into_raw(),
                    0,
                    "hidden / {}",
                    user.username
                );
            }

            let visibility = bulk_visibility(&db, &server, &hidden, &users).await;
            for (user, sees) in [
                (&member, false),
                (&moderator, true),
                (&timed_out_moderator, true),
                (&guest, false),
                (&guest_moderator, true),
                (&guest_timed_out_moderator, true),
            ] {
                assert_eq!(
                    visibility.get(&user.id).copied(),
                    Some(sees),
                    "hidden / {}",
                    user.username
                );
            }
        });
    }

    /// Staff in a Protected server: the bulk calculation gives a staff member
    /// what its roles give, the same as an ordinary member with those roles,
    /// everything to a staff account that owns the server, and agrees with the
    /// single-user calculation. In an ordinary server a staff member holds
    /// everything. Controls: `user.privileged` in place of `staff_shortcut` in
    /// either of the two calculations of this file.
    #[tokio::test]
    async fn staff_have_no_shortcut_in_a_protected_server() {
        database_test!(|db| async move {
            let (_, ordinary, role) = new_server(&db, "Staff", false).await;
            let owner = new_user(&db, "StaffOwner2", None, true).await;
            let protected = Server {
                id: Ulid::new().to_string(),
                owner: owner.id.clone(),
                protected_mode: true,
                ..ordinary.clone()
            };

            let member = new_user(&db, "StaffPlain", None, false).await;
            let moderator = new_user(&db, "StaffMod", None, false).await;
            let staff = new_user(&db, "StaffStaff", None, true).await;
            let staff_moderator = new_user(&db, "StaffStaffMod", None, true).await;
            let users = [
                owner.clone(),
                member.clone(),
                moderator.clone(),
                staff.clone(),
                staff_moderator.clone(),
            ];

            for server in [&ordinary, &protected] {
                // Stored ahead of the Protected server's row: a stored
                // Protected server takes no text channel through this insert
                let channel = text_channel(server, "text", false, false, None, HashMap::new());
                db.insert_channel(&channel).await.expect("`Channel`");
                if server.protected_mode {
                    db.insert_server(server).await.expect("`Server`");
                }
                for user in &users {
                    let roles = if [&moderator.id, &staff_moderator.id].contains(&&user.id) {
                        vec![role.id.clone()]
                    } else {
                        vec![]
                    };
                    new_member(&db, server, user, roles, false).await;
                }

                let values = bulk_values(&db, server, &channel, &users).await;
                let everything = PermissionValue::from(ChannelPermission::GrantAllSafe);
                let of = |user: &User| value_of(&values, user, "staff");
                for user in &users {
                    assert_eq!(
                        of(user),
                        single_value(&db, user, &channel).await,
                        "{}: the two calculations disagree",
                        user.username
                    );
                }

                let shortcut = !server.protected_mode;
                assert_ne!(of(&member), everything);
                assert_ne!(of(&member), of(&moderator));
                assert_eq!(of(&owner), everything);
                assert_eq!(of(&staff), if shortcut { everything } else { of(&member) });
                assert_eq!(
                    of(&staff_moderator),
                    if shortcut { everything } else { of(&moderator) }
                );

                // The server-wide half by itself, which the channel
                // calculation only reaches for an ordinary account
                let row = db
                    .fetch_member(&server.id, &staff.id)
                    .await
                    .expect("`Member`");
                assert_eq!(
                    calculate_server_permissions(server, &staff, &row) == everything,
                    shortcut
                );
            }
        });
    }
}
