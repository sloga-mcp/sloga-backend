use std::borrow::Cow;

use revolt_permissions::{
    calculate_user_permissions, ChannelType, Override, PermissionQuery, PermissionValue,
    RelationshipStatus, DEFAULT_PERMISSION_DIRECT_MESSAGE,
};

use crate::{Channel, Database, Member, Server, User};

use super::{noemail_guard::is_welcome_server, protected_access::staff_shortcut};

/// Permissions calculator
#[derive(Clone)]
pub struct DatabasePermissionQuery<'a> {
    #[allow(dead_code)]
    database: &'a Database,

    perspective: &'a User,
    user: Option<Cow<'a, User>>,
    channel: Option<Cow<'a, Channel>>,
    server: Option<Cow<'a, Server>>,
    member: Option<Cow<'a, Member>>,

    // flag_known_relationship: Option<&'a RelationshipStatus>,
    cached_user_permission: Option<PermissionValue>,
    cached_mutual_connection: Option<bool>,
    cached_permission: Option<u64>,

    /// Whether the question is about a thread. A thread is answered through
    /// its parent channel, so once the parent has been selected this is the
    /// only record that the channel is one guests are kept out of.
    asked_about_thread: bool,
}

#[async_trait]
impl PermissionQuery for DatabasePermissionQuery<'_> {
    // * For calculating user permission

    /// Is our perspective user privileged here?
    ///
    /// A staff account is, except in a Protected server ([`staff_shortcut`]).
    /// For a server channel that is decided on the channel's own server, which
    /// this selects first; a server that cannot be read counts as Protected.
    /// Without a channel it is decided on the selected server, if there is
    /// one. A direct message, a group and saved notes have no server.
    async fn are_we_privileged(&mut self) -> bool {
        // Nothing is read for anyone but staff
        if !self.perspective.privileged {
            return false;
        }

        #[allow(deprecated)]
        let server_id = match self.channel.as_deref() {
            Some(
                Channel::TextChannel { server, .. }
                | Channel::Thread { server, .. }
                | Channel::Forum { server, .. },
            ) => server.clone(),
            Some(
                Channel::DirectMessage { .. }
                | Channel::Group { .. }
                | Channel::SavedMessages { .. },
            ) => return true,
            None => {
                return match self.server.as_deref() {
                    Some(server) => staff_shortcut(self.perspective, server),
                    None => true,
                }
            }
        };

        // A server selected before is kept when this one cannot be read, so
        // the answer is only taken from a server with the channel's own id
        self.set_server_from_channel().await;
        match self.server.as_deref() {
            Some(server) => server.id == server_id && staff_shortcut(self.perspective, server),
            None => false,
        }
    }

    /// Is our perspective user a bot?
    async fn are_we_a_bot(&mut self) -> bool {
        self.perspective.bot.is_some()
    }

    /// Is our perspective user a guest?
    async fn are_we_a_guest(&mut self) -> bool {
        self.perspective.is_guest()
    }

    /// Is our perspective user and the currently selected user the same?
    async fn are_the_users_same(&mut self) -> bool {
        if let Some(other_user) = &self.user {
            self.perspective.id == other_user.id
        } else {
            false
        }
    }

    /// Get the relationship with have with the currently selected user
    async fn user_relationship(&mut self) -> RelationshipStatus {
        if let Some(other_user) = &self.user {
            if self.perspective.id == other_user.id {
                return RelationshipStatus::User;
            } else if let Some(bot) = &other_user.bot {
                // For the purposes of permissions checks,
                // assume owner is the same as bot
                if self.perspective.id == bot.owner {
                    return RelationshipStatus::User;
                }
            }

            if let Some(relations) = &self.perspective.relations {
                for entry in relations {
                    if entry.id == other_user.id {
                        return match entry.status {
                            crate::RelationshipStatus::None => RelationshipStatus::None,
                            crate::RelationshipStatus::User => RelationshipStatus::User,
                            crate::RelationshipStatus::Friend => RelationshipStatus::Friend,
                            crate::RelationshipStatus::Outgoing => RelationshipStatus::Outgoing,
                            crate::RelationshipStatus::Incoming => RelationshipStatus::Incoming,
                            crate::RelationshipStatus::Blocked => RelationshipStatus::Blocked,
                            crate::RelationshipStatus::BlockedOther => {
                                RelationshipStatus::BlockedOther
                            }
                        };
                    }
                }
            }
        }

        RelationshipStatus::None
    }

    /// Whether the currently selected user is a bot
    async fn user_is_bot(&mut self) -> bool {
        if let Some(other_user) = &self.user {
            other_user.bot.is_some()
        } else {
            false
        }
    }

    /// Whether the currently selected user is a guest
    async fn is_target_a_guest(&mut self) -> bool {
        if let Some(other_user) = &self.user {
            other_user.is_guest()
        } else {
            false
        }
    }

    /// Do we have a mutual connection with the currently selected user?
    async fn have_mutual_connection(&mut self) -> bool {
        if let Some(value) = self.cached_mutual_connection {
            value
        } else if let Some(user) = &self.user {
            let value = self
                .perspective
                .has_mutual_connection(self.database, &user.id)
                .await
                .unwrap_or_default();

            self.cached_mutual_connection = Some(value);
            value
        } else {
            false
        }
    }

    // * For calculating server permission

    /// Is our perspective user the server's owner?
    async fn are_we_server_owner(&mut self) -> bool {
        if let Some(server) = &self.server {
            server.owner == self.perspective.id
        } else {
            false
        }
    }

    /// Is our perspective user a member of the server?
    async fn are_we_a_member(&mut self) -> bool {
        if let Some(server) = &self.server {
            if self.member.is_some() {
                true
            } else if let Ok(member) = self
                .database
                .fetch_member(&server.id, &self.perspective.id)
                .await
            {
                self.member = Some(Cow::Owned(member));
                true
            } else {
                false
            }
        } else {
            false
        }
    }

    /// Get default server permission
    async fn get_default_server_permissions(&mut self) -> u64 {
        if let Some(server) = &self.server {
            server.default_permissions as u64
        } else {
            0
        }
    }

    /// Get the ordered role overrides (from lowest to highest) for this member in this server
    async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
        if let Some(server) = &self.server {
            let member_roles = self
                .member
                .as_ref()
                .map(|member| member.roles.clone())
                .unwrap_or_default();

            let mut roles = server
                .roles
                .iter()
                .filter(|(id, _)| member_roles.contains(id))
                .map(|(_, role)| {
                    let v: Override = role.permissions.into();
                    (role.rank, v)
                })
                .collect::<Vec<(i64, Override)>>();

            roles.sort_by(|a, b| b.0.cmp(&a.0));
            roles.into_iter().map(|(_, v)| v).collect()
        } else {
            vec![]
        }
    }

    /// Is our perspective user timed out on this server?
    async fn are_we_timed_out(&mut self) -> bool {
        if let Some(member) = &self.member {
            member.in_timeout()
        } else {
            false
        }
    }

    async fn do_we_have_publish_overwrites(&mut self) -> bool {
        if let Some(member) = &self.member {
            member.can_publish
        } else {
            true
        }
    }

    async fn do_we_have_receive_overwrites(&mut self) -> bool {
        if let Some(member) = &self.member {
            member.can_receive
        } else {
            true
        }
    }

    // * For calculating channel permission

    /// Get the type of the channel
    #[allow(deprecated)]
    async fn get_channel_type(&mut self) -> ChannelType {
        if let Some(channel) = &self.channel {
            match channel {
                Cow::Borrowed(Channel::DirectMessage { .. })
                | Cow::Owned(Channel::DirectMessage { .. }) => ChannelType::DirectMessage,
                Cow::Borrowed(Channel::Group { .. }) | Cow::Owned(Channel::Group { .. }) => {
                    ChannelType::Group
                }
                Cow::Borrowed(Channel::SavedMessages { .. })
                | Cow::Owned(Channel::SavedMessages { .. }) => ChannelType::SavedMessages,
                Cow::Borrowed(Channel::TextChannel { .. })
                | Cow::Owned(Channel::TextChannel { .. }) => ChannelType::ServerChannel,
                // Defensive fallback only: callers MUST resolve the parent via
                // `Channel::permission_target` BEFORE constructing this query
                // so the parent's overrides apply. A raw Thread here still
                // resolves as a server channel (with no channel overrides).
                Cow::Borrowed(Channel::Thread { .. }) | Cow::Owned(Channel::Thread { .. }) => {
                    ChannelType::ServerChannel
                }
                Cow::Borrowed(Channel::Forum { .. }) | Cow::Owned(Channel::Forum { .. }) => {
                    ChannelType::ServerChannel
                }
            }
        } else {
            ChannelType::Unknown
        }
    }

    /// Get the default channel permissions
    /// Group channel defaults should be mapped to an allow-only override
    async fn get_default_channel_permissions(&mut self) -> Override {
        if let Some(channel) = &self.channel {
            match channel {
                Cow::Borrowed(Channel::Group { permissions, .. })
                | Cow::Owned(Channel::Group { permissions, .. }) => Override {
                    allow: permissions.unwrap_or(*DEFAULT_PERMISSION_DIRECT_MESSAGE as i64) as u64,
                    deny: 0,
                },
                Cow::Borrowed(Channel::TextChannel {
                    default_permissions,
                    ..
                })
                | Cow::Owned(Channel::TextChannel {
                    default_permissions,
                    ..
                })
                | Cow::Borrowed(Channel::Forum {
                    default_permissions,
                    ..
                })
                | Cow::Owned(Channel::Forum {
                    default_permissions,
                    ..
                }) => default_permissions.unwrap_or_default().into(),
                _ => Default::default(),
            }
        } else {
            Default::default()
        }
    }

    /// Get the ordered role overrides (from lowest to highest) for this member in this channel
    async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
        if let Some(channel) = &self.channel {
            match channel {
                Cow::Borrowed(Channel::TextChannel {
                    role_permissions, ..
                })
                | Cow::Owned(Channel::TextChannel {
                    role_permissions, ..
                })
                | Cow::Borrowed(Channel::Forum {
                    role_permissions, ..
                })
                | Cow::Owned(Channel::Forum {
                    role_permissions, ..
                }) => {
                    if let Some(server) = &self.server {
                        let member_roles = self
                            .member
                            .as_ref()
                            .map(|member| member.roles.clone())
                            .unwrap_or_default();

                        let mut roles = role_permissions
                            .iter()
                            .filter(|(id, _)| member_roles.contains(id))
                            .filter_map(|(id, permission)| {
                                server.roles.get(id).map(|role| {
                                    let v: Override = (*permission).into();
                                    (role.rank, v)
                                })
                            })
                            .collect::<Vec<(i64, Override)>>();

                        roles.sort_by(|a, b| b.0.cmp(&a.0));
                        roles.into_iter().map(|(_, v)| v).collect()
                    } else {
                        vec![]
                    }
                }
                _ => vec![],
            }
        } else {
            vec![]
        }
    }

    /// Do we own this group or saved messages channel if it is one of those?
    async fn do_we_own_the_channel(&mut self) -> bool {
        if let Some(channel) = &self.channel {
            match channel {
                Cow::Borrowed(Channel::Group { owner, .. })
                | Cow::Owned(Channel::Group { owner, .. }) => owner == &self.perspective.id,
                Cow::Borrowed(Channel::SavedMessages { user, .. })
                | Cow::Owned(Channel::SavedMessages { user, .. }) => user == &self.perspective.id,
                _ => false,
            }
        } else {
            false
        }
    }

    /// Are we a recipient of this channel?
    async fn are_we_part_of_the_channel(&mut self) -> bool {
        if let Some(
            Cow::Borrowed(Channel::DirectMessage { recipients, .. })
            | Cow::Owned(Channel::DirectMessage { recipients, .. })
            | Cow::Borrowed(Channel::Group { recipients, .. })
            | Cow::Owned(Channel::Group { recipients, .. }),
        ) = &self.channel
        {
            recipients.contains(&self.perspective.id)
        } else {
            false
        }
    }

    /// Is the current channel one a guest gets nothing in?
    ///
    /// Open to guests: a server text or voice channel that is not marked
    /// mature, is not protected, and whose server is not marked mature.
    /// Everything else is closed: threads and forum posts (whatever their
    /// parent is), forum channels, mature channels, protected channels,
    /// every channel of a mature server, every channel that is not a server
    /// channel, and any channel kind added later. Also closed when no
    /// channel is selected or its server cannot be loaded.
    ///
    /// A channel of a server that does not take guests (`allow_guests` off)
    /// is closed too, whatever kind it is.
    ///
    /// This sees the channel the query was built with. A caller that swaps
    /// a thread for its parent first (`Channel::permission_target`) is asking
    /// about the parent, unless it says which channel it meant with
    /// [`DatabasePermissionQuery::asked_about`]; a thread that was selected
    /// or named that way stays closed after the parent is selected.
    #[allow(deprecated)]
    async fn is_channel_closed_to_guests(&mut self) -> bool {
        if self.asked_about_thread {
            return true;
        }

        let server_id = match self.channel.as_deref() {
            Some(Channel::TextChannel {
                server,
                nsfw: false,
                protected: false,
                ..
            }) => server.clone(),
            _ => return true,
        };

        // The server's own mature flag closes every channel in it, and so
        // does a server that does not take guests. Load the server here if
        // nothing has yet, so the answer does not depend on what was called
        // before.
        self.set_server_from_channel().await;

        match &self.server {
            Some(server) if server.id == server_id => server.nsfw || !server.allow_guests,
            _ => true,
        }
    }

    /// Is the selected server one a guest gets nothing in?
    ///
    /// Closed when its owner has not turned "Allow guests" on, when it is
    /// marked mature, when it is the Welcome server, and when no server is
    /// selected. Reads only the server already held by the query, and the
    /// config for the Welcome server's id.
    async fn is_server_closed_to_guests(&mut self) -> bool {
        let config = revolt_config::config().await;

        match &self.server {
            Some(server) => {
                server_closed_to_guests(server, config.features.welcome_server.as_deref())
            }
            None => true,
        }
    }

    /// Set the current user as the recipient of this channel
    /// (this will only ever be called for DirectMessage channels, use unimplemented!() for other code paths)
    async fn set_recipient_as_user(&mut self) {
        if let Some(channel) = &self.channel {
            match channel {
                Cow::Borrowed(Channel::DirectMessage { recipients, .. })
                | Cow::Owned(Channel::DirectMessage { recipients, .. }) => {
                    let recipient_id = recipients
                        .iter()
                        .find(|recipient| recipient != &&self.perspective.id)
                        .expect("Missing recipient for DM");

                    if let Ok(user) = self.database.fetch_user(recipient_id).await {
                        self.user.replace(Cow::Owned(user));
                    }
                }
                _ => unimplemented!(),
            }
        }
    }

    /// Set the current server as the server owning this channel
    /// (this will only ever be called for server channels, use unimplemented!() for other code paths)
    async fn set_server_from_channel(&mut self) {
        if let Some(channel) = &self.channel {
            #[allow(deprecated)]
            match channel {
                Cow::Borrowed(Channel::TextChannel { server, .. })
                | Cow::Owned(Channel::TextChannel { server, .. })
                | Cow::Borrowed(Channel::Thread { server, .. })
                | Cow::Owned(Channel::Thread { server, .. })
                | Cow::Borrowed(Channel::Forum { server, .. })
                | Cow::Owned(Channel::Forum { server, .. }) => {
                    if let Some(known_server) =
                        // I'm not sure why I can't just pattern match both at once here?
                        // It throws some weird error and the provided fix doesn't work :/
                        if let Some(Cow::Borrowed(known_server)) = self.server {
                                Some(known_server)
                            } else if let Some(Cow::Owned(ref known_server)) = self.server {
                                Some(known_server)
                            } else {
                                None
                            }
                    {
                        if server == &known_server.id {
                            // Already cached, return early.
                            return;
                        }
                    }

                    if let Ok(server) = self.database.fetch_server(server).await {
                        self.server.replace(Cow::Owned(server));
                    }
                }
                _ => unimplemented!(),
            }
        }
    }
}

impl<'a> DatabasePermissionQuery<'a> {
    /// Create a new permission calculator
    pub fn new(database: &'a Database, perspective: &'a User) -> DatabasePermissionQuery<'a> {
        DatabasePermissionQuery {
            database,
            perspective,
            user: None,
            channel: None,
            server: None,
            member: None,

            cached_mutual_connection: None,
            cached_user_permission: None,
            cached_permission: None,

            asked_about_thread: false,
        }
    }

    /// Calculate the user permission value
    pub async fn calc_user(mut self) -> DatabasePermissionQuery<'a> {
        if self.cached_user_permission.is_some() {
            return self;
        }

        if self.user.is_none() {
            panic!("Expected `PermissionCalculator.user to exist.");
        }

        DatabasePermissionQuery {
            cached_user_permission: Some(calculate_user_permissions(&mut self).await),
            ..self
        }
    }

    /// Calculate the permission value
    pub async fn calc(self) -> DatabasePermissionQuery<'a> {
        if self.cached_permission.is_some() {
            return self;
        }

        self
    }

    /// Use user
    pub fn user(self, user: &'a User) -> DatabasePermissionQuery<'a> {
        DatabasePermissionQuery {
            user: Some(Cow::Borrowed(user)),
            ..self
        }
    }

    /// Use channel
    ///
    /// Selecting a thread is remembered: guests are kept out of threads, and
    /// selecting the thread's parent afterwards does not undo that.
    pub fn channel(self, channel: &'a Channel) -> DatabasePermissionQuery<'a> {
        let is_thread = matches!(channel, Channel::Thread { .. });

        DatabasePermissionQuery {
            channel: Some(Cow::Borrowed(channel)),
            asked_about_thread: self.asked_about_thread || is_thread,
            ..self
        }
    }

    /// Record the channel the question is really about, for a caller that
    /// swapped a thread for its parent itself (`Channel::permission_target`)
    /// and passed the parent to [`Self::channel`]. Guests are kept out of
    /// threads and forum posts, and the parent alone does not say that one
    /// was meant. Passing anything other than a thread changes nothing.
    ///
    /// The bulk query has the same method
    /// (`BulkDatabasePermissionQuery::asked_about`); the two must agree.
    pub fn asked_about(self, channel: &Channel) -> DatabasePermissionQuery<'a> {
        let is_thread = matches!(channel, Channel::Thread { .. });

        DatabasePermissionQuery {
            asked_about_thread: self.asked_about_thread || is_thread,
            ..self
        }
    }

    /// Use server
    pub fn server(self, server: &'a Server) -> DatabasePermissionQuery<'a> {
        DatabasePermissionQuery {
            server: Some(Cow::Borrowed(server)),
            ..self
        }
    }

    /// Use member
    pub fn member(self, member: &'a Member) -> DatabasePermissionQuery<'a> {
        DatabasePermissionQuery {
            member: Some(Cow::Borrowed(member)),
            ..self
        }
    }

    /// Access the underlying user
    pub fn user_ref(&self) -> &Option<Cow<User>> {
        &self.user
    }

    /// Access the underlying server
    pub fn channel_ref(&self) -> &Option<Cow<Channel>> {
        &self.channel
    }

    /// Access the underlying server
    pub fn server_ref(&self) -> &Option<Cow<Server>> {
        &self.server
    }

    /// Access the underlying member
    pub fn member_ref(&self) -> &Option<Cow<Member>> {
        &self.member
    }

    /// Get the known member's current ranking
    pub fn get_member_rank(&self) -> Option<i64> {
        self.member
            .as_ref()
            .map(|member| member.get_ranking(self.server.as_ref().unwrap()))
    }
}

/// Short-hand for creating a permission calculator
pub fn perms<'a>(database: &'a Database, perspective: &'a User) -> DatabasePermissionQuery<'a> {
    DatabasePermissionQuery::new(database, perspective)
}

/// Whether `server` is one a guest gets nothing in: its owner has not turned
/// "Allow guests" on, it is marked mature, or it is the Welcome server
/// (`welcome` is the configured id, if there is one)
fn server_closed_to_guests(server: &Server, welcome: Option<&str>) -> bool {
    !server.allow_guests || server.nsfw || is_welcome_server(&server.id, welcome)
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use revolt_permissions::{
        calculate_channel_permissions, calculate_server_permissions, calculate_user_permissions,
        ChannelPermission, PermissionQuery, UserPermission, GUEST_MASK,
    };

    use super::{server_closed_to_guests, DatabasePermissionQuery};
    use crate::{
        util::test_fixtures::{load_fixture, FetchFixture},
        Channel, Database, Member, MemberCompositeKey, PartialServer, Relationship,
        RelationshipStatus, Server, User,
    };

    /// 0 owner, 1 member, 2 guest (stored with the guest marker), 3 a user in
    /// no server. 10 server A, 20 server B (marked mature), both taking
    /// guests; 40 server C, which does not. Users 0, 1 and 2 are members of
    /// A and B, users 0 and 2 of C; the fixture loader writes the member rows
    /// directly, so the guest's other memberships are not refused here.
    /// A: 11 text, 12 mature text, 13 protected text, 14 forum, 15 thread
    /// under 11, 16 post under 14. B: 21 text. C: 41 text. 17 text whose
    /// server does not exist. 30 group owned by 0 with 1 and 2 in it, 31
    /// group owned by the guest, 32 saved messages of the guest.
    const FIXTURE: &str = r#"[
      { "_object_type": "User", "_id": "__ID:0__", "username": "Owner",
        "last_acknowledged_policy_change": "2025-06-07T04:04:48+0000", "discriminator": "0001" },
      { "_object_type": "User", "_id": "__ID:1__", "username": "Member",
        "last_acknowledged_policy_change": "2025-06-07T04:04:48+0000", "discriminator": "0001" },
      { "_object_type": "User", "_id": "__ID:2__", "username": "Guest",
        "last_acknowledged_policy_change": "2025-06-07T04:04:48+0000", "discriminator": "0001",
        "guest": { "expires_at": "2100-01-01T00:00:00+0000", "server": "__ID:10__" } },
      { "_object_type": "User", "_id": "__ID:3__", "username": "Friend",
        "last_acknowledged_policy_change": "2025-06-07T04:04:48+0000", "discriminator": "0001" },
      { "_object_type": "Server", "_id": "__ID:10__", "owner": "__ID:0__", "name": "A",
        "channels": ["__ID:11__", "__ID:12__", "__ID:13__", "__ID:14__"],
        "default_permissions": 4000322560, "allow_guests": true },
      { "_object_type": "Server", "_id": "__ID:20__", "owner": "__ID:0__", "name": "B",
        "channels": ["__ID:21__"], "nsfw": true, "default_permissions": 4000322560,
        "allow_guests": true },
      { "_object_type": "Server", "_id": "__ID:40__", "owner": "__ID:0__", "name": "C",
        "channels": ["__ID:41__"], "default_permissions": 4000322560 },
      { "_object_type": "Channel", "_id": "__ID:11__", "channel_type": "TextChannel",
        "server": "__ID:10__", "name": "text" },
      { "_object_type": "Channel", "_id": "__ID:12__", "channel_type": "TextChannel",
        "server": "__ID:10__", "name": "mature", "nsfw": true },
      { "_object_type": "Channel", "_id": "__ID:13__", "channel_type": "TextChannel",
        "server": "__ID:10__", "name": "protected", "protected": true },
      { "_object_type": "Channel", "_id": "__ID:14__", "channel_type": "Forum",
        "server": "__ID:10__", "name": "forum" },
      { "_object_type": "Channel", "_id": "__ID:15__", "channel_type": "Thread",
        "server": "__ID:10__", "parent_channel": "__ID:11__", "name": "thread",
        "creator": "__ID:0__" },
      { "_object_type": "Channel", "_id": "__ID:16__", "channel_type": "Thread",
        "server": "__ID:10__", "parent_channel": "__ID:14__", "name": "post",
        "creator": "__ID:0__" },
      { "_object_type": "Channel", "_id": "__ID:17__", "channel_type": "TextChannel",
        "server": "__ID:99__", "name": "no server" },
      { "_object_type": "Channel", "_id": "__ID:21__", "channel_type": "TextChannel",
        "server": "__ID:20__", "name": "text in a mature server" },
      { "_object_type": "Channel", "_id": "__ID:41__", "channel_type": "TextChannel",
        "server": "__ID:40__", "name": "text in a server without guests" },
      { "_object_type": "Channel", "_id": "__ID:30__", "channel_type": "Group",
        "name": "group", "owner": "__ID:0__",
        "recipients": ["__ID:0__", "__ID:1__", "__ID:2__"] },
      { "_object_type": "Channel", "_id": "__ID:31__", "channel_type": "Group",
        "name": "guest's group", "owner": "__ID:2__",
        "recipients": ["__ID:2__", "__ID:1__"] },
      { "_object_type": "Channel", "_id": "__ID:32__", "channel_type": "SavedMessages",
        "user": "__ID:2__" },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:0__", "server": "__ID:10__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:1__", "server": "__ID:10__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:2__", "server": "__ID:10__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:0__", "server": "__ID:20__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:1__", "server": "__ID:20__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:2__", "server": "__ID:20__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:0__", "server": "__ID:40__" },
        "joined_at": 1698318340195 },
      { "_object_type": "ServerMember", "_id": { "user": "__ID:2__", "server": "__ID:40__" },
        "joined_at": 1698318340195 }
    ]"#;

    async fn channel_value(db: &Database, user: &User, channel: &Channel) -> u64 {
        let mut query = DatabasePermissionQuery::new(db, user).channel(channel);
        calculate_channel_permissions(&mut query).await.into_raw()
    }

    fn can(value: u64, permission: ChannelPermission) -> bool {
        (value & permission as u64) == permission as u64
    }

    /// The same account with the guest marker taken off: same id, so the
    /// same member rows and the same seats in the groups.
    fn without_guest(user: &User) -> User {
        User {
            guest: None,
            ..user.clone()
        }
    }

    fn direct_message(a: &User, b: &User) -> Channel {
        Channel::DirectMessage {
            id: "01JA0000000000000000000GDM".to_string(),
            active: true,
            recipients: vec![a.id.clone(), b.id.clone()],
            last_message_id: None,
        }
    }

    fn befriended(user: &User, friend: &User) -> User {
        User {
            relations: Some(vec![Relationship {
                id: friend.id.clone(),
                status: RelationshipStatus::Friend,
                note: None,
            }]),
            ..user.clone()
        }
    }

    /// Fails if: a guest holds anything outside the guest mask in an
    /// ordinary text channel or in the server, the mask stops being the last
    /// step, or an ordinary member is narrowed by it.
    #[tokio::test]
    async fn guest_is_masked_in_an_ordinary_text_channel() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            assert!(guest.is_guest(), "the stored guest lost its marker");
            let ordinary = without_guest(&guest);
            let text = ids.channel(&db, 11).await;

            let as_member = channel_value(&db, &ordinary, &text).await;
            assert!(
                can(as_member, ChannelPermission::UploadFiles),
                "the control: an ordinary member holds something outside the mask"
            );

            let as_guest = channel_value(&db, &guest, &text).await;
            assert_eq!(as_guest & !*GUEST_MASK, 0, "guest got past the mask");
            assert_eq!(as_guest, as_member & *GUEST_MASK);
            assert!(can(as_guest, ChannelPermission::ViewChannel));
            assert!(can(as_guest, ChannelPermission::SendMessage));

            let server = ids.server(&db, 10).await;
            let mut query = DatabasePermissionQuery::new(&db, &ordinary).server(&server);
            let as_member = calculate_server_permissions(&mut query).await.into_raw();
            assert!(can(as_member, ChannelPermission::UploadFiles));

            let mut query = DatabasePermissionQuery::new(&db, &guest).server(&server);
            let as_guest = calculate_server_permissions(&mut query).await.into_raw();
            assert_eq!(as_guest, as_member & *GUEST_MASK);
        });
    }

    /// Fails if: the owner grant or the staff grant is returned to a guest
    /// before the mask is applied. No real guest owns a server or is staff;
    /// this pins that the mask does not depend on that staying true.
    #[tokio::test]
    async fn guest_mask_is_not_skipped_by_the_owner_or_staff_grant() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let owner = ids.user(&db, 0).await;
            let server = ids.server(&db, 10).await;
            let text = ids.channel(&db, 11).await;
            let mature = ids.channel(&db, 12).await;

            let guest_owner = User {
                guest: guest.guest.clone(),
                ..owner.clone()
            };
            let staff = User {
                privileged: true,
                ..without_guest(&guest)
            };
            let guest_staff = User {
                privileged: true,
                ..guest.clone()
            };

            for (name, plain, marked) in [
                ("owner", &owner, &guest_owner),
                ("staff", &staff, &guest_staff),
            ] {
                assert!(
                    can(
                        channel_value(&db, plain, &text).await,
                        ChannelPermission::ManageChannel
                    ),
                    "the control: {name} holds the full grant"
                );

                for channel in [&text, &mature] {
                    let value = channel_value(&db, marked, channel).await;
                    assert_eq!(value & !*GUEST_MASK, 0, "{name} guest got past the mask");
                }

                let mut query = DatabasePermissionQuery::new(&db, marked).server(&server);
                let value = calculate_server_permissions(&mut query).await.into_raw();
                assert_eq!(
                    value & !*GUEST_MASK,
                    0,
                    "{name} guest got past the mask on the server"
                );
            }
        });
    }

    /// Fails if: a guest holds anything at all in a thread, a forum post, a
    /// forum channel, a mature channel, a protected channel, a channel of a
    /// mature server or a channel of a server that does not take guests, or
    /// an ordinary member loses the channel.
    #[tokio::test]
    async fn guest_gets_nothing_in_a_closed_channel() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let ordinary = without_guest(&guest);

            let post = ids.channel(&db, 16).await;
            let post_target = post.permission_target(&db).await.unwrap().into_owned();
            assert!(
                matches!(post_target, Channel::Forum { .. }),
                "a forum post resolves to its forum"
            );

            let closed = [
                ("mature channel", ids.channel(&db, 12).await),
                ("protected channel", ids.channel(&db, 13).await),
                ("forum channel", ids.channel(&db, 14).await),
                ("thread", ids.channel(&db, 15).await),
                ("forum post", post),
                ("forum post through its permission target", post_target),
                ("channel of a mature server", ids.channel(&db, 21).await),
                (
                    "channel of a server that does not take guests",
                    ids.channel(&db, 41).await,
                ),
            ];

            for (name, channel) in &closed {
                assert!(
                    can(
                        channel_value(&db, &ordinary, channel).await,
                        ChannelPermission::ViewChannel
                    ),
                    "the control: an ordinary member sees the {name}"
                );
                assert_eq!(
                    channel_value(&db, &guest, channel).await,
                    0,
                    "guest holds something in the {name}"
                );
            }
        });
    }

    /// Fails if: a guest holds anything in a server whose owner has not
    /// turned "Allow guests" on (in a channel of it or on the server itself;
    /// as a member, marked as its owner or marked as staff), an ordinary
    /// member loses anything there, or the answer does not follow the
    /// server's setting once it is turned on.
    #[tokio::test]
    async fn guest_gets_nothing_in_a_server_that_does_not_take_guests() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let ordinary = without_guest(&guest);
            let owner = ids.user(&db, 0).await;
            let server = ids.server(&db, 40).await;
            assert!(!server.allow_guests, "fixture: server C does not take guests");
            let text = ids.channel(&db, 41).await;

            let guest_owner = User {
                guest: guest.guest.clone(),
                ..owner.clone()
            };
            let guest_staff = User {
                privileged: true,
                ..guest.clone()
            };

            let as_member = channel_value(&db, &ordinary, &text).await;
            assert!(
                can(as_member, ChannelPermission::SendMessage),
                "the control: an ordinary member writes in the channel"
            );
            let mut query = DatabasePermissionQuery::new(&db, &ordinary).server(&server);
            let server_as_member = calculate_server_permissions(&mut query).await.into_raw();
            assert!(can(server_as_member, ChannelPermission::UploadFiles));

            for (name, user) in [
                ("guest", &guest),
                ("guest marked owner", &guest_owner),
                ("guest marked staff", &guest_staff),
            ] {
                assert_eq!(
                    channel_value(&db, user, &text).await,
                    0,
                    "{name} holds something in the channel"
                );

                let mut query = DatabasePermissionQuery::new(&db, user).server(&server);
                assert!(query.is_server_closed_to_guests().await, "{name}");
                assert_eq!(
                    calculate_server_permissions(&mut query).await.into_raw(),
                    0,
                    "{name} holds something on the server"
                );
            }

            // No server selected reads as closed.
            let mut query = DatabasePermissionQuery::new(&db, &guest);
            assert!(query.is_server_closed_to_guests().await);
            assert_eq!(calculate_server_permissions(&mut query).await.into_raw(), 0);

            // The owner turns guests on: the same guest is now an ordinary
            // guest there, so it was the setting that kept it out.
            db.update_server(
                &server.id,
                &PartialServer {
                    allow_guests: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();
            let server = ids.server(&db, 40).await;
            assert!(server.allow_guests);

            assert_eq!(channel_value(&db, &guest, &text).await, as_member & *GUEST_MASK);
            let mut query = DatabasePermissionQuery::new(&db, &guest).server(&server);
            assert!(!query.is_server_closed_to_guests().await);
            assert_eq!(
                calculate_server_permissions(&mut query).await.into_raw(),
                server_as_member & *GUEST_MASK
            );
        });
    }

    /// Fails if: a mature server, or the Welcome server, reads as open to
    /// guests although it takes them, a guest holds anything on a mature
    /// server, an ordinary member loses anything there, or a server that is
    /// neither reads as closed.
    #[tokio::test]
    async fn a_mature_server_and_the_welcome_server_are_closed_to_guests() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let ordinary = without_guest(&guest);
            let open = ids.server(&db, 10).await;
            let mature = ids.server(&db, 20).await;
            assert!(
                open.allow_guests && !open.nsfw,
                "fixture: server A takes guests and is not mature"
            );
            assert!(
                mature.allow_guests && mature.nsfw,
                "fixture: server B takes guests and is mature"
            );

            let mut query = DatabasePermissionQuery::new(&db, &guest).server(&open);
            assert!(
                !query.is_server_closed_to_guests().await,
                "the control: a server that takes guests is open to them"
            );

            let mut query = DatabasePermissionQuery::new(&db, &guest).server(&mature);
            assert!(
                query.is_server_closed_to_guests().await,
                "a mature server reads as open to guests"
            );
            assert_eq!(
                calculate_server_permissions(&mut query).await.into_raw(),
                0,
                "a guest holds something on a mature server"
            );

            let mut query = DatabasePermissionQuery::new(&db, &ordinary).server(&mature);
            assert!(
                can(
                    calculate_server_permissions(&mut query).await.into_raw(),
                    ChannelPermission::UploadFiles
                ),
                "the control: an ordinary member keeps the mature server"
            );

            // The Welcome server is closed whatever its own settings say.
            // The rule is asked directly: the test config names none.
            assert!(!server_closed_to_guests(&open, None));
            assert!(!server_closed_to_guests(&open, Some("")));
            assert!(!server_closed_to_guests(&open, Some(mature.id.as_str())));
            assert!(
                server_closed_to_guests(&open, Some(open.id.as_str())),
                "the Welcome server reads as open to guests"
            );
            assert!(server_closed_to_guests(&mature, None));
            assert!(server_closed_to_guests(&mature, Some(open.id.as_str())));
        });
    }

    /// Fails if: a guest holds anything in a thread when the query was built
    /// on the thread's parent and told which channel was meant, or anyone
    /// else is then answered differently from the parent.
    #[tokio::test]
    async fn guest_gets_nothing_in_a_thread_asked_through_its_parent() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let ordinary = without_guest(&guest);
            let thread = ids.channel(&db, 15).await;
            let parent = thread.permission_target(&db).await.unwrap().into_owned();
            assert!(
                matches!(parent, Channel::TextChannel { .. }),
                "a thread resolves to its text channel"
            );

            // The control: the parent alone answers for the parent, which
            // is open to the guest.
            assert!(can(
                channel_value(&db, &guest, &parent).await,
                ChannelPermission::SendMessage
            ));

            let mut query = DatabasePermissionQuery::new(&db, &guest)
                .channel(&parent)
                .asked_about(&thread);
            assert_eq!(
                calculate_channel_permissions(&mut query).await.into_raw(),
                0,
                "guest holds something in a thread asked through its parent"
            );

            // Selecting the thread first and its parent after is the same.
            let mut query = DatabasePermissionQuery::new(&db, &guest)
                .channel(&thread)
                .channel(&parent);
            assert_eq!(calculate_channel_permissions(&mut query).await.into_raw(), 0);

            // Everyone else is answered by the parent, as before.
            let through_parent = channel_value(&db, &ordinary, &parent).await;
            assert!(can(through_parent, ChannelPermission::UploadFiles));
            let mut query = DatabasePermissionQuery::new(&db, &ordinary)
                .channel(&parent)
                .asked_about(&thread);
            assert_eq!(
                calculate_channel_permissions(&mut query).await.into_raw(),
                through_parent
            );
        });
    }

    /// Fails if: a guest holds anything in a group (as a member or as its
    /// owner), in saved messages or in a direct message, or an ordinary
    /// account loses any of them.
    #[tokio::test]
    async fn guest_gets_nothing_outside_a_server() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let ordinary = without_guest(&guest);
            let member = ids.user(&db, 1).await;

            let group = ids.channel(&db, 30).await;
            let own_group = ids.channel(&db, 31).await;
            let saved = ids.channel(&db, 32).await;
            let dm = direct_message(&guest, &member);

            assert!(can(
                channel_value(&db, &ordinary, &group).await,
                ChannelPermission::ViewChannel
            ));
            assert!(
                can(
                    channel_value(&db, &ordinary, &own_group).await,
                    ChannelPermission::ManageChannel
                ),
                "the control: a group's owner holds the full grant"
            );
            assert_ne!(channel_value(&db, &ordinary, &saved).await, 0);
            assert!(can(
                channel_value(&db, &ordinary, &dm).await,
                ChannelPermission::ViewChannel
            ));

            for (name, channel) in [
                ("group", &group),
                ("group it owns", &own_group),
                ("saved messages", &saved),
                ("direct message", &dm),
            ] {
                assert_eq!(
                    channel_value(&db, &guest, channel).await,
                    0,
                    "guest holds something in a {name}"
                );
            }
        });
    }

    /// Fails if: the selected user's guest marker is not read, including
    /// when the calculus selects the user itself from a direct message, or
    /// a friendship opens messaging with a guest in either direction.
    #[tokio::test]
    async fn guest_target_is_recognized_and_cannot_be_messaged() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let guest = ids.user(&db, 2).await;
            let member = ids.user(&db, 1).await;
            let friend = ids.user(&db, 3).await;

            let mut query = DatabasePermissionQuery::new(&db, &member);
            assert!(!query.is_target_a_guest().await, "no user is selected");
            assert!(!query.are_we_a_guest().await);

            let mut query = DatabasePermissionQuery::new(&db, &member).user(&friend);
            assert!(!query.is_target_a_guest().await);

            let mut query = DatabasePermissionQuery::new(&db, &member).user(&guest);
            assert!(query.is_target_a_guest().await);

            let mut query = DatabasePermissionQuery::new(&db, &guest).user(&member);
            assert!(query.are_we_a_guest().await);
            assert!(!query.is_target_a_guest().await);

            // A friend can be messaged; the same friendship with a guest
            // opens nothing beyond seeing that the account exists.
            let with_friend = befriended(&member, &friend);
            let mut query = DatabasePermissionQuery::new(&db, &with_friend).user(&friend);
            assert!(
                calculate_user_permissions(&mut query)
                    .await
                    .has_user_permission(UserPermission::SendMessage),
                "the control: a friend can be messaged"
            );
            assert!(can(
                channel_value(&db, &with_friend, &direct_message(&member, &friend)).await,
                ChannelPermission::SendMessage
            ));

            let with_guest = befriended(&member, &guest);
            let mut query = DatabasePermissionQuery::new(&db, &with_guest).user(&guest);
            let toward_guest = calculate_user_permissions(&mut query).await;
            assert!(!toward_guest.has_user_permission(UserPermission::SendMessage));
            assert!(!toward_guest.has_user_permission(UserPermission::ViewProfile));

            // Here the calculus loads the guest from the database itself.
            assert!(!can(
                channel_value(&db, &with_guest, &direct_message(&member, &guest)).await,
                ChannelPermission::SendMessage
            ));

            // The other way round: a guest toward a friend, and toward itself.
            let guest_with_friend = befriended(&guest, &member);
            let mut query = DatabasePermissionQuery::new(&db, &guest_with_friend).user(&member);
            assert_eq!(calculate_user_permissions(&mut query).await.into_raw(), 0);

            let mut query = DatabasePermissionQuery::new(&db, &guest).user(&guest);
            assert!(calculate_user_permissions(&mut query)
                .await
                .has_user_permission(UserPermission::Access));
        });
    }

    /// Fails if: a channel kind a guest must not enter reads as open, the
    /// answer depends on the server having been loaded first, a missing
    /// channel or server reads as open, or a thread reads as open because
    /// its parent was selected in its place.
    #[tokio::test]
    async fn closed_to_guests_covers_every_channel_kind() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let member = ids.user(&db, 1).await;
            let text = ids.channel(&db, 11).await;

            // Nothing has loaded the server yet.
            let mut query = DatabasePermissionQuery::new(&db, &member).channel(&text);
            assert!(
                !query.is_channel_closed_to_guests().await,
                "the control: an ordinary text channel is open"
            );

            // A server that is not this channel's is not trusted.
            let other_server = ids.server(&db, 20).await;
            let mut query = DatabasePermissionQuery::new(&db, &member)
                .channel(&text)
                .server(&other_server);
            assert!(!query.is_channel_closed_to_guests().await);

            // A thread asked through its parent. The parent alone is the
            // open channel above; saying which channel was meant closes it,
            // and so does having selected the thread first.
            let thread = ids.channel(&db, 15).await;
            let mut query = DatabasePermissionQuery::new(&db, &member)
                .channel(&text)
                .asked_about(&thread);
            assert!(
                query.is_channel_closed_to_guests().await,
                "a thread asked through its parent reads as open to guests"
            );

            let mut query = DatabasePermissionQuery::new(&db, &member)
                .channel(&thread)
                .channel(&text);
            assert!(
                query.is_channel_closed_to_guests().await,
                "selecting the parent after the thread reads as open to guests"
            );

            // Naming a channel that is not a thread changes nothing.
            let mut query = DatabasePermissionQuery::new(&db, &member)
                .channel(&text)
                .asked_about(&text);
            assert!(!query.is_channel_closed_to_guests().await);

            let mut query = DatabasePermissionQuery::new(&db, &member);
            assert!(
                query.is_channel_closed_to_guests().await,
                "no channel is selected"
            );

            for (name, id) in [
                ("mature channel", 12),
                ("protected channel", 13),
                ("forum channel", 14),
                ("thread", 15),
                ("forum post", 16),
                ("channel whose server is gone", 17),
                ("channel of a mature server", 21),
                ("channel of a server that does not take guests", 41),
                ("group", 30),
                ("saved messages", 32),
            ] {
                let channel = ids.channel(&db, id).await;
                let mut query = DatabasePermissionQuery::new(&db, &member).channel(&channel);
                assert!(
                    query.is_channel_closed_to_guests().await,
                    "the {name} reads as open to guests"
                );
            }

            let dm = direct_message(&member, &ids.user(&db, 3).await);
            let mut query = DatabasePermissionQuery::new(&db, &member).channel(&dm);
            assert!(query.is_channel_closed_to_guests().await);
        });
    }

    // ---- the staff shortcut and Protected servers --------------------------

    fn as_staff(user: &User) -> User {
        User {
            privileged: true,
            ..user.clone()
        }
    }

    /// `channel`, a server channel of any kind, as one of `server`
    fn in_server(mut channel: Channel, server: &Server) -> Channel {
        match &mut channel {
            Channel::TextChannel { server: id, .. }
            | Channel::Thread { server: id, .. }
            | Channel::Forum { server: id, .. } => *id = server.id.clone(),
            _ => panic!("not a server channel"),
        }
        channel
    }

    /// A stored Protected server like the fixture's server A, with the same
    /// owner, whose members are the users `members`
    async fn new_protected_server(db: &Database, like: &Server, members: &[&User]) -> Server {
        let server = Server {
            id: ulid::Ulid::new().to_string(),
            channels: vec![],
            protected_mode: true,
            ..like.clone()
        };
        db.insert_server(&server).await.expect("`Server`");
        for user in members {
            db.insert_or_merge_member(&Member {
                id: MemberCompositeKey {
                    server: server.id.clone(),
                    user: user.id.clone(),
                },
                ..Default::default()
            })
            .await
            .expect("`Member`");
        }
        server
    }

    /// Whether a staff account counts as privileged, for every kind of
    /// channel and for none.
    ///
    /// A text, forum, thread or post channel is judged on its own server as
    /// stored: on in an ordinary one, off in a Protected one, off when it
    /// cannot be read, whatever server was selected before. With no channel
    /// the selected server decides, and with neither it is on. Groups, direct
    /// messages and saved notes are always on. An ordinary account is never
    /// privileged and costs no read. Controls: the answer taken before
    /// `set_server_from_channel` (the other server is trusted); the id
    /// comparison dropped (the channel whose server is gone); a missing server
    /// answered with `true`; the early return for ordinary accounts dropped
    /// (the server gets selected).
    #[tokio::test]
    async fn the_staff_shortcut_follows_the_channels_own_server() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let member = ids.user(&db, 1).await;
            let staff = as_staff(&member);
            let ordinary = ids.server(&db, 10).await;
            let protected = new_protected_server(&db, &ordinary, &[&member]).await;

            for (server, other, privileged) in [
                (&ordinary, &protected, true),
                (&protected, &ordinary, false),
            ] {
                for (kind, id) in [("text", 11), ("forum", 14), ("thread", 15), ("post", 16)] {
                    let channel = in_server(ids.channel(&db, id).await, server);
                    let what = format!("{kind}, Protected: {}", server.protected_mode);

                    let mut query = DatabasePermissionQuery::new(&db, &staff).channel(&channel);
                    assert_eq!(query.are_we_privileged().await, privileged, "{what}");

                    for selected in [server, other] {
                        let mut query = DatabasePermissionQuery::new(&db, &staff)
                            .server(selected)
                            .channel(&channel);
                        assert_eq!(
                            query.are_we_privileged().await,
                            privileged,
                            "{what}, with server {} selected",
                            selected.id
                        );
                    }

                    let mut query = DatabasePermissionQuery::new(&db, &member).channel(&channel);
                    assert!(!query.are_we_privileged().await, "{what}, not staff");
                    assert!(
                        query.server_ref().is_none(),
                        "{what}: the answer for an ordinary account reads nothing"
                    );
                }

                let mut query = DatabasePermissionQuery::new(&db, &staff).server(server);
                assert_eq!(
                    query.are_we_privileged().await,
                    privileged,
                    "no channel, Protected: {}",
                    server.protected_mode
                );
                let mut query = DatabasePermissionQuery::new(&db, &member).server(server);
                assert!(!query.are_we_privileged().await);
            }

            // A server that cannot be read
            let gone = ids.channel(&db, 17).await;
            let mut query = DatabasePermissionQuery::new(&db, &staff).channel(&gone);
            assert!(!query.are_we_privileged().await, "no server behind it");
            let mut query = DatabasePermissionQuery::new(&db, &staff)
                .server(&ordinary)
                .channel(&gone);
            assert!(
                !query.are_we_privileged().await,
                "the server selected before is not the channel's"
            );

            // No server at all
            let mut query = DatabasePermissionQuery::new(&db, &staff);
            assert!(query.are_we_privileged().await);
            for (kind, channel) in [
                ("group", ids.channel(&db, 30).await),
                ("saved notes", ids.channel(&db, 32).await),
                (
                    "direct message",
                    direct_message(&member, &ids.user(&db, 3).await),
                ),
            ] {
                for (user, privileged) in [(&staff, true), (&member, false)] {
                    let mut query = DatabasePermissionQuery::new(&db, user).channel(&channel);
                    assert_eq!(query.are_we_privileged().await, privileged, "{kind}");

                    let mut query = DatabasePermissionQuery::new(&db, user)
                        .server(&protected)
                        .channel(&channel);
                    assert_eq!(
                        query.are_we_privileged().await,
                        privileged,
                        "{kind}, with a Protected server selected"
                    );
                }
            }
        });
    }

    /// What the whole calculation then gives a staff account. In a Protected
    /// server: nothing without a membership, exactly a member's permissions
    /// with one, everything as the owner. In an ordinary server everything,
    /// member or not. Toward another user nothing changes. Control:
    /// `are_we_privileged` answering `privileged` alone.
    #[tokio::test]
    async fn staff_hold_only_their_membership_in_a_protected_server() {
        database_test!(|db| async move {
            let ids = load_fixture(&db, FIXTURE).await;
            let owner = ids.user(&db, 0).await;
            let member = ids.user(&db, 1).await;
            let stranger = ids.user(&db, 3).await;
            let ordinary = ids.server(&db, 10).await;
            let protected = new_protected_server(&db, &ordinary, &[&owner, &member]).await;
            let everything = ChannelPermission::GrantAllSafe as u64;

            for server in [&ordinary, &protected] {
                let channel = in_server(ids.channel(&db, 11).await, server);
                let members_value = channel_value(&db, &member, &channel).await;
                assert!(can(members_value, ChannelPermission::ViewChannel));
                assert!(!can(members_value, ChannelPermission::ManageRole));
                assert_eq!(channel_value(&db, &stranger, &channel).await, 0);

                let shortcut = !server.protected_mode;
                for (user, value) in [
                    (&owner, everything),
                    (&member, if shortcut { everything } else { members_value }),
                    (&stranger, if shortcut { everything } else { 0 }),
                ] {
                    let staff = as_staff(user);
                    let what = format!("{}, Protected: {}", user.username, server.protected_mode);
                    assert_eq!(channel_value(&db, &staff, &channel).await, value, "{what}");

                    let mut query = DatabasePermissionQuery::new(&db, &staff).server(server);
                    let server_wide = calculate_server_permissions(&mut query).await.into_raw();
                    let expected = if value == members_value {
                        let mut query = DatabasePermissionQuery::new(&db, &member).server(server);
                        calculate_server_permissions(&mut query).await.into_raw()
                    } else {
                        value
                    };
                    assert_eq!(server_wide, expected, "{what}, in the server");
                }
            }

            let staff = as_staff(&member);
            let mut query = DatabasePermissionQuery::new(&db, &staff).user(&stranger);
            assert_eq!(
                calculate_user_permissions(&mut query).await.into_raw(),
                u64::MAX
            );
        });
    }
}
