use crate::{
    calculate_channel_permissions, calculate_user_permissions, ChannelPermission, ChannelType,
    Override, PermissionQuery, RelationshipStatus, DEFAULT_PERMISSION_DIRECT_MESSAGE,
    DEFAULT_PERMISSION_SERVER, DEFAULT_PERMISSION_VIEW_ONLY,
};

#[tokio::test]
async fn validate_user_permissions() {
    /// Scenario in which we are friends with a user
    /// and we have a DM channel open with them
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_user_permissions(&mut query).await;
    assert!(perms.has(u64::MAX));

    let perms = calculate_channel_permissions(&mut query).await;
    let value: u64 = perms.into();
    assert_eq!(value, *DEFAULT_PERMISSION_DIRECT_MESSAGE);

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            false
        }

        async fn are_the_users_same(&mut self) -> bool {
            false
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            RelationshipStatus::Friend
        }

        async fn user_is_bot(&mut self) -> bool {
            false
        }

        async fn have_mutual_connection(&mut self) -> bool {
            false
        }

        async fn are_we_server_owner(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_a_member(&mut self) -> bool {
            unreachable!()
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            unreachable!()
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn are_we_timed_out(&mut self) -> bool {
            unreachable!()
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            true
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            true
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            ChannelType::DirectMessage
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            unreachable!()
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            true
        }

        async fn set_recipient_as_user(&mut self) {
            // no-op
        }

        async fn set_server_from_channel(&mut self) {
            unreachable!()
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

#[tokio::test]
async fn validate_mutual_connection_allows_dm() {
    /// Scenario in which we share a server with a user we are not friends
    /// with: they can be messaged, matching the actions the client offers
    /// on member profiles
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_user_permissions(&mut query).await;
    assert!(perms.has_user_permission(crate::UserPermission::Access));
    assert!(perms.has_user_permission(crate::UserPermission::ViewProfile));
    assert!(perms.has_user_permission(crate::UserPermission::SendMessage));

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            false
        }

        async fn are_the_users_same(&mut self) -> bool {
            false
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            RelationshipStatus::None
        }

        async fn user_is_bot(&mut self) -> bool {
            false
        }

        async fn have_mutual_connection(&mut self) -> bool {
            true
        }

        async fn are_we_server_owner(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_a_member(&mut self) -> bool {
            unreachable!()
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            unreachable!()
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn are_we_timed_out(&mut self) -> bool {
            unreachable!()
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            unreachable!()
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            unreachable!()
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            unreachable!()
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            unreachable!()
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn set_recipient_as_user(&mut self) {
            unreachable!()
        }

        async fn set_server_from_channel(&mut self) {
            unreachable!()
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

#[tokio::test]
async fn validate_group_permissions() {
    /// Scenario in which we are in a group channel with only talking permission
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_channel_permissions(&mut query).await;
    let value: u64 = perms.into();
    assert_eq!(
        value,
        *DEFAULT_PERMISSION_VIEW_ONLY | ChannelPermission::SendMessage as u64
    );

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn are_the_users_same(&mut self) -> bool {
            unreachable!()
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            unreachable!()
        }

        async fn user_is_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn have_mutual_connection(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_server_owner(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_a_member(&mut self) -> bool {
            unreachable!()
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            unreachable!()
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn are_we_timed_out(&mut self) -> bool {
            unreachable!()
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            true
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            true
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            ChannelType::Group
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            Override {
                allow: ChannelPermission::SendMessage as u64,
                deny: 0,
            }
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            false
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            true
        }

        async fn set_recipient_as_user(&mut self) {
            unreachable!()
        }

        async fn set_server_from_channel(&mut self) {
            unreachable!()
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

#[tokio::test]
async fn validate_server_permissions() {
    /// Scenario in which we are in a server channel where:
    /// - the server grants reading history and sending messages by default
    /// - we have a role that allows us to upload files and react but denies reading history
    /// - however the channel disallows sending messages
    /// - and removes our role specific react permission
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_channel_permissions(&mut query).await;
    let value: u64 = perms.into();
    assert_eq!(
        value,
        ChannelPermission::ViewChannel as u64 | ChannelPermission::UploadFiles as u64
    );

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn are_the_users_same(&mut self) -> bool {
            unreachable!()
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            unreachable!()
        }

        async fn user_is_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn have_mutual_connection(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_server_owner(&mut self) -> bool {
            false
        }

        async fn are_we_a_member(&mut self) -> bool {
            true
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            ChannelPermission::ViewChannel as u64
                | ChannelPermission::SendMessage as u64
                | ChannelPermission::ReadMessageHistory as u64
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            vec![Override {
                allow: ChannelPermission::UploadFiles as u64 | ChannelPermission::React as u64,
                deny: ChannelPermission::ReadMessageHistory as u64,
            }]
        }

        async fn are_we_timed_out(&mut self) -> bool {
            false
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            true
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            true
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            ChannelType::ServerChannel
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            Override {
                allow: 0,
                deny: ChannelPermission::SendMessage as u64,
            }
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            vec![Override {
                allow: 0,
                deny: ChannelPermission::React as u64,
            }]
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn set_recipient_as_user(&mut self) {
            unreachable!()
        }

        async fn set_server_from_channel(&mut self) {
            // no-op
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

#[tokio::test]
async fn validate_dm_allows_video_calls() {
    /// Scenario in which we have a DM open with a friend: voice and video
    /// calling should be available to both participants by default.
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_channel_permissions(&mut query).await;
    assert!(perms.has_channel_permission(ChannelPermission::Connect));
    assert!(perms.has_channel_permission(ChannelPermission::Speak));
    assert!(perms.has_channel_permission(ChannelPermission::Video));

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            false
        }

        async fn are_the_users_same(&mut self) -> bool {
            false
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            RelationshipStatus::Friend
        }

        async fn user_is_bot(&mut self) -> bool {
            false
        }

        async fn have_mutual_connection(&mut self) -> bool {
            false
        }

        async fn are_we_server_owner(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_a_member(&mut self) -> bool {
            unreachable!()
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            unreachable!()
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn are_we_timed_out(&mut self) -> bool {
            unreachable!()
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            true
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            true
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            ChannelType::DirectMessage
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            unreachable!()
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            true
        }

        async fn set_recipient_as_user(&mut self) {
            // no-op
        }

        async fn set_server_from_channel(&mut self) {
            unreachable!()
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

#[tokio::test]
async fn validate_default_group_grants_video_permission() {
    /// Scenario in which we are a non-owner member of a group with default
    /// permissions (`permissions: None`). The default falls back to the DM
    /// permission set, so members hold the Connect/Speak/Video permissions
    /// that group calls (on by default) rely on.
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_channel_permissions(&mut query).await;
    assert!(perms.has_channel_permission(ChannelPermission::Connect));
    assert!(perms.has_channel_permission(ChannelPermission::Speak));
    assert!(perms.has_channel_permission(ChannelPermission::Video));

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn are_the_users_same(&mut self) -> bool {
            unreachable!()
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            unreachable!()
        }

        async fn user_is_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn have_mutual_connection(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_server_owner(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_a_member(&mut self) -> bool {
            unreachable!()
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            unreachable!()
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn are_we_timed_out(&mut self) -> bool {
            unreachable!()
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            true
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            true
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            ChannelType::Group
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            // Mirrors the `permissions: None` fallback in the database layer.
            Override {
                allow: *DEFAULT_PERMISSION_DIRECT_MESSAGE,
                deny: 0,
            }
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            unreachable!()
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            false
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            true
        }

        async fn set_recipient_as_user(&mut self) {
            unreachable!()
        }

        async fn set_server_from_channel(&mut self) {
            unreachable!()
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

#[tokio::test]
async fn validate_timed_out_member() {
    /// Scenario in which we are in a server that we have been timed out from
    struct Scenario {}
    let mut query = Scenario {};

    let perms = calculate_channel_permissions(&mut query).await;
    let value: u64 = perms.into();
    assert_eq!(value, *DEFAULT_PERMISSION_VIEW_ONLY);

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            false
        }

        async fn are_we_a_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn are_the_users_same(&mut self) -> bool {
            unreachable!()
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            unreachable!()
        }

        async fn user_is_bot(&mut self) -> bool {
            unreachable!()
        }

        async fn have_mutual_connection(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_server_owner(&mut self) -> bool {
            false
        }

        async fn are_we_a_member(&mut self) -> bool {
            true
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            *DEFAULT_PERMISSION_SERVER
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            vec![]
        }

        async fn are_we_timed_out(&mut self) -> bool {
            true
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            true
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            true
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            ChannelType::ServerChannel
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            Override { allow: 0, deny: 0 }
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            vec![]
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            unreachable!()
        }

        async fn set_recipient_as_user(&mut self) {
            unreachable!()
        }

        async fn set_server_from_channel(&mut self) {
            // no-op
        }

        async fn are_we_a_guest(&mut self) -> bool {
            false
        }

        async fn is_target_a_guest(&mut self) -> bool {
            false
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            false
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            false
        }
    }
}

/// Guest accounts: what the mask contains, how the three calculations apply
/// it, and pins showing that an account which is not a guest gets exactly the
/// values it got before guests existed.
mod guests {
    use crate::{
        calculate_channel_permissions, calculate_server_permissions, calculate_user_permissions,
        ChannelPermission, ChannelType, Override, PermissionQuery, RelationshipStatus,
        UserPermission, ALLOW_IN_TIMEOUT, DEFAULT_PERMISSION_DIRECT_MESSAGE,
        DEFAULT_PERMISSION_SAVED_MESSAGES, DEFAULT_PERMISSION_SERVER, DEFAULT_PERMISSION_VIEW_ONLY,
        GUEST_MASK,
    };

    /// Copyable stand-in for `ChannelType`, which cannot be cloned out of a scenario
    #[derive(Clone, Copy)]
    enum Kind {
        SavedMessages,
        DirectMessage,
        Group,
        ServerChannel,
        Unknown,
    }

    /// Copyable stand-in for the relationships these tests need
    #[derive(Clone, Copy)]
    enum Relation {
        None,
        Friend,
        Incoming,
        Blocked,
    }

    /// Every answer the calculus can ask for is a field, so no path panics
    /// whichever order the questions are asked in.
    #[derive(Clone)]
    struct Scenario {
        we_are_guest: bool,
        target_is_guest: bool,
        closed_to_guests: bool,
        server_closed_to_guests: bool,

        privileged: bool,
        same_user: bool,
        relation: Relation,
        mutual: bool,

        server_owner: bool,
        member: bool,
        default_server: u64,
        server_roles: Vec<Override>,
        timed_out: bool,
        can_publish: bool,
        can_receive: bool,

        channel: Kind,
        default_channel: Override,
        channel_roles: Vec<Override>,
        own_channel: bool,
        in_channel: bool,
    }

    #[async_trait]
    impl PermissionQuery for Scenario {
        async fn are_we_privileged(&mut self) -> bool {
            self.privileged
        }

        async fn are_we_a_bot(&mut self) -> bool {
            false
        }

        async fn are_the_users_same(&mut self) -> bool {
            self.same_user
        }

        async fn user_relationship(&mut self) -> RelationshipStatus {
            match self.relation {
                Relation::None => RelationshipStatus::None,
                Relation::Friend => RelationshipStatus::Friend,
                Relation::Incoming => RelationshipStatus::Incoming,
                Relation::Blocked => RelationshipStatus::Blocked,
            }
        }

        async fn user_is_bot(&mut self) -> bool {
            false
        }

        async fn have_mutual_connection(&mut self) -> bool {
            self.mutual
        }

        async fn are_we_server_owner(&mut self) -> bool {
            self.server_owner
        }

        async fn are_we_a_member(&mut self) -> bool {
            self.member
        }

        async fn get_default_server_permissions(&mut self) -> u64 {
            self.default_server
        }

        async fn get_our_server_role_overrides(&mut self) -> Vec<Override> {
            self.server_roles.clone()
        }

        async fn are_we_timed_out(&mut self) -> bool {
            self.timed_out
        }

        async fn do_we_have_publish_overwrites(&mut self) -> bool {
            self.can_publish
        }

        async fn do_we_have_receive_overwrites(&mut self) -> bool {
            self.can_receive
        }

        async fn get_channel_type(&mut self) -> ChannelType {
            match self.channel {
                Kind::SavedMessages => ChannelType::SavedMessages,
                Kind::DirectMessage => ChannelType::DirectMessage,
                Kind::Group => ChannelType::Group,
                Kind::ServerChannel => ChannelType::ServerChannel,
                Kind::Unknown => ChannelType::Unknown,
            }
        }

        async fn get_default_channel_permissions(&mut self) -> Override {
            self.default_channel.clone()
        }

        async fn get_our_channel_role_overrides(&mut self) -> Vec<Override> {
            self.channel_roles.clone()
        }

        async fn do_we_own_the_channel(&mut self) -> bool {
            self.own_channel
        }

        async fn are_we_part_of_the_channel(&mut self) -> bool {
            self.in_channel
        }

        async fn set_recipient_as_user(&mut self) {
            // no-op: the scenario already describes the other user
        }

        async fn set_server_from_channel(&mut self) {
            // no-op: the scenario already describes the server
        }

        async fn are_we_a_guest(&mut self) -> bool {
            self.we_are_guest
        }

        async fn is_target_a_guest(&mut self) -> bool {
            self.target_is_guest
        }

        async fn is_channel_closed_to_guests(&mut self) -> bool {
            self.closed_to_guests
        }

        async fn is_server_closed_to_guests(&mut self) -> bool {
            self.server_closed_to_guests
        }
    }

    /// An ordinary account with no standing anywhere: not a guest, not
    /// privileged, no relationship with the other user, in no server and in
    /// no channel.
    fn nobody() -> Scenario {
        Scenario {
            we_are_guest: false,
            target_is_guest: false,
            closed_to_guests: false,
            server_closed_to_guests: false,

            privileged: false,
            same_user: false,
            relation: Relation::None,
            mutual: false,

            server_owner: false,
            member: false,
            default_server: 0,
            server_roles: vec![],
            timed_out: false,
            can_publish: true,
            can_receive: true,

            channel: Kind::ServerChannel,
            default_channel: Override { allow: 0, deny: 0 },
            channel_roles: vec![],
            own_channel: false,
            in_channel: false,
        }
    }

    /// An ordinary member of a server that uses the stock default permissions
    fn member() -> Scenario {
        Scenario {
            member: true,
            default_server: *DEFAULT_PERMISSION_SERVER,
            ..nobody()
        }
    }

    /// A guest member of a server where the server default, a role, the
    /// channel default and a channel role override each grant every bit
    fn guest_granted_everything() -> Scenario {
        Scenario {
            we_are_guest: true,
            member: true,
            default_server: u64::MAX,
            server_roles: vec![Override {
                allow: u64::MAX,
                deny: 0,
            }],
            default_channel: Override {
                allow: u64::MAX,
                deny: 0,
            },
            channel_roles: vec![Override {
                allow: u64::MAX,
                deny: 0,
            }],
            ..nobody()
        }
    }

    /// The same guest without the channel level grants: a channel override
    /// that allows Speak or Listen hands it back to a muted or deafened
    /// member, so the mute and deafen tests keep the channel neutral.
    fn guest_granted_everything_by_the_server() -> Scenario {
        Scenario {
            default_channel: Override { allow: 0, deny: 0 },
            channel_roles: vec![],
            ..guest_granted_everything()
        }
    }

    async fn user(mut scenario: Scenario) -> u64 {
        calculate_user_permissions(&mut scenario).await.into()
    }

    async fn server(mut scenario: Scenario) -> u64 {
        calculate_server_permissions(&mut scenario).await.into()
    }

    async fn channel(mut scenario: Scenario) -> u64 {
        calculate_channel_permissions(&mut scenario).await.into()
    }

    /// The seven bits, written out by hand rather than read from the constant
    fn seven_bits() -> u64 {
        ChannelPermission::ViewChannel as u64
            | ChannelPermission::ReadMessageHistory as u64
            | ChannelPermission::Connect as u64
            | ChannelPermission::Speak as u64
            | ChannelPermission::Listen as u64
            | ChannelPermission::SendMessage as u64
            | ChannelPermission::React as u64
    }

    fn view_and_read_history() -> u64 {
        ChannelPermission::ViewChannel as u64 | ChannelPermission::ReadMessageHistory as u64
    }

    const ALL_SAFE: u64 = ChannelPermission::GrantAllSafe as u64;

    // * The mask itself

    #[test]
    fn guest_mask_is_exactly_the_seven_bits() {
        assert_eq!(*GUEST_MASK, seven_bits());
        assert_eq!(GUEST_MASK.count_ones(), 7);
        assert_eq!(
            *GUEST_MASK,
            (1 << 20) | (1 << 21) | (1 << 22) | (1 << 29) | (1 << 30) | (1 << 31) | (1 << 36)
        );
    }

    #[test]
    fn guest_mask_excludes_everything_a_guest_must_never_hold() {
        for permission in [
            ChannelPermission::UploadFiles,
            ChannelPermission::SendEmbeds,
            ChannelPermission::Video,
            ChannelPermission::InviteOthers,
            ChannelPermission::MentionEveryone,
            ChannelPermission::MentionRoles,
            ChannelPermission::Masquerade,
            ChannelPermission::ManageChannel,
            ChannelPermission::ManageServer,
            ChannelPermission::ManageMessages,
            ChannelPermission::KickMembers,
            ChannelPermission::BanMembers,
            ChannelPermission::ManagePermissions,
            ChannelPermission::ManageRole,
            ChannelPermission::ManageCustomisation,
            ChannelPermission::TimeoutMembers,
            ChannelPermission::AssignRoles,
            ChannelPermission::ChangeNickname,
            ChannelPermission::ManageNicknames,
            ChannelPermission::ChangeAvatar,
            ChannelPermission::RemoveAvatars,
            ChannelPermission::ViewAuditLog,
            ChannelPermission::ManageWebhooks,
            ChannelPermission::BypassSlowmode,
            ChannelPermission::MuteMembers,
            ChannelPermission::DeafenMembers,
            ChannelPermission::MoveMembers,
            ChannelPermission::UseSoundboard,
            ChannelPermission::UseRemoteControl,
            ChannelPermission::RecordCall,
            ChannelPermission::UseWatchTogether,
        ] {
            assert_eq!(
                *GUEST_MASK & permission as u64,
                0,
                "GUEST_MASK must not contain {permission}"
            );
        }
    }

    // * Guests in a server

    #[tokio::test]
    async fn guest_granted_everything_gets_exactly_the_mask() {
        assert_eq!(server(guest_granted_everything()).await, *GUEST_MASK);
        assert_eq!(channel(guest_granted_everything()).await, *GUEST_MASK);
    }

    #[tokio::test]
    async fn guest_with_stock_defaults_never_exceeds_the_mask() {
        let scenario = Scenario {
            we_are_guest: true,
            ..member()
        };

        let expected = *DEFAULT_PERMISSION_SERVER & seven_bits();
        assert_eq!(server(scenario.clone()).await, expected);
        assert_eq!(channel(scenario).await, expected);
    }

    #[tokio::test]
    async fn guest_marked_server_owner_is_still_masked() {
        // Cannot happen (a guest never owns a server), must still be masked.
        let scenario = Scenario {
            server_owner: true,
            ..guest_granted_everything()
        };

        assert_eq!(server(scenario.clone()).await & !seven_bits(), 0);
        assert_eq!(channel(scenario).await & !seven_bits(), 0);
    }

    #[tokio::test]
    async fn guest_marked_privileged_is_still_masked() {
        // Cannot happen (a guest is never staff), must still be masked.
        let scenario = Scenario {
            privileged: true,
            ..guest_granted_everything()
        };

        assert_eq!(server(scenario.clone()).await & !seven_bits(), 0);
        assert_eq!(channel(scenario).await & !seven_bits(), 0);
    }

    #[tokio::test]
    async fn guest_non_member_gets_nothing() {
        let scenario = Scenario {
            member: false,
            ..guest_granted_everything()
        };

        assert_eq!(server(scenario.clone()).await, 0);
        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn timed_out_guest_can_only_view_and_read_history() {
        let scenario = Scenario {
            timed_out: true,
            ..guest_granted_everything()
        };

        assert_eq!(server(scenario.clone()).await, view_and_read_history());
        assert_eq!(channel(scenario).await, view_and_read_history());
        assert_eq!(*ALLOW_IN_TIMEOUT & seven_bits(), view_and_read_history());
    }

    #[tokio::test]
    async fn muted_guest_cannot_speak() {
        let scenario = Scenario {
            can_publish: false,
            ..guest_granted_everything_by_the_server()
        };

        let expected = seven_bits() & !(ChannelPermission::Speak as u64);
        assert_eq!(server(scenario.clone()).await, expected);
        assert_eq!(channel(scenario).await, expected);
    }

    #[tokio::test]
    async fn deafened_guest_cannot_listen() {
        let scenario = Scenario {
            can_receive: false,
            ..guest_granted_everything_by_the_server()
        };

        let expected = seven_bits() & !(ChannelPermission::Listen as u64);
        assert_eq!(server(scenario.clone()).await, expected);
        assert_eq!(channel(scenario).await, expected);
    }

    #[tokio::test]
    async fn guest_gets_nothing_in_a_channel_closed_to_guests() {
        let scenario = Scenario {
            closed_to_guests: true,
            ..guest_granted_everything()
        };

        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn closed_channel_binds_a_guest_marked_owner_or_privileged() {
        let owner = Scenario {
            closed_to_guests: true,
            server_owner: true,
            ..guest_granted_everything()
        };
        assert_eq!(channel(owner).await, 0);

        let privileged = Scenario {
            closed_to_guests: true,
            privileged: true,
            ..guest_granted_everything()
        };
        assert_eq!(channel(privileged).await, 0);
    }

    #[tokio::test]
    async fn guest_gets_nothing_in_a_server_closed_to_guests() {
        // The control: the same guest holds the mask while the server is open.
        assert_eq!(server(guest_granted_everything()).await, seven_bits());

        let scenario = Scenario {
            server_closed_to_guests: true,
            ..guest_granted_everything()
        };

        assert_eq!(server(scenario.clone()).await, 0);
        // The channel itself is not closed: the server alone decides.
        assert!(!scenario.closed_to_guests);
        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn closed_server_binds_a_guest_marked_owner_or_privileged() {
        // Cannot happen (a guest is never an owner or staff), must still bind.
        let owner = Scenario {
            server_closed_to_guests: true,
            server_owner: true,
            ..guest_granted_everything()
        };
        assert_eq!(server(owner.clone()).await, 0);
        assert_eq!(channel(owner).await, 0);

        let privileged = Scenario {
            server_closed_to_guests: true,
            privileged: true,
            ..guest_granted_everything()
        };
        assert_eq!(server(privileged.clone()).await, 0);
        assert_eq!(channel(privileged).await, 0);
    }

    // * Guests outside server channels

    #[tokio::test]
    async fn guest_gets_nothing_in_its_own_saved_messages() {
        let scenario = Scenario {
            we_are_guest: true,
            channel: Kind::SavedMessages,
            own_channel: true,
            ..nobody()
        };

        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn guest_gets_nothing_in_a_direct_message_it_is_part_of() {
        // Friendship and a shared server would open the DM for anyone else.
        let scenario = Scenario {
            we_are_guest: true,
            channel: Kind::DirectMessage,
            in_channel: true,
            relation: Relation::Friend,
            mutual: true,
            ..nobody()
        };

        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn guest_gets_nothing_in_a_group_it_owns() {
        let scenario = Scenario {
            we_are_guest: true,
            channel: Kind::Group,
            own_channel: true,
            in_channel: true,
            ..nobody()
        };

        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn guest_gets_nothing_in_a_group_it_is_a_recipient_of() {
        let scenario = Scenario {
            we_are_guest: true,
            channel: Kind::Group,
            in_channel: true,
            default_channel: Override {
                allow: *DEFAULT_PERMISSION_DIRECT_MESSAGE,
                deny: 0,
            },
            ..nobody()
        };

        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn guest_gets_nothing_in_an_unknown_channel() {
        let scenario = Scenario {
            we_are_guest: true,
            channel: Kind::Unknown,
            own_channel: true,
            in_channel: true,
            ..nobody()
        };

        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn guest_marked_privileged_gets_nothing_outside_server_channels() {
        for kind in [
            Kind::SavedMessages,
            Kind::DirectMessage,
            Kind::Group,
            Kind::Unknown,
        ] {
            let scenario = Scenario {
                we_are_guest: true,
                privileged: true,
                channel: kind,
                own_channel: true,
                in_channel: true,
                relation: Relation::Friend,
                mutual: true,
                ..nobody()
            };

            assert_eq!(channel(scenario).await, 0);
        }
    }

    // * User permissions

    #[tokio::test]
    async fn guest_has_no_permission_toward_a_user_it_shares_a_server_with() {
        let scenario = Scenario {
            we_are_guest: true,
            mutual: true,
            ..nobody()
        };

        assert_eq!(user(scenario).await, 0);
    }

    #[tokio::test]
    async fn guest_has_no_permission_toward_a_friend_or_another_guest() {
        // A guest cannot have friends; the relationship must not open anything.
        let friend = Scenario {
            we_are_guest: true,
            relation: Relation::Friend,
            mutual: true,
            ..nobody()
        };
        assert_eq!(user(friend).await, 0);

        let pending = Scenario {
            we_are_guest: true,
            relation: Relation::Incoming,
            ..nobody()
        };
        assert_eq!(user(pending).await, 0);

        let other_guest = Scenario {
            we_are_guest: true,
            target_is_guest: true,
            mutual: true,
            ..nobody()
        };
        assert_eq!(user(other_guest).await, 0);
    }

    #[tokio::test]
    async fn guest_keeps_full_permission_toward_itself() {
        let scenario = Scenario {
            we_are_guest: true,
            target_is_guest: true,
            same_user: true,
            ..nobody()
        };

        assert_eq!(user(scenario).await, u64::MAX);
    }

    #[tokio::test]
    async fn user_sharing_a_server_with_a_guest_gets_only_access() {
        let scenario = Scenario {
            target_is_guest: true,
            mutual: true,
            ..nobody()
        };

        assert_eq!(user(scenario).await, UserPermission::Access as u64);
    }

    #[tokio::test]
    async fn friend_of_a_guest_gets_only_access() {
        let scenario = Scenario {
            target_is_guest: true,
            relation: Relation::Friend,
            ..nobody()
        };
        assert_eq!(user(scenario).await, UserPermission::Access as u64);

        let with_shared_server = Scenario {
            target_is_guest: true,
            relation: Relation::Friend,
            mutual: true,
            ..nobody()
        };
        assert_eq!(user(with_shared_server).await, UserPermission::Access as u64);
    }

    #[tokio::test]
    async fn user_with_no_connection_to_a_guest_gets_nothing() {
        // "At most Access" must not turn into a grant of Access.
        let scenario = Scenario {
            target_is_guest: true,
            ..nobody()
        };

        assert_eq!(user(scenario).await, 0);
    }

    #[tokio::test]
    async fn privileged_user_keeps_full_permission_toward_a_guest() {
        let scenario = Scenario {
            privileged: true,
            target_is_guest: true,
            ..nobody()
        };

        assert_eq!(user(scenario).await, u64::MAX);
    }

    #[tokio::test]
    async fn user_in_a_direct_message_with_a_guest_is_view_only() {
        let friend = Scenario {
            target_is_guest: true,
            channel: Kind::DirectMessage,
            in_channel: true,
            relation: Relation::Friend,
            ..nobody()
        };
        let value = channel(friend).await;
        assert_eq!(value, *DEFAULT_PERMISSION_VIEW_ONLY);
        assert_eq!(value & ChannelPermission::SendMessage as u64, 0);

        let shared_server = Scenario {
            target_is_guest: true,
            channel: Kind::DirectMessage,
            in_channel: true,
            mutual: true,
            ..nobody()
        };
        assert_eq!(channel(shared_server).await, *DEFAULT_PERMISSION_VIEW_ONLY);
    }

    // * Accounts that are not guests: nothing changes
    //
    // Expected values come from the constants, never from the functions under
    // test. Each pin holds something outside the guest mask, so a mask applied
    // to the wrong account fails it.

    #[tokio::test]
    async fn regression_ordinary_member_is_unchanged() {
        assert_ne!(*DEFAULT_PERMISSION_SERVER & !seven_bits(), 0);
        assert_eq!(server(member()).await, *DEFAULT_PERMISSION_SERVER);
        assert_eq!(channel(member()).await, *DEFAULT_PERMISSION_SERVER);

        // Roles and channel overrides apply as before.
        let with_overrides = Scenario {
            server_roles: vec![Override {
                allow: ChannelPermission::ManageMessages as u64,
                deny: ChannelPermission::InviteOthers as u64,
            }],
            default_channel: Override {
                allow: ChannelPermission::MentionEveryone as u64,
                deny: ChannelPermission::SendEmbeds as u64,
            },
            channel_roles: vec![Override {
                allow: ChannelPermission::Masquerade as u64,
                deny: ChannelPermission::UploadFiles as u64,
            }],
            ..member()
        };
        let after_roles = (*DEFAULT_PERMISSION_SERVER | ChannelPermission::ManageMessages as u64)
            & !(ChannelPermission::InviteOthers as u64);
        assert_eq!(server(with_overrides.clone()).await, after_roles);
        assert_eq!(
            channel(with_overrides).await,
            (after_roles
                | ChannelPermission::MentionEveryone as u64
                | ChannelPermission::Masquerade as u64)
                & !(ChannelPermission::SendEmbeds as u64 | ChannelPermission::UploadFiles as u64)
        );
    }

    #[tokio::test]
    async fn regression_member_in_a_channel_closed_to_guests_is_unchanged() {
        let scenario = Scenario {
            closed_to_guests: true,
            ..member()
        };

        assert_eq!(channel(scenario).await, *DEFAULT_PERMISSION_SERVER);
    }

    #[tokio::test]
    async fn regression_member_of_a_server_closed_to_guests_is_unchanged() {
        let scenario = Scenario {
            server_closed_to_guests: true,
            ..member()
        };

        assert_eq!(server(scenario.clone()).await, *DEFAULT_PERMISSION_SERVER);
        assert_eq!(channel(scenario.clone()).await, *DEFAULT_PERMISSION_SERVER);

        let owner = Scenario {
            server_owner: true,
            ..scenario.clone()
        };
        assert_eq!(server(owner.clone()).await, ALL_SAFE);
        assert_eq!(channel(owner).await, ALL_SAFE);

        let privileged = Scenario {
            privileged: true,
            ..scenario
        };
        assert_eq!(server(privileged.clone()).await, ALL_SAFE);
        assert_eq!(channel(privileged).await, ALL_SAFE);
    }

    #[tokio::test]
    async fn regression_muted_deafened_and_timed_out_members_are_unchanged() {
        let muted = Scenario {
            can_publish: false,
            ..member()
        };
        let expected = *DEFAULT_PERMISSION_SERVER
            & !(ChannelPermission::Speak as u64 | ChannelPermission::Video as u64);
        assert_eq!(server(muted.clone()).await, expected);
        assert_eq!(channel(muted).await, expected);

        let deafened = Scenario {
            can_receive: false,
            ..member()
        };
        let expected = *DEFAULT_PERMISSION_SERVER & !(ChannelPermission::Listen as u64);
        assert_eq!(server(deafened.clone()).await, expected);
        assert_eq!(channel(deafened).await, expected);

        let timed_out = Scenario {
            timed_out: true,
            ..member()
        };
        assert_eq!(server(timed_out.clone()).await, view_and_read_history());
        assert_eq!(channel(timed_out).await, view_and_read_history());
    }

    #[tokio::test]
    async fn regression_non_member_is_unchanged() {
        let scenario = Scenario {
            member: false,
            ..member()
        };

        assert_eq!(server(scenario.clone()).await, 0);
        assert_eq!(channel(scenario).await, 0);
    }

    #[tokio::test]
    async fn regression_server_owner_is_unchanged() {
        let scenario = Scenario {
            server_owner: true,
            ..member()
        };

        assert_eq!(server(scenario.clone()).await, ALL_SAFE);
        assert_eq!(channel(scenario.clone()).await, ALL_SAFE);

        // Not even a timeout or a closed channel binds the owner.
        let scenario = Scenario {
            timed_out: true,
            closed_to_guests: true,
            ..scenario
        };
        assert_eq!(server(scenario.clone()).await, ALL_SAFE);
        assert_eq!(channel(scenario).await, ALL_SAFE);
    }

    #[tokio::test]
    async fn regression_privileged_user_is_unchanged() {
        let scenario = Scenario {
            privileged: true,
            ..nobody()
        };

        assert_eq!(user(scenario.clone()).await, u64::MAX);
        assert_eq!(server(scenario.clone()).await, ALL_SAFE);

        for kind in [
            Kind::SavedMessages,
            Kind::DirectMessage,
            Kind::Group,
            Kind::ServerChannel,
            Kind::Unknown,
        ] {
            let scenario = Scenario {
                channel: kind,
                closed_to_guests: true,
                ..scenario.clone()
            };

            assert_eq!(channel(scenario).await, ALL_SAFE);
        }
    }

    #[tokio::test]
    async fn regression_direct_message_participant_is_unchanged() {
        assert_ne!(*DEFAULT_PERMISSION_DIRECT_MESSAGE & !seven_bits(), 0);

        let friend = Scenario {
            channel: Kind::DirectMessage,
            in_channel: true,
            relation: Relation::Friend,
            ..nobody()
        };
        assert_eq!(channel(friend).await, *DEFAULT_PERMISSION_DIRECT_MESSAGE);

        let shared_server = Scenario {
            channel: Kind::DirectMessage,
            in_channel: true,
            mutual: true,
            ..nobody()
        };
        assert_eq!(channel(shared_server).await, *DEFAULT_PERMISSION_DIRECT_MESSAGE);

        let blocked = Scenario {
            channel: Kind::DirectMessage,
            in_channel: true,
            relation: Relation::Blocked,
            mutual: true,
            ..nobody()
        };
        assert_eq!(channel(blocked).await, *DEFAULT_PERMISSION_VIEW_ONLY);

        let no_longer_connected = Scenario {
            channel: Kind::DirectMessage,
            in_channel: true,
            ..nobody()
        };
        assert_eq!(channel(no_longer_connected).await, *DEFAULT_PERMISSION_VIEW_ONLY);

        let outsider = Scenario {
            channel: Kind::DirectMessage,
            relation: Relation::Friend,
            ..nobody()
        };
        assert_eq!(channel(outsider).await, 0);
    }

    #[tokio::test]
    async fn regression_group_member_is_unchanged() {
        let recipient = Scenario {
            channel: Kind::Group,
            in_channel: true,
            default_channel: Override {
                allow: *DEFAULT_PERMISSION_DIRECT_MESSAGE,
                deny: 0,
            },
            ..nobody()
        };
        assert_eq!(
            channel(recipient.clone()).await,
            *DEFAULT_PERMISSION_VIEW_ONLY | *DEFAULT_PERMISSION_DIRECT_MESSAGE
        );

        let owner = Scenario {
            own_channel: true,
            ..recipient.clone()
        };
        assert_eq!(channel(owner).await, ALL_SAFE);

        let outsider = Scenario {
            in_channel: false,
            ..recipient
        };
        assert_eq!(channel(outsider).await, 0);
    }

    #[tokio::test]
    async fn regression_saved_messages_owner_is_unchanged() {
        let owner = Scenario {
            channel: Kind::SavedMessages,
            own_channel: true,
            ..nobody()
        };
        assert_eq!(channel(owner).await, DEFAULT_PERMISSION_SAVED_MESSAGES);

        let someone_else = Scenario {
            channel: Kind::SavedMessages,
            ..nobody()
        };
        assert_eq!(channel(someone_else).await, 0);
    }

    #[tokio::test]
    async fn regression_user_permissions_are_unchanged() {
        let access = UserPermission::Access as u64;
        let can_message =
            access | UserPermission::ViewProfile as u64 | UserPermission::SendMessage as u64;

        let itself = Scenario {
            same_user: true,
            ..nobody()
        };
        assert_eq!(user(itself).await, u64::MAX);

        let friend = Scenario {
            relation: Relation::Friend,
            ..nobody()
        };
        assert_eq!(user(friend).await, u64::MAX);

        let shared_server = Scenario {
            mutual: true,
            ..nobody()
        };
        assert_eq!(user(shared_server).await, can_message);

        let blocked = Scenario {
            relation: Relation::Blocked,
            mutual: true,
            ..nobody()
        };
        assert_eq!(user(blocked).await, access);

        let pending = Scenario {
            relation: Relation::Incoming,
            ..nobody()
        };
        assert_eq!(user(pending).await, access);

        let pending_with_shared_server = Scenario {
            relation: Relation::Incoming,
            mutual: true,
            ..nobody()
        };
        assert_eq!(user(pending_with_shared_server).await, can_message);

        assert_eq!(user(nobody()).await, 0);
    }
}
