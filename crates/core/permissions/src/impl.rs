use crate::{
    ChannelPermission, ChannelType, PermissionQuery, PermissionValue, RelationshipStatus,
    UserPermission, ALLOW_IN_TIMEOUT, DEFAULT_PERMISSION_DIRECT_MESSAGE,
    DEFAULT_PERMISSION_SAVED_MESSAGES, DEFAULT_PERMISSION_VIEW_ONLY, GUEST_MASK,
};

/// Calculate permissions against a user
///
/// Temporary guests: a guest holds nothing toward anyone but themselves, and
/// nobody holds more than `Access` toward a guest. `Access` lets other people
/// resolve the guest's name and avatar; it never lets them message the guest
/// or open the guest's profile, whatever their relationship. Privileged
/// accounts keep everything, as they do toward anyone else.
pub async fn calculate_user_permissions<P: PermissionQuery>(query: &mut P) -> PermissionValue {
    if query.are_we_privileged().await {
        return u64::MAX.into();
    }

    if query.are_the_users_same().await {
        return u64::MAX.into();
    }

    // Asked after the two returns above, so a guest keeps full permission
    // toward themselves (fetching their own user, name and avatar).
    if query.are_we_a_guest().await {
        return 0_u64.into();
    }

    let mut permissions = relationship_permissions(query).await;

    if query.is_target_a_guest().await {
        permissions.restrict(UserPermission::Access as u64);
    }

    permissions
}

/// What our relationship and mutual connections with the currently selected
/// user grant, before the guest rules in `calculate_user_permissions`.
async fn relationship_permissions<P: PermissionQuery>(query: &mut P) -> PermissionValue {
    let mut permissions = 0_u64;
    match query.user_relationship().await {
        RelationshipStatus::Friend => return u64::MAX.into(),
        RelationshipStatus::Blocked | RelationshipStatus::BlockedOther => {
            return (UserPermission::Access as u64).into()
        }
        RelationshipStatus::Incoming | RelationshipStatus::Outgoing => {
            permissions = UserPermission::Access as u64;
        }
        _ => {}
    }

    if query.have_mutual_connection().await {
        // Sharing a server or group is enough to open a DM, matching what
        // the client offers on member profiles; friendship is only required
        // when there is no mutual connection at all.
        permissions = UserPermission::Access as u64
            + UserPermission::ViewProfile as u64
            + UserPermission::SendMessage as u64;

        permissions.into()
    } else {
        permissions.into()
    }

    // TODO: add boolean switch for permission for users to globally message a user
    // maybe an enum?
    // PrivacyLevel { Private, Friends, Mutual, Public, Global }

    // TODO: add boolean switch for permission for users to mutually DM a user
}

/// Calculate permissions against a server
///
/// A temporary guest holds nothing in a server that is closed to guests (its
/// owner has not turned "Allow guests" on). That is asked first, so the owner
/// and staff grants of the calculation below cannot answer for a guest there.
/// In any other server a guest is restricted to `GUEST_MASK` as the last
/// step. The mask is applied here, to whatever the calculation below
/// returned, so none of its early returns (privileged account, server owner,
/// not a member) can skip it. A timeout is applied before the mask, so a
/// timed out guest can only read.
pub async fn calculate_server_permissions<P: PermissionQuery>(query: &mut P) -> PermissionValue {
    let we_are_a_guest = query.are_we_a_guest().await;

    if we_are_a_guest && query.is_server_closed_to_guests().await {
        return 0_u64.into();
    }

    let mut permissions = server_permissions_unmasked(query).await;

    if we_are_a_guest {
        permissions.restrict(*GUEST_MASK);
    }

    permissions
}

/// Server permissions before the guest mask. Only `calculate_server_permissions`
/// may call this: every other caller needs the masked value.
async fn server_permissions_unmasked<P: PermissionQuery>(query: &mut P) -> PermissionValue {
    if query.are_we_privileged().await || query.are_we_server_owner().await {
        return ChannelPermission::GrantAllSafe.into();
    }

    if !query.are_we_a_member().await {
        return 0_u64.into();
    }

    let mut permissions: PermissionValue = query.get_default_server_permissions().await.into();

    for role_override in query.get_our_server_role_overrides().await {
        permissions.apply(role_override);
    }

    if !query.do_we_have_publish_overwrites().await {
        permissions.revoke(ChannelPermission::Speak as u64);
        permissions.revoke(ChannelPermission::Video as u64);
    }

    if !query.do_we_have_receive_overwrites().await {
        permissions.revoke(ChannelPermission::Listen as u64);
    }

    if query.are_we_timed_out().await {
        permissions.restrict(*ALLOW_IN_TIMEOUT);
    }

    permissions
}

/// Calculate permissions against a channel
///
/// A temporary guest holds nothing in any channel that is not a server
/// channel (saved messages, direct messages, groups), nothing in a server
/// channel that is closed to guests or whose server is, and at most
/// `GUEST_MASK` anywhere else.
/// These rules bind a guest even if the account is privileged or owns the
/// server. The mask is applied here, to whatever the calculation below
/// returned, so none of its early returns can skip it.
pub async fn calculate_channel_permissions<P: PermissionQuery>(query: &mut P) -> PermissionValue {
    // Asked before anything else, including the privileged check, so that
    // the guest rules cannot be skipped. `are_we_a_guest` depends only on the
    // perspective user, which is fixed for the lifetime of a query, so it is
    // valid here, before a server or a recipient has been selected.
    let we_are_a_guest = query.are_we_a_guest().await;

    if we_are_a_guest {
        if !matches!(query.get_channel_type().await, ChannelType::ServerChannel) {
            return 0_u64.into();
        }

        // Both questions below may read the server, so select it first. The
        // calculation below selects it again; that is a no-op.
        query.set_server_from_channel().await;

        if query.is_server_closed_to_guests().await || query.is_channel_closed_to_guests().await {
            return 0_u64.into();
        }
    }

    let mut permissions = channel_permissions_unmasked(query).await;

    if we_are_a_guest {
        permissions.restrict(*GUEST_MASK);
    }

    permissions
}

/// Channel permissions before the guest rules. Only
/// `calculate_channel_permissions` may call this: every other caller needs
/// the masked value.
async fn channel_permissions_unmasked<P: PermissionQuery>(query: &mut P) -> PermissionValue {
    if query.are_we_privileged().await {
        return ChannelPermission::GrantAllSafe.into();
    }

    match query.get_channel_type().await {
        ChannelType::SavedMessages => {
            if query.do_we_own_the_channel().await {
                DEFAULT_PERMISSION_SAVED_MESSAGES.into()
            } else {
                0_u64.into()
            }
        }
        ChannelType::DirectMessage => {
            if query.are_we_part_of_the_channel().await {
                query.set_recipient_as_user().await;

                let permissions = calculate_user_permissions(query).await;
                if permissions.has_user_permission(UserPermission::SendMessage) {
                    (*DEFAULT_PERMISSION_DIRECT_MESSAGE).into()
                } else {
                    (*DEFAULT_PERMISSION_VIEW_ONLY).into()
                }
            } else {
                0_u64.into()
            }
        }
        ChannelType::Group => {
            if query.do_we_own_the_channel().await {
                ChannelPermission::GrantAllSafe.into()
            } else if query.are_we_part_of_the_channel().await {
                (*DEFAULT_PERMISSION_VIEW_ONLY
                    | query.get_default_channel_permissions().await.allow)
                    .into()
            } else {
                0_u64.into()
            }
        }
        ChannelType::ServerChannel => {
            query.set_server_from_channel().await;

            if query.are_we_server_owner().await {
                ChannelPermission::GrantAllSafe.into()
            } else if query.are_we_a_member().await {
                let mut permissions = calculate_server_permissions(query).await;
                permissions.apply(query.get_default_channel_permissions().await);

                for role_override in query.get_our_channel_role_overrides().await {
                    permissions.apply(role_override);
                }

                if query.are_we_timed_out().await {
                    permissions.restrict(*ALLOW_IN_TIMEOUT);
                }

                if !permissions.has_channel_permission(ChannelPermission::ViewChannel) {
                    permissions.revoke_all();
                }

                permissions
            } else {
                0_u64.into()
            }
        }
        ChannelType::Unknown => 0_u64.into(),
    }
}
