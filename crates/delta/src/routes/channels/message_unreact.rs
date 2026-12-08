use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Remove Reaction(s) to Message
///
/// Remove your own, someone else's or all of a given reaction.
///
/// Requires `ManageMessages` if changing others' reactions.
#[openapi(tag = "Interactions")]
#[delete("/<target>/messages/<msg>/reactions/<emoji>?<options..>")]
pub async fn unreact_message(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
    msg: Reference<'_>,
    emoji: Reference<'_>,
    options: v0::OptionsUnreact,
) -> Result<EmptyResponse> {
    let GuestOrUser(user) = user;
    let channel = target.as_channel(db).await?;
    // A guest is kept out of threads. Asked on the channel the request
    // named, before its parent stands in for it below.
    channel.refuse_guest_in_thread(&user)?;
    // Threads inherit their parent channel's permission overrides.
    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, &user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;

    permissions.throw_if_lacking_channel_permission(ChannelPermission::React)?;

    // Check if we need to escalate permissions
    let remove_all = options.remove_all.unwrap_or_default();

    // A guest removes its own reaction and nothing else, whatever its
    // permissions say, and at the rate it may add them
    if user.is_guest() {
        if options.user_id.is_some() || remove_all {
            return Err(create_error!(GuestNotAllowed));
        }

        crate::util::guest_chat::guest_reaction_rate_check(&user.id).await?;
    }

    if options.user_id.is_some() || remove_all {
        permissions.throw_if_lacking_channel_permission(ChannelPermission::ManageMessages)?;
    }

    // Fetch relevant message
    let message = msg.as_message_in_channel(db, channel.id()).await?;

    // Check if we should wipe all of this reaction
    if remove_all {
        return message
            .clear_reaction(db, emoji.id)
            .await
            .map(|_| EmptyResponse);
    }

    // Remove the reaction
    message
        .remove_reaction(db, options.user_id.as_ref().unwrap_or(&user.id), emoji.id)
        .await
        .map(|_| EmptyResponse)
}
