use revolt_result::{create_error, Result};

use crate::{Channel, Database, User};

static ALPHABET: [char; 54] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'J',
    'K', 'M', 'N', 'P', 'Q', 'R', 'S', 'T', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
    'g', 'h', 'j', 'k', 'm', 'n', 'p', 'q', 'r', 's', 't', 'v', 'w', 'x', 'y', 'z',
];

auto_derived!(
    /// Invite
    #[serde(tag = "type")]
    pub enum Invite {
        /// Invite to a specific server channel
        Server {
            /// Invite code
            #[serde(rename = "_id")]
            code: String,
            /// Id of the server this invite points to
            server: String,
            /// Id of user who created this invite
            creator: String,
            /// Id of the server channel this invite points to
            channel: String,
        },
        /// Invite to a group channel
        Group {
            /// Invite code
            #[serde(rename = "_id")]
            code: String,
            /// Id of user who created this invite
            creator: String,
            /// Id of the group channel this invite points to
            channel: String,
        }, /* User {
               code: String,
               user: String
           } */
    }
);

#[allow(clippy::disallowed_methods)]
impl Invite {
    /// Get the invite code for this invite
    pub fn code(&'_ self) -> &'_ str {
        match self {
            Invite::Server { code, .. } | Invite::Group { code, .. } => code,
        }
    }

    /// Get the ID of the user who created this invite
    pub fn creator(&'_ self) -> &'_ str {
        match self {
            Invite::Server { creator, .. } | Invite::Group { creator, .. } => creator,
        }
    }

    /// Create a new invite from given information
    pub async fn create_channel_invite(
        db: &Database,
        creator: &User,
        channel: &Channel,
    ) -> Result<Invite> {
        let code = nanoid::nanoid!(8, &ALPHABET);
        let invite = Invite::for_channel(code, &creator.id, channel)?;

        db.insert_invite(&invite).await?;
        Ok(invite)
    }

    /// The invite `channel` takes, with `code`, from `creator`. Writes
    /// nothing.
    ///
    /// A group, a text channel (voice ones included) and a forum get an
    /// invite to themselves. A thread gets an invite to its parent channel:
    /// the permission to invite is the parent's, the parent outlives the
    /// thread, and the invite preview, which anyone can read, never names a
    /// thread. Saved Notes and direct messages take no invite.
    fn for_channel(code: String, creator: &str, channel: &Channel) -> Result<Invite> {
        match channel {
            Channel::Group { id, .. } => Ok(Invite::Group {
                code,
                creator: creator.to_string(),
                channel: id.clone(),
            }),
            Channel::TextChannel { id, server, .. } | Channel::Forum { id, server, .. } => {
                Ok(Invite::Server {
                    code,
                    creator: creator.to_string(),
                    server: server.clone(),
                    channel: id.clone(),
                })
            }
            Channel::Thread {
                server,
                parent_channel,
                ..
            } => Ok(Invite::Server {
                code,
                creator: creator.to_string(),
                server: server.clone(),
                channel: parent_channel.clone(),
            }),
            Channel::SavedMessages { .. } | Channel::DirectMessage { .. } => {
                Err(create_error!(InvalidOperation))
            }
        }
    }

    /// Resolve an invite by its ID or by a public server ID
    pub async fn find(db: &Database, code: &str) -> Result<Invite> {
        if let Ok(invite) = db.fetch_invite(code).await {
            return Ok(invite);
        } else if let Ok(server) = db.fetch_server(code).await {
            if server.discoverable {
                if let Some(channel) = server.channels.into_iter().next() {
                    return Ok(Invite::Server {
                        code: code.to_string(),
                        server: server.id,
                        creator: server.owner,
                        channel,
                    });
                }
            }
        }

        Err(create_error!(NotFound))
    }
}

#[cfg(test)]
mod tests {
    //! Which channel an invite made on each kind of channel points to.
    use serde_json::json;

    use super::Invite;
    use crate::Channel;

    /// A channel as its stored row reads, with only the required fields
    fn channel(row: serde_json::Value) -> Channel {
        serde_json::from_value(row).expect("a channel row")
    }

    fn invite_for(row: serde_json::Value) -> revolt_result::Result<Invite> {
        Invite::for_channel("CODE".to_string(), "creator", &channel(row))
    }

    fn server_invite(server: &str, channel: &str) -> Invite {
        Invite::Server {
            code: "CODE".to_string(),
            server: server.to_string(),
            creator: "creator".to_string(),
            channel: channel.to_string(),
        }
    }

    fn assert_invalid_operation(result: revolt_result::Result<Invite>) {
        let error = result.expect_err("no invite");
        assert!(
            matches!(error.error_type, revolt_result::ErrorType::InvalidOperation),
            "expected InvalidOperation, got {error:?}"
        );
    }

    #[test]
    fn text_channel_invites_to_itself() {
        let invite = invite_for(json!({
            "channel_type": "TextChannel", "_id": "text", "server": "srv", "name": "general",
        }));
        assert_eq!(invite.expect("an invite"), server_invite("srv", "text"));
    }

    #[test]
    fn voice_channel_invites_to_itself() {
        let invite = invite_for(json!({
            "channel_type": "TextChannel", "_id": "voice", "server": "srv", "name": "Voice",
            "voice": {},
        }));
        assert_eq!(invite.expect("an invite"), server_invite("srv", "voice"));
    }

    #[test]
    fn forum_invites_to_itself() {
        let invite = invite_for(json!({
            "channel_type": "Forum", "_id": "forum", "server": "srv", "name": "help",
        }));
        assert_eq!(invite.expect("an invite"), server_invite("srv", "forum"));
    }

    #[test]
    fn thread_invites_to_its_parent() {
        let invite = invite_for(json!({
            "channel_type": "Thread", "_id": "thread", "server": "srv",
            "parent_channel": "parent", "name": "a thread", "creator": "someone",
        }));
        assert_eq!(invite.expect("an invite"), server_invite("srv", "parent"));
    }

    #[test]
    fn group_invites_to_itself() {
        let invite = invite_for(json!({
            "channel_type": "Group", "_id": "group", "name": "friends", "owner": "owner",
            "recipients": ["owner"],
        }));
        assert_eq!(
            invite.expect("an invite"),
            Invite::Group {
                code: "CODE".to_string(),
                creator: "creator".to_string(),
                channel: "group".to_string(),
            }
        );
    }

    #[test]
    fn saved_messages_take_no_invite() {
        assert_invalid_operation(invite_for(json!({
            "channel_type": "SavedMessages", "_id": "notes", "user": "me",
        })));
    }

    #[test]
    fn direct_messages_take_no_invite() {
        assert_invalid_operation(invite_for(json!({
            "channel_type": "DirectMessage", "_id": "dm", "active": true,
            "recipients": ["a", "b"],
        })));
    }
}
