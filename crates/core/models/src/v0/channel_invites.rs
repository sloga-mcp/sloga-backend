use super::{Channel, File, Server, User};

auto_derived!(
    /// Invite
    #[serde(tag = "type")]
    pub enum Invite {
        /// Invite to a specific server channel
        Server {
            /// Invite code
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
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
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            code: String,
            /// Id of user who created this invite
            creator: String,
            /// Id of the group channel this invite points to
            channel: String,
        },
    }

    /// Public invite response
    #[allow(clippy::large_enum_variant)]
    #[serde(tag = "type")]
    pub enum InviteResponse {
        /// Server channel invite
        Server {
            /// Invite code
            code: String,
            /// Id of the server
            server_id: String,
            /// Name of the server
            server_name: String,
            /// Attachment for server icon
            #[serde(skip_serializing_if = "Option::is_none")]
            server_icon: Option<File>,
            /// Attachment for server banner
            #[serde(skip_serializing_if = "Option::is_none")]
            server_banner: Option<File>,
            /// Enum of server flags
            #[serde(skip_serializing_if = "Option::is_none")]
            server_flags: Option<i32>,
            /// Id of server channel
            channel_id: String,
            /// Name of server channel
            channel_name: String,
            /// Description of server channel
            #[serde(skip_serializing_if = "Option::is_none")]
            channel_description: Option<String>,
            /// Name of user who created the invite
            user_name: String,
            /// Avatar of the user who created the invite
            #[serde(skip_serializing_if = "Option::is_none")]
            user_avatar: Option<File>,
            /// Number of members in this server
            member_count: i64,
            /// Whether this server takes temporary guests through this
            /// invite right now
            #[serde(default, skip_serializing_if = "crate::if_false")]
            guests_allowed: bool,
            /// Whether this is a Protected server
            #[serde(default, skip_serializing_if = "crate::if_false")]
            server_protected: bool,
            /// Whether the owner has a Sloga staff account. Absent for an
            /// ordinary server, and for a Protected one whose owner's
            /// account is gone: an app then says that it can't tell
            #[serde(default, skip_serializing_if = "Option::is_none")]
            server_owner_staff: Option<bool>,
        },
        /// Group channel invite
        Group {
            /// Invite code
            code: String,
            /// Id of group channel
            channel_id: String,
            /// Name of group channel
            channel_name: String,
            /// Description of group channel
            #[serde(skip_serializing_if = "Option::is_none")]
            channel_description: Option<String>,
            /// Name of user who created the invite
            user_name: String,
            /// Avatar of the user who created the invite
            #[serde(skip_serializing_if = "Option::is_none")]
            user_avatar: Option<File>,
        },
    }

    /// Invite join response
    #[serde(tag = "type")]
    #[allow(clippy::large_enum_variant)]
    pub enum InviteJoinResponse {
        Server {
            /// Channels in the server
            channels: Vec<Channel>,
            /// Server we are joining
            server: Server,
        },
        Group {
            /// Group channel we are joining
            channel: Channel,
            /// Members of this group
            users: Vec<User>,
        },
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn server_invite_json() -> serde_json::Value {
        json!({
            "type": "Server",
            "code": "abcdefgh",
            "server_id": "01SERVER",
            "server_name": "Server",
            "channel_id": "01CHANNEL",
            "channel_name": "general",
            "user_name": "owner",
            "member_count": 3
        })
    }

    /// A body without the key reads as false, and false is not sent: the
    /// reply for a server that takes no guests is what it was before
    #[test]
    fn guests_allowed_is_skipped_when_false() {
        let invite: InviteResponse =
            serde_json::from_value(server_invite_json()).expect("`InviteResponse`");
        let InviteResponse::Server { guests_allowed, .. } = &invite else {
            panic!("a server invite");
        };
        assert!(!*guests_allowed);

        let value = serde_json::to_value(&invite).expect("`Value`");
        assert!(value.get("guests_allowed").is_none());
        assert_eq!(value, server_invite_json());
    }

    #[test]
    fn guests_allowed_is_sent_when_true() {
        let mut input = server_invite_json();
        input["guests_allowed"] = json!(true);

        let invite: InviteResponse =
            serde_json::from_value(input.clone()).expect("`InviteResponse`");
        assert!(matches!(
            &invite,
            InviteResponse::Server {
                guests_allowed: true,
                ..
            }
        ));

        let value = serde_json::to_value(&invite).expect("`Value`");
        assert_eq!(value["guests_allowed"], true);
        assert_eq!(value, input);
    }

    /// An ordinary server's reply has neither key. A Protected server's
    /// always says whether the owner is staff, `false` included
    #[test]
    fn a_protected_server_always_says_who_owns_it() {
        for (staff, wire) in [
            (None, server_invite_json()),
            (Some(true), json!(true)),
            (Some(false), json!(false)),
        ] {
            let mut input = server_invite_json();
            if staff.is_some() {
                input["server_protected"] = json!(true);
                input["server_owner_staff"] = wire;
            }
            let invite: InviteResponse =
                serde_json::from_value(input.clone()).expect("`InviteResponse`");
            let InviteResponse::Server {
                server_protected,
                server_owner_staff,
                ..
            } = &invite
            else {
                panic!("a server invite");
            };
            assert_eq!(*server_protected, staff.is_some());
            assert_eq!(*server_owner_staff, staff);
            assert_eq!(serde_json::to_value(&invite).expect("`Value`"), input);
        }
    }

    /// Guests join servers only: a group invite never carries the key
    #[test]
    fn a_group_invite_has_no_guests_allowed() {
        let value = serde_json::to_value(InviteResponse::Group {
            code: "abcdefgh".to_string(),
            channel_id: "01CHANNEL".to_string(),
            channel_name: "group".to_string(),
            channel_description: None,
            user_name: "owner".to_string(),
            user_avatar: None,
        })
        .expect("`Value`");
        assert!(value.get("guests_allowed").is_none());
    }
}
