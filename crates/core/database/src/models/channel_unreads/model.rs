auto_derived!(
    /// Channel Unread
    pub struct ChannelUnread {
        /// Composite key pointing to a user's view of a channel
        #[serde(rename = "_id")]
        pub id: ChannelCompositeKey,

        /// Id of the last message read in this channel by a user
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_id: Option<String>,
        /// Array of message ids that mention the user
        #[serde(skip_serializing_if = "Option::is_none")]
        pub mentions: Option<Vec<String>>,

        /// Message status, 1:1 direct messages only: the newest message id
        /// this user's apps received. Only ever moves forward, and is never
        /// behind `opened_to`. Written by `advance_dm_status` alone; the
        /// other person reads it as "delivered"
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub delivered_to: Option<String>,
        /// Message status, 1:1 direct messages only: the newest message id
        /// this user opened. Only ever moves forward; unlike `last_id`, an
        /// ack with an older id (mark unread) never moves it back. Written
        /// by `advance_dm_status` alone; the other person reads it as
        /// "opened"
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub opened_to: Option<String>,
    }

    /// Composite primary key consisting of channel and user id
    #[derive(Hash)]
    pub struct ChannelCompositeKey {
        /// Channel Id
        pub channel: String,
        /// User Id
        pub user: String,
    }
);
