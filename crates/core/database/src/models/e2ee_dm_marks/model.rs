use iso8601_timestamp::Timestamp;

auto_derived!(
    /// Encrypted mark on a direct message (passkey-first Part 2)
    pub struct E2EEDmMark {
        /// Direct message channel id
        #[serde(rename = "_id")]
        pub id: String,
        /// The two accounts of the direct message, as stored on the channel
        pub recipients: Vec<String>,
        /// When the mark was first set (kept while it stays set)
        pub marked_at: Timestamp,
    }
);
