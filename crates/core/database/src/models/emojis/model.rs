use std::collections::HashSet;
use std::str::FromStr;

use once_cell::sync::Lazy;
use revolt_models::v0;
use revolt_result::{ErrorType, Result};
use ulid::Ulid;

use crate::events::client::EventV1;
use crate::Database;

static PERMISSIBLE_EMOJIS: Lazy<HashSet<String>> = Lazy::new(|| {
    include_str!("unicode_emoji.txt")
        .split('\n')
        .map(|x| x.replace('\u{FE0F}', ""))
        .collect()
});

auto_derived!(
    /// Emoji
    pub struct Emoji {
        /// Unique Id
        #[serde(rename = "_id")]
        pub id: String,
        /// What owns this emoji
        pub parent: EmojiParent,
        /// Uploader user id
        pub creator_id: String,
        /// Emoji name
        pub name: String,
        /// Whether the emoji is animated
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub animated: bool,
        /// Whether the emoji is marked as nsfw
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub nsfw: bool,
    }

    /// Parent Id of the emoji
    #[serde(tag = "type")]
    pub enum EmojiParent {
        Server { id: String },
        Detached,
    }

    /// Partial representation of an emoji
    pub struct PartialEmoji {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }
);

#[allow(clippy::disallowed_methods)]
impl Emoji {
    /// Get parent id
    fn parent(&self) -> &str {
        match &self.parent {
            EmojiParent::Server { id } => id,
            EmojiParent::Detached => "",
        }
    }

    /// Create an emoji
    pub async fn create(&self, db: &Database) -> Result<()> {
        db.insert_emoji(self).await?;

        EventV1::EmojiCreate(self.clone().into())
            .p(self.parent().to_string())
            .await;

        Ok(())
    }

    /// Delete an emoji
    pub async fn delete(self, db: &Database) -> Result<()> {
        EventV1::EmojiDelete {
            id: self.id.to_string(),
        }
        .p(self.parent().to_string())
        .await;

        db.detach_emoji(&self).await
    }

    /// Update an emoji
    pub async fn update(&mut self, db: &Database, partial: PartialEmoji) -> Result<()> {
        if let Some(name) = partial.name.clone() {
            self.name = name;
        }

        db.update_emoji(&self.id, &partial).await?;

        EventV1::EmojiUpdate {
            id: self.id.clone(),
            data: v0::PartialEmoji {
                name: partial.name.clone(),
            },
        }
        .p(self.parent().to_string())
        .await;

        Ok(())
    }

    /// Check whether we can use a given emoji
    pub async fn can_use(db: &Database, emoji: &str) -> Result<bool> {
        if Ulid::from_str(emoji).is_ok() {
            db.fetch_emoji(emoji).await?;
            Ok(true)
        } else {
            let sanitized_emoji = emoji.replace('\u{FE0F}', "");
            Ok(PERMISSIBLE_EMOJIS.contains(&sanitized_emoji))
        }
    }

    /// Whether the custom emoji `emoji_id` belongs to the server `server_id`
    ///
    /// False for another server's emoji, a detached (deleted) one and an id
    /// that names no emoji. A failed read is returned.
    pub async fn belongs_to_server(
        db: &Database,
        emoji_id: &str,
        server_id: &str,
    ) -> Result<bool> {
        match db.fetch_emoji(emoji_id).await {
            Ok(emoji) => Ok(matches!(
                &emoji.parent,
                EmojiParent::Server { id } if id == server_id
            )),
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Whether a guest of the server `server_id` may use `emoji`: a permitted
    /// unicode emoji, or a custom emoji of that server and no other
    pub async fn guest_can_use(db: &Database, emoji: &str, server_id: &str) -> Result<bool> {
        if Ulid::from_str(emoji).is_ok() {
            Emoji::belongs_to_server(db, emoji, server_id).await
        } else {
            let sanitized_emoji = emoji.replace('\u{FE0F}', "");
            Ok(PERMISSIBLE_EMOJIS.contains(&sanitized_emoji))
        }
    }
}

#[cfg(test)]
mod tests {
    use ulid::Ulid;

    use crate::{Emoji, EmojiParent};

    fn custom(parent: EmojiParent) -> Emoji {
        Emoji {
            id: Ulid::new().to_string(),
            parent,
            creator_id: Ulid::new().to_string(),
            name: "emoji".to_string(),
            animated: false,
            nsfw: false,
        }
    }

    /// Fails if: a guest may use another server's emoji, a detached one or
    /// an id that names none, or loses unicode emoji or its own server's.
    /// Runs on whichever driver `TEST_DB` names.
    #[tokio::test]
    async fn a_guest_uses_unicode_and_its_own_servers_emoji_only() {
        database_test!(|db| async move {
            let server = Ulid::new().to_string();
            let elsewhere = Ulid::new().to_string();
            let own = custom(EmojiParent::Server { id: server.clone() });
            let foreign = custom(EmojiParent::Server {
                id: elsewhere.clone(),
            });
            let detached = custom(EmojiParent::Detached);
            for emoji in [&own, &foreign, &detached] {
                db.insert_emoji(emoji).await.expect("emoji");
            }
            let unknown = Ulid::new().to_string();

            for (case, emoji_id, server_id, expected) in [
                ("its own", &own.id, &server, true),
                ("its own, asked for another server", &own.id, &elsewhere, false),
                ("another server's", &foreign.id, &server, false),
                ("another server's, asked for that server", &foreign.id, &elsewhere, true),
                ("detached", &detached.id, &server, false),
                ("unknown", &unknown, &server, false),
            ] {
                assert_eq!(
                    Emoji::belongs_to_server(&db, emoji_id, server_id)
                        .await
                        .expect("belongs_to_server"),
                    expected,
                    "{case}"
                );
            }

            for (case, emoji, expected) in [
                ("unicode", "\u{1F44D}", true),
                ("unicode with a variation selector", "\u{1F44D}\u{FE0F}", true),
                ("plain text", "not an emoji", false),
                ("its own", own.id.as_str(), true),
                ("another server's", foreign.id.as_str(), false),
                ("detached", detached.id.as_str(), false),
                ("unknown", unknown.as_str(), false),
            ] {
                assert_eq!(
                    Emoji::guest_can_use(&db, emoji, &server)
                        .await
                        .expect("guest_can_use"),
                    expected,
                    "{case}"
                );
            }

            // The control: the ordinary rule takes any stored custom emoji
            for emoji in [&own, &foreign, &detached] {
                assert!(Emoji::can_use(&db, &emoji.id).await.expect("can_use"));
            }
        });
    }
}
