use revolt_result::Result;
use ulid::Ulid;

use crate::{ChannelCompositeKey, ChannelUnread, ReferenceDb};

use super::AbstractChannelUnreads;

#[async_trait]
impl AbstractChannelUnreads for ReferenceDb {
    /// Acknowledge a message.
    async fn acknowledge_message(
        &self,
        channel_id: &str,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<ChannelUnread>> {
        // Lock order is channels, then unreads (as in delete_channel). Both are
        // held so a deleted channel can never get an unread row back.
        let channels = self.channels.lock().await;
        let mut unreads = self.channel_unreads.lock().await;
        if !channels.contains_key(channel_id) {
            unreads.retain(|key, _| key.channel != channel_id);
            warn!("Channel {channel_id} is gone; discarded its unread rows");
            return Ok(None);
        }

        let key = ChannelCompositeKey {
            channel: channel_id.to_string(),
            user: user_id.to_string(),
        };

        if let Some(unread) = unreads.get_mut(&key) {
            unread.mentions = None;
            unread.last_id.replace(message_id.to_string());
        } else {
            unreads.insert(
                key.clone(),
                ChannelUnread {
                    id: key.clone(),
                    last_id: Some(message_id.to_string()),
                    mentions: None,
                    delivered_to: None,
                    opened_to: None,
                },
            );
        }

        Ok(unreads.get(&key).cloned())
    }

    /// Acknowledge many channels.
    async fn acknowledge_channels(&self, user_id: &str, channel_ids: &[String]) -> Result<()> {
        let current_time = Ulid::new().to_string();
        for channel_id in channel_ids {
            #[allow(clippy::disallowed_methods)]
            self.acknowledge_message(channel_id, user_id, &current_time)
                .await?;
        }

        Ok(())
    }

    /// Move the message status pointers forward; see the trait.
    async fn advance_dm_status(
        &self,
        channel_id: &str,
        user_id: &str,
        delivered: Option<&str>,
        opened: Option<&str>,
    ) -> Result<Option<ChannelUnread>> {
        let (delivered, opened) = super::dm_status_targets(delivered, opened);

        // Same lock order and deleted-channel check as acknowledge_message.
        let channels = self.channels.lock().await;
        let mut unreads = self.channel_unreads.lock().await;
        if !channels.contains_key(channel_id) {
            unreads.retain(|key, _| key.channel != channel_id);
            warn!("Channel {channel_id} is gone; discarded its unread rows");
            return Ok(None);
        }

        let key = ChannelCompositeKey {
            channel: channel_id.to_string(),
            user: user_id.to_string(),
        };

        // Nothing to write: report the row as it is, creating none
        if delivered.is_none() && opened.is_none() {
            return Ok(unreads.get(&key).cloned());
        }

        let unread = unreads.entry(key.clone()).or_insert_with(|| ChannelUnread {
            id: key,
            last_id: None,
            mentions: None,
            delivered_to: None,
            opened_to: None,
        });

        // `$max` semantics: the stored value stays unless the new one is
        // greater, and a missing one is set
        fn raise(stored: &mut Option<String>, new: Option<&str>) {
            if let Some(new) = new {
                if stored.as_deref().map_or(true, |stored| new > stored) {
                    *stored = Some(new.to_string());
                }
            }
        }
        raise(&mut unread.delivered_to, delivered);
        raise(&mut unread.opened_to, opened);

        Ok(Some(unread.clone()))
    }

    /// Add a mention.
    async fn add_mention_to_unread<'a>(
        &self,
        channel_id: &str,
        user_id: &str,
        message_ids: &[String],
    ) -> Result<()> {
        // Same lock order and deleted-channel check as acknowledge_message.
        let channels = self.channels.lock().await;
        let mut unreads = self.channel_unreads.lock().await;
        if !channels.contains_key(channel_id) {
            unreads.retain(|key, _| key.channel != channel_id);
            warn!("Channel {channel_id} is gone; discarded its unread rows");
            return Ok(());
        }

        let key = ChannelCompositeKey {
            channel: channel_id.to_string(),
            user: user_id.to_string(),
        };

        if let Some(unread) = unreads.get_mut(&key) {
            unread.mentions.replace(message_ids.to_vec());
        } else {
            unreads.insert(
                key.clone(),
                ChannelUnread {
                    id: key,
                    last_id: None,
                    mentions: Some(message_ids.to_vec()),
                    delivered_to: None,
                    opened_to: None,
                },
            );
        }

        Ok(())
    }

    /// Add a mention to multiple users.
    async fn add_mention_to_many_unreads<'a>(
        &self,
        channel_id: &str,
        user_ids: &[String],
        message_ids: &[String],
    ) -> Result<()> {
        // Same lock order and deleted-channel check as acknowledge_message.
        let channels = self.channels.lock().await;
        let mut unreads = self.channel_unreads.lock().await;
        if !channels.contains_key(channel_id) {
            unreads.retain(|key, _| key.channel != channel_id);
            warn!("Channel {channel_id} is gone; discarded its unread rows");
            return Ok(());
        }

        for user_id in user_ids {
            let key = ChannelCompositeKey {
                channel: channel_id.to_string(),
                user: user_id.to_string(),
            };

            if let Some(unread) = unreads.get_mut(&key) {
                unread.mentions.replace(message_ids.to_vec());
            } else {
                unreads.insert(
                    key.clone(),
                    ChannelUnread {
                        id: key,
                        last_id: None,
                        mentions: Some(message_ids.to_vec()),
                        delivered_to: None,
                        opened_to: None,
                    },
                );
            }
        }

        Ok(())
    }

    async fn fetch_unread_mentions(&self, user_id: &str) -> Result<Vec<ChannelUnread>> {
        let unreads = self.channel_unreads.lock().await;
        Ok(unreads
            .values()
            .filter(|unread| unread.id.user == user_id && unread.mentions.is_some())
            .cloned()
            .collect())
    }

    /// Fetch all channel unreads for a user.
    async fn fetch_unreads(&self, user_id: &str) -> Result<Vec<ChannelUnread>> {
        let unreads = self.channel_unreads.lock().await;
        Ok(unreads
            .values()
            .filter(|unread| unread.id.user == user_id)
            .cloned()
            .collect())
    }

    /// Fetch unread for a specific user in a channel.
    async fn fetch_unread(&self, user_id: &str, channel_id: &str) -> Result<Option<ChannelUnread>> {
        let unreads = self.channel_unreads.lock().await;

        Ok(unreads
            .get(&ChannelCompositeKey {
                channel: channel_id.to_string(),
                user: user_id.to_string(),
            })
            .cloned())
    }

    /// Pull the ids from the mentions of the channel's unread rows; see the
    /// trait. Takes the `channel_unreads` lock alone.
    async fn remove_mentions_of_messages(
        &self,
        channel_id: &str,
        message_ids: &[String],
    ) -> Result<()> {
        if message_ids.is_empty() {
            return Ok(());
        }
        let mut unreads = self.channel_unreads.lock().await;
        for unread in unreads
            .values_mut()
            .filter(|unread| unread.id.channel == channel_id)
        {
            if let Some(mentions) = &mut unread.mentions {
                mentions.retain(|id| !message_ids.contains(id));
            }
        }
        Ok(())
    }

    /// Remove every unread row of one user; see the trait. Takes the
    /// `channel_unreads` lock alone.
    async fn delete_unreads_for_user(&self, user_id: &str) -> Result<()> {
        let mut unreads = self.channel_unreads.lock().await;
        unreads.retain(|key, _| key.user != user_id);
        Ok(())
    }
}
