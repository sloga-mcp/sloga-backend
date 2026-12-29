use std::collections::hash_map::Entry;

use super::AbstractChannels;
use crate::ReferenceDb;
use crate::util::ChunkedDatabaseGenerator;
use crate::{
    stored_voice_matches, Channel, FieldsChannel, HistoryWipe, PartialChannel, VoiceExpectation,
    VOICE_SETTINGS_CHANGED,
};
use iso8601_timestamp::Timestamp;
use revolt_permissions::OverrideField;
use revolt_result::Result;

#[async_trait]
impl AbstractChannels for ReferenceDb {
    /// Insert a new channel in the database
    async fn insert_channel(&self, channel: &Channel) -> Result<()> {
        // A server that is not stored is an ordinary one: its first channel
        // is inserted before its row. A server's kind never changes, so
        // `servers` is released before `channels` is taken.
        if let Some(server_id) = channel.server() {
            let protected_server = self
                .servers
                .lock()
                .await
                .get(server_id)
                .map(|server| server.protected_mode);
            if protected_server == Some(true) && !channel.fits_protected_server() {
                return Err(create_error!(InvalidOperation));
            }
            // Only a Protected server has these, and its row comes first
            if protected_server.is_none() && channel.refuse_no_text().is_err() {
                return Err(create_error!(NotFound));
            }
        }

        let mut channels = self.channels.lock().await;
        if let Entry::Vacant(entry) = channels.entry(channel.id().to_string()) {
            entry.insert(channel.clone());
            Ok(())
        } else {
            Err(create_database_error!("insert", "channel"))
        }
    }

    /// Fetch a channel from the database
    async fn fetch_channel(&self, channel_id: &str) -> Result<Channel> {
        let channels = self.channels.lock().await;
        channels
            .get(channel_id)
            .cloned()
            .ok_or_else(|| create_error!(NotFound))
    }

    /// Fetch all channels from the database
    async fn fetch_channels<'a>(&self, ids: &'a [String]) -> Result<Vec<Channel>> {
        let channels = self.channels.lock().await;
        ids.iter()
            .map(|id| {
                channels
                    .get(id)
                    .cloned()
                    .ok_or_else(|| create_error!(NotFound))
            })
            .collect()
    }

    /// Fetch all threads hanging off a given parent channel
    async fn fetch_threads_by_parent(&self, parent_id: &str) -> Result<Vec<Channel>> {
        let channels = self.channels.lock().await;
        Ok(channels
            .values()
            .filter(|channel| {
                matches!(
                    channel,
                    Channel::Thread { parent_channel, .. } if parent_channel == parent_id
                )
            })
            .cloned()
            .collect())
    }

    /// Fetch the ids of every thread (incl. forum posts, archived and locked ones) whose parent is in `parent_ids`
    async fn fetch_thread_ids_by_parents(&self, parent_ids: &[String]) -> Result<Vec<String>> {
        if parent_ids.is_empty() {
            return Ok(vec![]);
        }

        let channels = self.channels.lock().await;
        Ok(channels
            .values()
            .filter_map(|channel| match channel {
                Channel::Thread {
                    id, parent_channel, ..
                } if parent_ids.contains(parent_channel) => Some(id.clone()),
                _ => None,
            })
            .collect())
    }

    /// Fetch every non-archived thread (used by the auto-archive daemon)
    async fn fetch_active_threads(&self) -> Result<Vec<Channel>> {
        let channels = self.channels.lock().await;
        Ok(channels
            .values()
            // Threads set to "Never" (0) are never auto-archive candidates
            .filter(|channel| {
                matches!(
                    channel,
                    Channel::Thread { archived: false, auto_archive_minutes, .. }
                        if *auto_archive_minutes != Channel::AUTO_ARCHIVE_NEVER
                )
            })
            .cloned()
            .collect())
    }

    /// Fetch all direct messages for a user
    async fn find_direct_messages(&self, user_id: &str) -> Result<Vec<Channel>> {
        let channels = self.channels.lock().await;
        Ok(channels
            .values()
            .filter(|channel| channel.contains_user(user_id))
            .cloned()
            .collect())
    }

    /// Fetch every DirectMessage channel created since the cutoff; see the trait.
    async fn fetch_direct_messages_created_since(&self, cutoff_id: &str) -> Result<Vec<Channel>> {
        let channels = self.channels.lock().await;
        Ok(channels
            .values()
            .filter(|channel| {
                matches!(
                    channel,
                    Channel::DirectMessage { id, .. } if id.as_str() >= cutoff_id
                )
            })
            .cloned()
            .collect())
    }

    // Fetch all group dms for a user
    async fn find_group_message_channels(&self, user_id: &str) -> Result<ChunkedDatabaseGenerator<Channel>> {
        let channels = self.channels.lock().await;
        let groups = channels
            .values()
            .filter(|channel| match channel {
                Channel::Group { recipients, .. } => {
                    recipients.iter().any(|recipient| recipient == user_id)
                }
                _ => false,
            })
            .cloned()
            .collect();

        Ok(ChunkedDatabaseGenerator::new_reference(groups))
    }

    // Fetch saved messages channel
    async fn find_saved_messages_channel(&self, user_id: &str) -> Result<Channel> {
        let channels = self.channels.lock().await;
        channels
            .get(user_id)
            .cloned()
            .ok_or_else(|| create_database_error!("fetch", "channel"))
    }

    // Fetch direct message channel (DM or Saved Messages)
    async fn find_direct_message_channel(&self, user_a: &str, user_b: &str) -> Result<Channel> {
        let channels = self.channels.lock().await;
        for (_, data) in channels.iter() {
            if data.contains_user(user_a) && data.contains_user(user_b) {
                return Ok(data.to_owned());
            }
        }
        Err(create_error!(NotFound))
    }
    /// Insert a user to a group
    async fn add_user_to_group(&self, channel_id: &str, user_id: &str) -> Result<()> {
        let mut channels = self.channels.lock().await;

        if let Some(Channel::Group { recipients, .. }) = channels.get_mut(channel_id) {
            recipients.push(String::from(user_id));
            Ok(())
        } else {
            Err(create_error!(InvalidOperation))
        }
    }
    /// Insert channel role permissions
    async fn set_channel_role_permission(
        &self,
        channel_id: &str,
        role_id: &str,
        permissions: OverrideField,
    ) -> Result<()> {
        let mut channels = self.channels.lock().await;

        if let Some(mut channel) = channels.get_mut(channel_id) {
            match &mut channel {
                Channel::TextChannel {
                    role_permissions, ..
                }
                | Channel::Forum {
                    role_permissions, ..
                } => {
                    if role_permissions.get(role_id).is_some() {
                        role_permissions.remove(role_id);
                        role_permissions.insert(String::from(role_id), permissions);

                        Ok(())
                    } else {
                        Err(create_error!(NotFound))
                    }
                }
                _ => Err(create_error!(NotFound)),
            }
        } else {
            Err(create_error!(NotFound))
        }
    }

    // Update channel
    async fn update_channel(
        &self,
        id: &str,
        channel: &PartialChannel,
        remove: Vec<FieldsChannel>,
    ) -> Result<()> {
        let mut channels = self.channels.lock().await;
        if let Some(channel_data) = channels.get_mut(id) {
            // Re-checked against the STORED channel under the lock: the
            // caller's copy can be stale across a concurrent protect
            // (design 7.4; the MongoDB driver filters the write instead).
            if channel.sets_field_refused_on_protected() && channel_data.is_protected() {
                return Err(create_error!(ChannelProtected));
            }
            if channel_data.is_no_text() && channel.refused_on_no_text(&remove) {
                return Err(create_error!(InvalidOperation));
            }

            channel_data.apply_options(channel.to_owned());
            channel_data.remove_fields(remove);
            Ok(())
        } else {
            Err(create_error!(NotFound))
        }
    }

    /// The comparison and the write happen under the one lock, so they are
    /// atomic on this driver (the MongoDB driver filters the write instead).
    async fn update_channel_if_voice(
        &self,
        id: &str,
        channel: &PartialChannel,
        remove: Vec<FieldsChannel>,
        expected: VoiceExpectation<'_>,
    ) -> Result<Channel> {
        let mut channels = self.channels.lock().await;
        let Some(channel_data) = channels.get_mut(id) else {
            return Err(create_error!(NotFound));
        };

        if channel.sets_field_refused_on_protected() && channel_data.is_protected() {
            return Err(create_error!(ChannelProtected));
        }
        if channel_data.is_no_text() && channel.refused_on_no_text(&remove) {
            return Err(create_error!(InvalidOperation));
        }

        if let VoiceExpectation::Stored(expected) = expected {
            let stored = match &*channel_data {
                Channel::TextChannel { voice, .. } | Channel::Group { voice, .. } => {
                    voice.as_ref()
                }
                _ => None,
            };
            if !stored_voice_matches(stored, expected) {
                return Err(create_error!(FailedValidation {
                    error: VOICE_SETTINGS_CHANGED.to_string()
                }));
            }
        }

        let before = channel_data.clone();
        channel_data.apply_options(channel.to_owned());
        channel_data.remove_fields(remove);
        Ok(before)
    }

    /// Compare-and-set under the mutex, so the check and the write are atomic on this driver.
    async fn set_last_message_id_if_newer(
        &self,
        channel_id: &str,
        message_id: &str,
        reopen_dm: bool,
    ) -> Result<bool> {
        let mut channels = self.channels.lock().await;
        let (last_message_id, active) = match channels.get_mut(channel_id) {
            Some(Channel::DirectMessage {
                last_message_id,
                active,
                ..
            }) => (last_message_id, Some(active)),
            Some(
                Channel::Group {
                    last_message_id, ..
                }
                | Channel::TextChannel {
                    last_message_id, ..
                }
                | Channel::Thread {
                    last_message_id, ..
                }
                | Channel::Forum {
                    last_message_id, ..
                },
            ) => (last_message_id, None),
            // Saved Messages has no pointer; a missing channel is not an error here.
            Some(Channel::SavedMessages { .. }) | None => return Ok(false),
        };

        if last_message_id
            .as_deref()
            .is_some_and(|current| current >= message_id)
        {
            return Ok(false);
        }

        *last_message_id = Some(message_id.to_owned());
        if let (Some(active), true) = (active, reopen_dm) {
            *active = true;
        }

        Ok(true)
    }

    // Remove a user from a group
    async fn remove_user_from_group(&self, channel: &str, user: &str) -> Result<()> {
        let mut channels = self.channels.lock().await;
        if let Some(Channel::Group { recipients, .. }) = channels.get_mut(channel) {
            if let Some(index) = recipients.iter().position(|recipient| recipient == user) {
                recipients.remove(index);
                return Ok(());
            } else {
                return Err(create_error!(NotFound));
            }
        }
        Err(create_error!(NotFound))
    }

    // Remove a user from all specified groups
    async fn remove_user_from_groups(&self, channel_ids: Vec<String>, user_id: &str) -> Result<()> {
        let mut channels = self.channels.lock().await;

        for channel_id in channel_ids {
            if let Some(Channel::Group { recipients, .. }) = channels.get_mut(&channel_id) {
                recipients.retain(|recipient| recipient != user_id);
            }
        };

        Ok(())
    }

    // Delete a channel
    async fn delete_channel(&self, channel: &Channel) -> Result<()> {
        let mut channels = self.channels.lock().await;
        if channels.remove(channel.id()).is_some() {
            // Mirrors Mongo's unread purge; lock order is channels, then channel_unreads.
            let mut unreads = self.channel_unreads.lock().await;
            unreads.retain(|key, _| key.channel != channel.id());
            // Mirrors Mongo's removal from the server's channel list; a
            // server that is gone has none
            if let Channel::TextChannel { server, .. } | Channel::Forum { server, .. } = channel {
                if let Some(server) = self.servers.lock().await.get_mut(server) {
                    server.channels.retain(|id| id != channel.id());
                }
            }
            Ok(())
        } else {
            Err(create_error!(NotFound))
        }
    }

    /// Checked under the `channels` lock, which protect holds for its whole
    /// check-and-write: a protect either saw the inserted thread or has
    /// already set the flag read here.
    async fn hold_thread_parent_unprotected(&self, parent_id: &str) -> Result<()> {
        let channels = self.channels.lock().await;
        match channels.get(parent_id) {
            Some(parent) if parent.is_protected() => Err(create_error!(ChannelProtected)),
            Some(_) => Ok(()),
            None => Err(create_error!(NotFound)),
        }
    }

    /// Fetch the ids of channels with a requested wipe; see the trait.
    async fn fetch_channel_ids_with_requested_wipe(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>> {
        if limit <= 0 {
            return Ok(vec![]);
        }
        let channels = self.channels.lock().await;
        let mut ids: Vec<&str> = channels
            .values()
            .filter_map(|channel| match channel {
                Channel::TextChannel {
                    id,
                    protected_history: Some(history),
                    ..
                } if matches!(history.wipe, HistoryWipe::Requested { .. })
                    && after.is_none_or(|after| id.as_str() > after) =>
                {
                    Some(id.as_str())
                }
                _ => None,
            })
            .collect();
        ids.sort_unstable();
        Ok(ids
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(str::to_string)
            .collect())
    }

    /// Checked and written under the `channels` lock.
    async fn complete_history_wipe(
        &self,
        channel_id: &str,
        at: Timestamp,
        count: u64,
    ) -> Result<bool> {
        // The MongoDB driver stores the count as Int64
        i64::try_from(count).map_err(|_| create_error!(InternalError))?;
        let mut channels = self.channels.lock().await;
        let Some(Channel::TextChannel {
            protected_history: Some(history),
            ..
        }) = channels.get_mut(channel_id)
        else {
            return Ok(false);
        };
        if !matches!(history.wipe, HistoryWipe::Requested { .. }) {
            return Ok(false);
        }
        history.wipe = HistoryWipe::Done { at, count };
        Ok(true)
    }

    /// Checked and written under the `channels` lock.
    async fn reset_last_message_id_after_wipe(
        &self,
        channel_id: &str,
        boundary: &str,
        newest_remaining: Option<String>,
    ) -> Result<bool> {
        let mut channels = self.channels.lock().await;
        let Some(Channel::TextChannel {
            last_message_id, ..
        }) = channels.get_mut(channel_id)
        else {
            return Ok(false);
        };
        if last_message_id
            .as_deref()
            .is_some_and(|current| current > boundary)
        {
            return Ok(false);
        }
        *last_message_id = newest_remaining;
        Ok(true)
    }
}
