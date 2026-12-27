use crate::{AbstractSessions, ReferenceDb, Session, WebPushSubscription};
use iso8601_timestamp::Timestamp;
use revolt_result::Result;

#[async_trait]
impl AbstractSessions for ReferenceDb {
    /// Find session by id
    async fn fetch_session(&self, id: &str) -> Result<Session> {
        let sessions = self.sessions.lock().await;
        sessions
            .get(id)
            .cloned()
            .ok_or_else(|| create_error!(UnknownUser))
    }

    /// Find sessions by user id
    async fn fetch_sessions(&self, user_id: &str) -> Result<Vec<Session>> {
        let sessions = self.sessions.lock().await;
        Ok(sessions
            .values()
            .filter(|session| session.user_id == user_id)
            .cloned()
            .collect())
    }

    /// Find sessions by user ids
    async fn fetch_sessions_with_subscription(&self, user_ids: &[String]) -> Result<Vec<Session>> {
        let sessions = self.sessions.lock().await;
        Ok(sessions
            .values()
            .filter(|session| {
                session.subscription.is_some()
                    && !session.guest
                    && user_ids.contains(&session.user_id)
            })
            .cloned()
            .collect())
    }

    /// Find session by token
    async fn fetch_session_by_token(&self, token: &str) -> Result<Session> {
        let sessions = self.sessions.lock().await;
        sessions
            .values()
            .find(|session| session.token == token)
            .cloned()
            .ok_or_else(|| create_error!(InvalidSession))
    }

    /// Save session
    #[cfg(any(test, feature = "test-fixtures"))]
    async fn save_session(&self, session: &Session) -> Result<()> {
        let mut sessions = self.sessions.lock().await;
        sessions.insert(session.id.to_string(), session.clone());
        Ok(())
    }

    /// Insert a new session
    async fn insert_session(&self, session: &Session) -> Result<()> {
        let mut sessions = self.sessions.lock().await;

        // MongoDB refuses a taken token as it does a taken id: the token
        // has a unique index
        if sessions.contains_key(&session.id)
            || sessions.values().any(|other| other.token == session.token)
        {
            Err(create_database_error!("insert_one", "sessions"))
        } else {
            sessions.insert(session.id.to_string(), session.clone());
            Ok(())
        }
    }

    /// Set the push subscription of a session
    async fn set_session_subscription(
        &self,
        session_id: &str,
        subscription: &WebPushSubscription,
    ) -> Result<bool> {
        let mut sessions = self.sessions.lock().await;

        // A session that was deleted is not written again
        if let Some(session) = sessions.get_mut(session_id) {
            session.subscription = Some(subscription.clone());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Set the display name of a session of a user
    async fn rename_session(&self, session_id: &str, user_id: &str, name: &str) -> Result<bool> {
        let mut sessions = self.sessions.lock().await;

        // A session that was deleted is not written again
        match sessions.get_mut(session_id) {
            Some(session) if session.user_id == user_id => {
                session.name = name.to_string();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Delete session
    async fn delete_session(&self, id: &str) -> Result<()> {
        let mut sessions = self.sessions.lock().await;

        // A session that is already gone is not an error, as on MongoDB
        sessions.remove(id);
        Ok(())
    }

    /// Delete session
    async fn delete_all_sessions(&self, user_id: &str, ignore: Option<String>) -> Result<()> {
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, session| {
            if session.user_id == user_id {
                if let Some(ignore) = &ignore {
                    ignore == &session.id
                } else {
                    false
                }
            } else {
                true
            }
        });

        Ok(())
    }

    /// Remove push subscription for a session by session id
    async fn remove_push_subscription_by_session_id(&self, session_id: &str) -> Result<bool> {
        let mut sessions = self.sessions.lock().await;

        // True for a session with no subscription too: it still exists
        if let Some(session) = sessions.get_mut(session_id) {
            session.subscription = None;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Remove push subscription for a session only if it still has the given endpoint
    async fn remove_push_subscription_if_endpoint(
        &self,
        session_id: &str,
        endpoint: &str,
    ) -> Result<()> {
        let mut sessions = self.sessions.lock().await;

        if let Some(session) = sessions.get_mut(session_id) {
            if session
                .subscription
                .as_ref()
                .is_some_and(|subscription| subscription.endpoint == endpoint)
            {
                session.subscription = None;
            }
        };

        Ok(())
    }

    async fn update_session_last_seen(&self, session_id: &str, when: Timestamp) -> Result<()> {
        let mut sessions = self.sessions.lock().await;

        if let Some(session) = sessions.get_mut(session_id) {
            session.last_seen = when;
        };

        Ok(())
    }

    /// Remove the guest mark from every session of a user
    async fn clear_session_guest_marks(&self, user_id: &str) -> Result<u64> {
        let mut sessions = self.sessions.lock().await;

        let mut cleared = 0_u64;
        for session in sessions
            .values_mut()
            .filter(|session| session.user_id == user_id && session.guest)
        {
            session.guest = false;
            cleared += 1;
        }

        Ok(cleared)
    }

    /// Find sessions that carry the guest mark, in id order
    async fn fetch_guest_marked_sessions(&self, limit: usize) -> Result<Vec<Session>> {
        let sessions = self.sessions.lock().await;

        let mut marked: Vec<Session> = sessions
            .values()
            .filter(|session| session.guest)
            .cloned()
            .collect();
        marked.sort_by(|a, b| a.id.cmp(&b.id));
        marked.truncate(limit);

        Ok(marked)
    }
}
