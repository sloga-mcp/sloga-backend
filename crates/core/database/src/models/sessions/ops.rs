use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::Session;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

#[async_trait]
pub trait AbstractSessions: Sync + Send {
    /// Find session by id
    async fn fetch_session(&self, id: &str) -> Result<Session>;

    /// Find sessions by user id
    async fn fetch_sessions(&self, user_id: &str) -> Result<Vec<Session>>;

    /// Find the sessions of these users that hold a push subscription
    ///
    /// Never a guest's session: a guest is sent no push.
    async fn fetch_sessions_with_subscription(&self, user_ids: &[String]) -> Result<Vec<Session>>;

    /// Find session by token
    async fn fetch_session_by_token(&self, token: &str) -> Result<Session>;

    /// Save session
    async fn save_session(&self, session: &Session) -> Result<()>;

    /// Delete session
    async fn delete_session(&self, id: &str) -> Result<()>;

    /// Delete session
    async fn delete_all_sessions(&self, user_id: &str, ignore: Option<String>) -> Result<()>;

    /// Remove push subscription for a session by session id
    async fn remove_push_subscription_by_session_id(&self, session_id: &str) -> Result<()>;

    /// Remove push subscription for a session, only if its stored endpoint
    /// equals `endpoint`
    ///
    /// A late failure for a session's old endpoint must not wipe the newer
    /// subscription that replaced it. Zero matches (no such session, no
    /// subscription, or a different endpoint) is `Ok`.
    async fn remove_push_subscription_if_endpoint(
        &self,
        session_id: &str,
        endpoint: &str,
    ) -> Result<()>;

    async fn update_session_last_seen(&self, session_id: &str, when: Timestamp) -> Result<()>;

    /// Remove the guest mark from every session of `user_id`
    ///
    /// For a guest that became a full account. `save_session` cannot do
    /// this: it leaves a `false` mark out of its write. Returns how many
    /// sessions carried the mark; other users' sessions are left alone.
    async fn clear_session_guest_marks(&self, user_id: &str) -> Result<u64>;

    /// Find up to `limit` sessions that carry the guest mark, in id order
    async fn fetch_guest_marked_sessions(&self, limit: usize) -> Result<Vec<Session>>;
}

#[cfg(test)]
mod tests {
    use super::AbstractSessions;
    use crate::{Session, WebPushSubscription};
    use iso8601_timestamp::Timestamp;

    const OLD_ENDPOINT: &str = "https://push.example.test/old";
    const NEW_ENDPOINT: &str = "https://push.example.test/new";

    fn session(id: &str, endpoint: Option<&str>) -> Session {
        Session {
            id: id.to_string(),
            user_id: "01USER000000000000000000000".to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: endpoint.map(|endpoint| WebPushSubscription {
                endpoint: endpoint.to_string(),
                p256dh: "p256dh".to_string(),
                auth: "auth".to_string(),
                kind: None,
                chats_only: None,
                no_ring: None,
            }),
            guest: false,
        }
    }

    #[tokio::test]
    async fn matching_endpoint_unsets_subscription() {
        database_test!(|db| async move {
            // Saved first, so a driver that drops the session id from its
            // filter is likely to reach it before the target
            let bystander = session("01SESSIONBYSTANDER00000000", Some(OLD_ENDPOINT));
            let target = session("01SESSIONTARGET00000000000", Some(OLD_ENDPOINT));
            db.save_session(&bystander).await.unwrap();
            db.save_session(&target).await.unwrap();

            db.remove_push_subscription_if_endpoint(&target.id, OLD_ENDPOINT)
                .await
                .unwrap();

            let fetched = db.fetch_session(&target.id).await.unwrap();
            assert!(
                fetched.subscription.is_none(),
                "a matching endpoint must unset the subscription"
            );

            let fetched = db.fetch_session(&bystander.id).await.unwrap();
            assert_eq!(
                fetched.subscription, bystander.subscription,
                "another session with the same endpoint must be untouched"
            );
        });
    }

    #[tokio::test]
    async fn different_endpoint_keeps_subscription() {
        database_test!(|db| async move {
            // The session has already moved to a new endpoint when the
            // failure for its old one arrives
            let healed = session("01SESSIONHEALED00000000000", Some(NEW_ENDPOINT));
            db.save_session(&healed).await.unwrap();

            db.remove_push_subscription_if_endpoint(&healed.id, OLD_ENDPOINT)
                .await
                .unwrap();

            let fetched = db.fetch_session(&healed.id).await.unwrap();
            assert_eq!(
                fetched.subscription, healed.subscription,
                "a different endpoint must keep the subscription"
            );
        });
    }

    #[tokio::test]
    async fn no_match_is_ok() {
        database_test!(|db| async move {
            assert!(db
                .remove_push_subscription_if_endpoint("01SESSIONMISSING0000000000", OLD_ENDPOINT)
                .await
                .is_ok());

            let bare = session("01SESSIONBARE0000000000000", None);
            db.save_session(&bare).await.unwrap();

            assert!(db
                .remove_push_subscription_if_endpoint(&bare.id, OLD_ENDPOINT)
                .await
                .is_ok());

            let fetched = db.fetch_session(&bare.id).await.unwrap();
            assert!(fetched.subscription.is_none());
        });
    }

    const GUEST: &str = "01USERGUEST0000000000000000";
    const OTHER_GUEST: &str = "01USEROTHERGUEST00000000000";
    const MEMBER: &str = "01USERMEMBER000000000000000";

    /// A session of `user_id`, carrying the guest mark if `guest`
    fn session_of(id: &str, user_id: &str, endpoint: Option<&str>, guest: bool) -> Session {
        Session {
            user_id: user_id.to_string(),
            guest,
            ..session(id, endpoint)
        }
    }

    async fn is_marked(db: &crate::Database, id: &str) -> bool {
        db.fetch_session(id).await.unwrap().guest
    }

    async fn marked_ids(db: &crate::Database, limit: usize) -> Vec<String> {
        db.fetch_guest_marked_sessions(limit)
            .await
            .unwrap()
            .into_iter()
            .map(|session| session.id)
            .collect()
    }

    async fn subscribed_ids(db: &crate::Database, user_ids: &[String]) -> Vec<String> {
        let mut ids: Vec<String> = db
            .fetch_sessions_with_subscription(user_ids)
            .await
            .unwrap()
            .into_iter()
            .map(|session| session.id)
            .collect();
        ids.sort();
        ids
    }

    /// Fails if: clearing the guest marks leaves one on a session of that
    /// user, reports the wrong count, changes anything else on the session,
    /// or touches another user's session.
    #[tokio::test]
    async fn clearing_guest_marks_touches_only_that_users_sessions() {
        database_test!(|db| async move {
            let first = session_of("01SESSIONMARKFIRST00000000", GUEST, None, true);
            let second = session_of("01SESSIONMARKSECOND0000000", GUEST, Some(OLD_ENDPOINT), true);
            let plain = session_of("01SESSIONMARKPLAIN00000000", GUEST, None, false);
            let bystander = session_of("01SESSIONMARKBYSTANDER0000", OTHER_GUEST, None, true);
            for session in [&first, &second, &plain, &bystander] {
                db.save_session(session).await.unwrap();
                assert_eq!(
                    is_marked(&db, &session.id).await,
                    session.guest,
                    "{}: the control: the mark is stored as given",
                    session.id
                );
            }

            assert_eq!(db.clear_session_guest_marks(GUEST).await.unwrap(), 2);

            for session in [&first, &second, &plain] {
                let fetched = db.fetch_session(&session.id).await.unwrap();
                assert!(!fetched.guest, "{}", session.id);
                assert_eq!(fetched.user_id, session.user_id);
                assert_eq!(fetched.token, session.token);
                assert_eq!(fetched.subscription, session.subscription);
            }
            assert!(
                is_marked(&db, &bystander.id).await,
                "another user's session keeps its mark"
            );

            // A session read after the clear and saved again stays unmarked
            let reread = db.fetch_session(&first.id).await.unwrap();
            db.save_session(&reread).await.unwrap();
            assert!(!is_marked(&db, &first.id).await);

            // Nothing left to clear, and nothing for a user with no session
            assert_eq!(db.clear_session_guest_marks(GUEST).await.unwrap(), 0);
            assert_eq!(db.clear_session_guest_marks(MEMBER).await.unwrap(), 0);
            assert!(is_marked(&db, &bystander.id).await);
        });
    }

    /// Fails if: the fetch of guest-marked sessions returns an unmarked
    /// session, misses a marked one, ignores its limit, or still returns a
    /// session whose mark was cleared.
    #[tokio::test]
    async fn guest_marked_fetch_returns_marked_sessions_up_to_the_limit() {
        database_test!(|db| async move {
            assert!(marked_ids(&db, 10).await.is_empty());

            let a = session_of("01SESSIONMARKEDA0000000000", GUEST, None, true);
            let b = session_of("01SESSIONMARKEDB0000000000", OTHER_GUEST, Some(OLD_ENDPOINT), true);
            let c = session_of("01SESSIONMARKEDC0000000000", GUEST, None, true);
            let plain = session_of("01SESSIONMARKEDPLAIN000000", MEMBER, None, false);
            // Not in id order, so the order of the answer is the driver's
            for session in [&c, &plain, &a, &b] {
                db.save_session(session).await.unwrap();
            }

            assert_eq!(
                marked_ids(&db, 10).await,
                vec![a.id.clone(), b.id.clone(), c.id.clone()]
            );
            assert_eq!(marked_ids(&db, 2).await, vec![a.id.clone(), b.id.clone()]);
            assert!(marked_ids(&db, 0).await.is_empty());

            assert_eq!(db.clear_session_guest_marks(GUEST).await.unwrap(), 2);
            assert_eq!(marked_ids(&db, 10).await, vec![b.id.clone()]);
        });
    }

    /// Fails if: the push lookup returns a guest's session, or drops an
    /// ordinary session that holds a subscription.
    #[tokio::test]
    async fn subscription_fetch_skips_a_guest_session() {
        database_test!(|db| async move {
            let guest = session_of("01SESSIONPUSHGUEST00000000", GUEST, Some(OLD_ENDPOINT), true);
            let member =
                session_of("01SESSIONPUSHMEMBER0000000", MEMBER, Some(NEW_ENDPOINT), false);
            let silent = session_of("01SESSIONPUSHSILENT0000000", MEMBER, None, false);
            for session in [&guest, &member, &silent] {
                db.save_session(session).await.unwrap();
            }
            let users = [GUEST.to_string(), MEMBER.to_string()];

            assert_eq!(subscribed_ids(&db, &users).await, vec![member.id.clone()]);
            assert!(subscribed_ids(&db, &users[..1]).await.is_empty());

            // The control: the guest's session is stored with a
            // subscription, and the plain lookup still returns it
            let stored = db.fetch_sessions(GUEST).await.unwrap();
            assert_eq!(stored.len(), 1);
            assert!(stored[0].guest && stored[0].subscription.is_some());

            // And it is the mark that hid it: without it, it is found
            assert_eq!(db.clear_session_guest_marks(GUEST).await.unwrap(), 1);
            assert_eq!(
                subscribed_ids(&db, &users).await,
                vec![guest.id.clone(), member.id.clone()]
            );
        });
    }
}
