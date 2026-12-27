use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{Session, WebPushSubscription};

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
    ///
    /// Writes the whole row and creates it if it is gone. Compiled for
    /// tests only, where fixtures store rows through it. Code that ships
    /// uses `insert_session` and the single-field writes below.
    #[cfg(any(test, feature = "test-fixtures"))]
    async fn save_session(&self, session: &Session) -> Result<()>;

    /// Insert a new session
    ///
    /// Fails if a session with this id or this token is already stored, and
    /// leaves that one as it is.
    async fn insert_session(&self, session: &Session) -> Result<()>;

    /// Set the push subscription of a session, replacing a stored one whole
    ///
    /// Returns whether the session exists. One that is gone is not written
    /// again.
    async fn set_session_subscription(
        &self,
        session_id: &str,
        subscription: &WebPushSubscription,
    ) -> Result<bool>;

    /// Set the display name of a session of `user_id`
    ///
    /// Returns whether that user has such a session. Nothing else on it is
    /// written, and one that is gone is not written again.
    async fn rename_session(&self, session_id: &str, user_id: &str, name: &str) -> Result<bool>;

    /// Delete session
    ///
    /// A session that is already gone is `Ok`.
    async fn delete_session(&self, id: &str) -> Result<()>;

    /// Delete session
    async fn delete_all_sessions(&self, user_id: &str, ignore: Option<String>) -> Result<()>;

    /// Remove push subscription for a session by session id
    ///
    /// Returns whether the session exists, with or without a subscription.
    async fn remove_push_subscription_by_session_id(&self, session_id: &str) -> Result<bool>;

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
    use crate::{PushSubscriptionKind, Session, WebPushSubscription};
    use iso8601_timestamp::Timestamp;
    use revolt_result::ErrorType;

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

    /// An id no test stores a session under
    const MISSING: &str = "01SESSIONMISSING0000000000";

    /// A browser subscription with no preference set
    fn subscription(endpoint: &str) -> WebPushSubscription {
        WebPushSubscription {
            endpoint: endpoint.to_string(),
            p256dh: "p256dh".to_string(),
            auth: "auth".to_string(),
            kind: None,
            chats_only: None,
            no_ring: None,
        }
    }

    /// A time in whole milliseconds, which is what MongoDB keeps: a session
    /// that carries one reads back equal to itself on both drivers
    fn whole_millisecond_time() -> Timestamp {
        Timestamp::parse("2026-09-23T00:00:00.123Z").expect("valid timestamp")
    }

    async fn stored(db: &crate::Database, id: &str) -> Session {
        db.fetch_session(id).await.unwrap()
    }

    /// The document MongoDB holds for a session
    #[cfg(feature = "mongodb")]
    async fn raw_session(mongo: &crate::MongoDb, id: &str) -> bson::Document {
        mongo
            .col::<bson::Document>("sessions")
            .find_one(bson::doc! { "_id": id })
            .await
            .unwrap()
            .expect("session exists")
    }

    /// Install the unique `token` index on MongoDB.
    ///
    /// `database_test!` connects to a fresh database with no migrations run,
    /// so without this MongoDB would accept a second session with the same
    /// token. This spec MUST stay identical to the one in
    /// `admin_migrations/ops/mongodb/init.rs`. The reference driver refuses
    /// a taken token in code, so it needs no setup.
    async fn create_token_index(db: &crate::Database) {
        match db {
            crate::Database::Reference(_) => {}
            #[cfg(feature = "mongodb")]
            crate::Database::MongoDb(mongo) => {
                mongo
                    .db()
                    .run_command(bson::doc! {
                        "createIndexes": "sessions",
                        "indexes": [
                            {
                                "key": { "token": 1_i32 },
                                "name": "token",
                                "unique": true
                            }
                        ]
                    })
                    .await
                    .expect("failed to create the token index");
            }
        }
    }

    /// Assert that nothing of `session` is stored, `after` the named write.
    /// For a test that stores no other session.
    async fn assert_not_stored(db: &crate::Database, session: &Session, after: &str) {
        // MongoDB first, on the collection itself: a row written without
        // the fields a session must have cannot be read back as one
        match db {
            crate::Database::Reference(_) => {}
            #[cfg(feature = "mongodb")]
            crate::Database::MongoDb(mongo) => {
                let rows = mongo
                    .col::<bson::Document>("sessions")
                    .count_documents(bson::doc! {})
                    .await
                    .unwrap();
                assert_eq!(rows, 0, "{after}: no session row may be stored");
            }
        }

        let by_id = db.fetch_session(&session.id).await.err();
        let by_id = by_id.map(|error| error.error_type);
        assert!(
            matches!(by_id, Some(ErrorType::UnknownUser)),
            "{after}: the id must find no session, got {by_id:?}"
        );

        let by_token = db.fetch_session_by_token(&session.token).await.err();
        let by_token = by_token.map(|error| error.error_type);
        assert!(
            matches!(by_token, Some(ErrorType::InvalidSession)),
            "{after}: the token must find no session, got {by_token:?}"
        );

        let of_user = db.fetch_sessions(&session.user_id).await.unwrap();
        assert!(of_user.is_empty(), "{after}: the user must have no session, got {of_user:?}");
    }

    /// Fails if: a write aimed at a session that was deleted reports that it
    /// found one, or stores a row under the old id, token or user.
    #[tokio::test]
    async fn a_deleted_session_is_not_written_again() {
        database_test!(|db| async move {
            let gone = session("01SESSIONGONE0000000000000", Some(OLD_ENDPOINT));
            db.insert_session(&gone).await.unwrap();

            // The control: every lookup finds it before the delete
            assert_eq!(stored(&db, &gone.id).await.token, gone.token);
            let by_token = db.fetch_session_by_token(&gone.token).await.unwrap();
            assert_eq!(by_token.id, gone.id);
            assert_eq!(db.fetch_sessions(&gone.user_id).await.unwrap().len(), 1);

            db.delete_session(&gone.id).await.unwrap();
            assert_not_stored(&db, &gone, "delete_session").await;

            let replacement = subscription(NEW_ENDPOINT);
            let found = db.set_session_subscription(&gone.id, &replacement).await;
            assert!(!found.unwrap(), "set_session_subscription found a session");
            assert_not_stored(&db, &gone, "set_session_subscription").await;

            let found = db.rename_session(&gone.id, &gone.user_id, "renamed").await;
            assert!(!found.unwrap(), "rename_session found a session");
            assert_not_stored(&db, &gone, "rename_session").await;

            let found = db.remove_push_subscription_by_session_id(&gone.id).await;
            assert!(!found.unwrap(), "the subscription removal found a session");
            assert_not_stored(&db, &gone, "remove_push_subscription_by_session_id").await;
        });
    }

    /// Fails if: a new session is not stored as given, an insert replaces or
    /// joins a session that holds the same id or the same token, or MongoDB
    /// keeps an inserted session in another shape than a saved one.
    #[tokio::test]
    async fn insert_stores_a_new_session_and_refuses_a_taken_id_or_token() {
        database_test!(|db| async move {
            create_token_index(&db).await;

            // Every field set, so one the insert drops shows
            let first = Session {
                last_seen: whole_millisecond_time(),
                origin: Some("https://app.example.test".to_string()),
                ..session_of("01SESSIONINSERTFIRST000000", GUEST, Some(OLD_ENDPOINT), true)
            };
            db.insert_session(&first).await.unwrap();
            assert_eq!(stored(&db, &first.id).await, first);
            let by_token = db.fetch_session_by_token(&first.token).await.unwrap();
            assert_eq!(by_token, first);

            // MongoDB only: the same value written by `save_session` under
            // another id and token is the same document, `last_seen`
            // included, which every other write stores as a string
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let saved = Session {
                        id: "01SESSIONINSERTSAVED000000".to_string(),
                        token: "token-saved".to_string(),
                        ..first.clone()
                    };
                    db.save_session(&saved).await.unwrap();

                    let mut inserted_raw = raw_session(mongo, &first.id).await;
                    let mut saved_raw = raw_session(mongo, &saved.id).await;
                    assert!(
                        matches!(inserted_raw.get("last_seen"), Some(bson::Bson::String(_))),
                        "stored last_seen must be a string, got {:?}",
                        inserted_raw.get("last_seen")
                    );
                    for key in ["_id", "token"] {
                        inserted_raw.remove(key);
                        saved_raw.remove(key);
                    }
                    assert_eq!(
                        inserted_raw, saved_raw,
                        "an inserted session must be stored as a saved one is"
                    );

                    db.delete_session(&saved.id).await.unwrap();
                }
            }

            // The same id, with a token of its own
            let same_id = Session {
                id: first.id.clone(),
                ..session_of("01SESSIONINSERTSAMEID00000", MEMBER, None, false)
            };
            assert!(db.insert_session(&same_id).await.is_err(), "a taken id is refused");
            assert_eq!(
                stored(&db, &first.id).await, first,
                "a refused insert must leave the stored session as it was"
            );
            assert!(db.fetch_session_by_token(&same_id.token).await.is_err());

            // The same token, under an id of its own
            let same_token = Session {
                token: first.token.clone(),
                ..session_of("01SESSIONINSERTSAMETOKEN00", MEMBER, None, false)
            };
            assert!(db.insert_session(&same_token).await.is_err(), "a taken token is refused");
            assert!(db.fetch_session(&same_token.id).await.is_err());
            let by_token = db.fetch_session_by_token(&first.token).await.unwrap();
            assert_eq!(by_token, first);
            assert!(db.fetch_sessions(MEMBER).await.unwrap().is_empty());

            // A session that shares neither is stored beside the first
            let second = session_of("01SESSIONINSERTSECOND00000", MEMBER, None, false);
            db.insert_session(&second).await.unwrap();
            assert_eq!(stored(&db, &second.id).await.token, second.token);
            assert_eq!(stored(&db, &first.id).await, first);
        });
    }

    /// Fails if: setting a subscription or a name changes another field of
    /// the session, keeps part of the subscription it replaces, touches
    /// another session, or renames a session for a user who does not own it.
    #[tokio::test]
    async fn subscription_and_name_writes_change_only_their_field() {
        database_test!(|db| async move {
            // Every optional key of the subscription set, so one that the
            // replacement leaves behind shows
            let target = Session {
                origin: Some("https://app.example.test".to_string()),
                subscription: Some(WebPushSubscription {
                    kind: Some(PushSubscriptionKind::UnifiedPush),
                    chats_only: Some(true),
                    no_ring: Some(false),
                    ..subscription(OLD_ENDPOINT)
                }),
                ..session_of("01SESSIONFIELDTARGET000000", MEMBER, None, false)
            };
            let bystander =
                session_of("01SESSIONFIELDBYSTANDER000", MEMBER, Some(OLD_ENDPOINT), false);
            db.insert_session(&target).await.unwrap();
            db.insert_session(&bystander).await.unwrap();

            // Compared against what is stored: MongoDB keeps `last_seen` to
            // the millisecond, and `now_utc` is finer
            let before = stored(&db, &target.id).await;
            let bystander_before = stored(&db, &bystander.id).await;
            assert_eq!(before.subscription, target.subscription);

            let replacement = subscription(NEW_ENDPOINT);
            let found = db.set_session_subscription(&target.id, &replacement).await;
            assert!(found.unwrap());

            let subscribed = stored(&db, &target.id).await;
            assert_eq!(subscribed.name, before.name);
            assert_eq!(subscribed.last_seen, before.last_seen);
            let expected = Session {
                subscription: Some(replacement.clone()),
                ..before.clone()
            };
            assert_eq!(
                subscribed, expected,
                "the subscription is replaced whole, and nothing else changes"
            );

            // The same subscription again changes nothing, and the session
            // is still found
            let found = db.set_session_subscription(&target.id, &replacement).await;
            assert!(found.unwrap());
            assert_eq!(stored(&db, &target.id).await, subscribed);

            // The right id, for a user who does not own the session
            let found = db.rename_session(&target.id, GUEST, "not theirs").await;
            assert!(!found.unwrap(), "another user's rename must find nothing");
            assert_eq!(stored(&db, &target.id).await, subscribed);

            let found = db.rename_session(&target.id, MEMBER, "renamed").await;
            assert!(found.unwrap());
            let expected = Session {
                name: "renamed".to_string(),
                ..subscribed.clone()
            };
            assert_eq!(stored(&db, &target.id).await, expected, "only the name may change");

            // The same name again changes nothing, and the session is
            // still reported as found
            let found = db.rename_session(&target.id, MEMBER, "renamed").await;
            assert!(found.unwrap());

            assert_eq!(stored(&db, &bystander.id).await, bystander_before);
        });
    }

    /// Fails if: removing a subscription leaves it stored or leaves the
    /// session in the push lookup, reports a session that holds none as
    /// missing, or reports a missing session as found.
    #[tokio::test]
    async fn removing_a_subscription_clears_it_and_reports_whether_the_session_exists() {
        database_test!(|db| async move {
            let subscribed =
                session_of("01SESSIONCLEARSUBBED000000", MEMBER, Some(OLD_ENDPOINT), false);
            let bare = session_of("01SESSIONCLEARBARE00000000", MEMBER, None, false);
            let bystander =
                session_of("01SESSIONCLEARBYSTANDER000", MEMBER, Some(NEW_ENDPOINT), false);
            for session in [&subscribed, &bare, &bystander] {
                db.insert_session(session).await.unwrap();
            }
            let users = [MEMBER.to_string()];

            // The control: the subscription is stored, and the push lookup
            // returns its session
            assert_eq!(stored(&db, &subscribed.id).await.subscription, subscribed.subscription);
            assert_eq!(
                subscribed_ids(&db, &users).await,
                vec![bystander.id.clone(), subscribed.id.clone()]
            );

            let found = db
                .remove_push_subscription_by_session_id(&subscribed.id)
                .await;
            assert!(found.unwrap());

            let cleared = stored(&db, &subscribed.id).await;
            assert!(cleared.subscription.is_none(), "the subscription must be gone");
            assert_eq!(cleared.token, subscribed.token);
            assert_eq!(cleared.name, subscribed.name);
            assert_eq!(
                subscribed_ids(&db, &users).await, vec![bystander.id.clone()],
                "the push lookup must no longer return the session"
            );

            // Nothing to remove, on a session that is there
            let found = db.remove_push_subscription_by_session_id(&bare.id).await;
            assert!(found.unwrap(), "a session with no subscription exists");
            let found = db
                .remove_push_subscription_by_session_id(&subscribed.id)
                .await;
            assert!(found.unwrap(), "a session that was cleared exists");

            let found = db.remove_push_subscription_by_session_id(MISSING).await;
            assert!(!found.unwrap(), "an unknown id is no session");
            assert!(db.fetch_session(MISSING).await.is_err());
            assert_eq!(db.fetch_sessions(MEMBER).await.unwrap().len(), 3);

            assert_eq!(stored(&db, &bystander.id).await.subscription, bystander.subscription);
        });
    }

    /// Fails if: deleting a session that is not stored is an error on
    /// either driver, or takes another session with it.
    #[tokio::test]
    async fn deleting_a_missing_session_is_ok() {
        database_test!(|db| async move {
            assert!(db.delete_session(MISSING).await.is_ok());

            let once = session("01SESSIONDELETEDONCE000000", None);
            let kept = session("01SESSIONDELETEKEPT0000000", None);
            db.insert_session(&once).await.unwrap();
            db.insert_session(&kept).await.unwrap();

            assert!(db.delete_session(&once.id).await.is_ok());
            assert!(db.fetch_session(&once.id).await.is_err());

            // A second delete of the same session
            assert!(db.delete_session(&once.id).await.is_ok());
            assert!(db.delete_session(MISSING).await.is_ok());

            assert_eq!(stored(&db, &kept.id).await.token, kept.token);
        });
    }
}
