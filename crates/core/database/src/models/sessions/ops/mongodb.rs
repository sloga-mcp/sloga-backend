use crate::{AbstractSessions, MongoDb, Session, WebPushSubscription};
use bson::{to_bson, to_document, Document};
use iso8601_timestamp::Timestamp;
use mongodb::options::FindOptions;
#[cfg(any(test, feature = "test-fixtures"))]
use mongodb::options::UpdateOptions;
use revolt_result::Result;

const COL: &str = "sessions";

#[async_trait]
impl AbstractSessions for MongoDb {
    /// Find session by id
    async fn fetch_session(&self, id: &str) -> Result<Session> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(UnknownUser))
    }

    /// Find sessions by user id
    async fn fetch_sessions(&self, user_id: &str) -> Result<Vec<Session>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "user_id": user_id
            }
        )
    }

    /// Find sessions by user ids
    async fn fetch_sessions_with_subscription(&self, user_ids: &[String]) -> Result<Vec<Session>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "user_id": {
                    "$in": user_ids
                },
                "subscription": {
                    "$exists": true
                },
                // Also matches a session with no `guest` key
                "guest": {
                    "$ne": true
                }
            }
        )
    }

    /// Fetch a session from the database by token
    async fn fetch_session_by_token(&self, token: &str) -> Result<Session> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "token": token
            }
        )?
        .ok_or_else(|| create_error!(InvalidSession))
    }

    /// Save session
    #[cfg(any(test, feature = "test-fixtures"))]
    async fn save_session(&self, session: &Session) -> Result<()> {
        self.col::<Session>(COL)
            .update_one(
                doc! {
                    "_id": &session.id
                },
                doc! {
                    "$set": to_document(session).map_err(|_| create_database_error!("to_document", COL))?,
                },
            )
            .with_options(UpdateOptions::builder().upsert(true).build())
            .await
            .map_err(|_| create_database_error!("upsert_one", COL))
            .map(|_| ())
    }

    /// Insert a new session
    async fn insert_session(&self, session: &Session) -> Result<()> {
        // Inserted as the document `save_session` writes. Handing the driver
        // the `Session` itself would store `last_seen` as a number, not the
        // string every other write stores.
        let document =
            to_document(session).map_err(|_| create_database_error!("to_document", COL))?;

        // A taken `_id`, or a taken token under its unique index, fails here
        self.col::<Document>(COL)
            .insert_one(document)
            .await
            .map_err(|_| create_database_error!("insert_one", COL))
            .map(|_| ())
    }

    /// Set the push subscription of a session
    async fn set_session_subscription(
        &self,
        session_id: &str,
        subscription: &WebPushSubscription,
    ) -> Result<bool> {
        let subscription =
            to_bson(subscription).map_err(|_| create_database_error!("to_bson", COL))?;

        // No upsert: a session that was deleted is not written again
        self.col::<Session>(COL)
            .update_one(
                doc! {
                    "_id": session_id
                },
                doc! {
                    "$set": {
                        "subscription": subscription
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Set the display name of a session of a user
    async fn rename_session(&self, session_id: &str, user_id: &str, name: &str) -> Result<bool> {
        // No upsert: a session that was deleted is not written again
        self.col::<Session>(COL)
            .update_one(
                doc! {
                    "_id": session_id,
                    "user_id": user_id
                },
                doc! {
                    "$set": {
                        "name": name
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Delete session
    async fn delete_session(&self, id: &str) -> Result<()> {
        self.col::<Session>(COL)
            .delete_one(doc! {
                "_id": id
            })
            .await
            .map_err(|_| create_database_error!("delete_one", COL))
            .map(|_| ())
    }

    /// Delete session
    async fn delete_all_sessions(&self, user_id: &str, ignore: Option<String>) -> Result<()> {
        let mut query = doc! {
            "user_id": user_id
        };

        if let Some(id) = ignore {
            query.insert(
                "_id",
                doc! {
                    "$ne": id
                },
            );
        }

        self.col::<Session>(COL)
            .delete_many(query)
            .await
            .map_err(|_| create_database_error!("delete_one", COL))
            .map(|_| ())
    }

    /// Remove push subscription for a session by session id
    async fn remove_push_subscription_by_session_id(&self, session_id: &str) -> Result<bool> {
        // Matched, not modified: a session with no subscription still exists
        self.col::<Session>(COL)
            .update_one(
                doc! {
                    "_id": session_id
                },
                doc! {
                    "$unset": {
                        "subscription": 1
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Remove push subscription for a session only if it still has the given endpoint
    async fn remove_push_subscription_if_endpoint(
        &self,
        session_id: &str,
        endpoint: &str,
    ) -> Result<()> {
        self.col::<Session>(COL)
            .update_one(
                doc! {
                    "_id": session_id,
                    "subscription.endpoint": endpoint
                },
                doc! {
                    "$unset": {
                        "subscription": 1
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    async fn update_session_last_seen(&self, session_id: &str, when: Timestamp) -> Result<()> {
        self.col::<Session>(COL)
            .update_one(
                doc! {
                    "_id": session_id
                },
                doc! {
                    "$set": {
                        "last_seen": to_bson(&when).unwrap()
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Remove the guest mark from every session of a user
    async fn clear_session_guest_marks(&self, user_id: &str) -> Result<u64> {
        // `$unset`: `save_session` writes a `$set` that leaves a `false`
        // mark out, so it can never take the key off a stored session
        self.col::<Session>(COL)
            .update_many(
                doc! {
                    "user_id": user_id,
                    "guest": true
                },
                doc! {
                    "$unset": {
                        "guest": ""
                    }
                },
            )
            .await
            .map(|result| result.modified_count)
            .map_err(|_| create_database_error!("update_many", COL))
    }

    /// Find sessions that carry the guest mark, in id order
    async fn fetch_guest_marked_sessions(&self, limit: usize) -> Result<Vec<Session>> {
        // Mongo treats `limit(0)` as "no limit"; zero rows were asked for
        if limit == 0 {
            return Ok(vec![]);
        }

        self.find_with_options::<_, Session>(
            COL,
            doc! {
                "guest": true
            },
            FindOptions::builder()
                .sort(doc! { "_id": 1_i32 })
                .limit(i64::try_from(limit).unwrap_or(i64::MAX))
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find", COL))
    }
}
