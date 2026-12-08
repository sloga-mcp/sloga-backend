use ::mongodb::options::{
    Collation, CollationStrength, FindOneAndUpdateOptions, FindOneOptions, FindOptions,
    ReturnDocument,
};
use bson::{to_bson, to_raw_document_buf, Bson, Document};
use futures::StreamExt;
use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::DocumentId;
use crate::IntoDocumentPath;
use crate::MongoDb;
use crate::{DmGuard, FieldsUser, PartialUser, RelationshipStatus, User};

use super::AbstractUsers;

static COL: &str = "users";

#[async_trait]
impl AbstractUsers for MongoDb {
    /// Insert a new user into the database
    async fn insert_user(&self, user: &User) -> Result<()> {
        query!(self, insert_one, COL, &user).map(|_| ())
    }

    /// Fetch a user from the database
    async fn fetch_user(&self, id: &str) -> Result<User> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(NotFound))
    }

    /// Fetch a user from the database by their username
    async fn fetch_user_by_username(&self, username: &str, discriminator: &str) -> Result<User> {
        query!(
            self,
            find_one_with_options,
            COL,
            doc! {
                "username": username,
                "discriminator": discriminator
            },
            FindOneOptions::builder()
                .collation(
                    Collation::builder()
                        .locale("en")
                        .strength(CollationStrength::Secondary)
                        .build(),
                )
                .build()
        )?
        .ok_or_else(|| create_error!(NotFound))
    }

    /// Fetch multiple users by their ids
    async fn fetch_users<'a>(&self, ids: &'a [String]) -> Result<Vec<User>> {
        Ok(self
            .col::<User>(COL)
            .find(doc! {
                "_id": {
                    "$in": ids
                }
            })
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async {
                if cfg!(debug_assertions) {
                    Some(s.unwrap())
                } else {
                    s.ok()
                }
            })
            .collect()
            .await)
    }

    /// Fetch every user with at least one stored badge bit, positive bitfield only
    async fn fetch_badged_users(&self) -> Result<Vec<User>> {
        // `$gt: 0` carries three loads, each in the fail-closed direction:
        //
        //  * `badges` is sparse — `Option<i32>` with `skip_serializing_if =
        //    Option::is_none`, so a user with no badges has NO `badges` field.
        //    A bare `{"badges": {"$ne": 0}}` MATCHES those absent-field
        //    documents (a missing field compares as null, and null != 0) — the
        //    same class of bug as the sparse-boolean directory regression noted
        //    in `delta/src/routes/discover/servers_list.rs`. A missing field is
        //    not > 0, and BSON comparison operators are type-bracketed, so
        //    `$gt` rejects an explicit null too.
        //  * A NEGATIVE bitfield is excluded at the source: -1 sign-extends to
        //    0xFFFFFFFF in a caller's `as u32` bit test, which has EVERY badge
        //    bit set, including FoundingStreamer.
        //  * `$gt: 0` is the shape a future
        //    `partialFilterExpression: {badges: {$gt: 0}}` index could serve;
        //    `$nin` is not provably a subset of one. That index is tracked
        //    separately and is deliberately NOT added here.
        //
        // No bit filtering here on purpose: `$bits*` operators cannot use an
        // index, so the caller bitmask-tests this (small) set in Rust.
        let projection: bson::Document = super::BADGED_USER_FIELDS
            .iter()
            .map(|field| (field.to_string(), Bson::Int32(1)))
            .collect();

        self.find_with_options::<_, User>(
            COL,
            doc! {
                "badges": { "$gt": 0 }
            },
            FindOptions::builder()
                .sort(doc! { "_id": -1 })
                .projection(projection)
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find", COL))
    }

    /// Fetch all discriminators in use for a username
    async fn fetch_discriminators_in_use(&self, username: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct UserDocument {
            discriminator: String,
        }

        Ok(self
            .col::<UserDocument>(COL)
            .find(doc! {
                "username": username
            })
            .with_options(
                FindOptions::builder()
                    .collation(
                        Collation::builder()
                            .locale("en")
                            .strength(CollationStrength::Secondary)
                            .build(),
                    )
                    .projection(doc! { "_id": 0, "discriminator": 1 })
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .collect::<Vec<UserDocument>>()
            .await
            .into_iter()
            .map(|user| user.discriminator)
            .collect::<Vec<String>>())
    }

    /// Fetch ids of users that both users are friends with
    async fn fetch_mutual_user_ids(&self, user_a: &str, user_b: &str) -> Result<Vec<String>> {
        Ok(self
            .col::<DocumentId>(COL)
            .find(doc! {
                "$and": [
                    { "relations": { "$elemMatch": { "_id": &user_a, "status": "Friend" } } },
                    { "relations": { "$elemMatch": { "_id": &user_b, "status": "Friend" } } }
                ]
            })
            .with_options(FindOptions::builder().projection(doc! { "_id": 1 }).build())
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .map(|user| user.id)
            .collect()
            .await)
    }

    /// Fetch ids of channels that both users are in
    async fn fetch_mutual_channel_ids(&self, user_a: &str, user_b: &str) -> Result<Vec<String>> {
        Ok(self
            .col::<DocumentId>("channels")
            .find(doc! {
                "channel_type": {
                    "$in": ["Group", "DirectMessage"]
                },
                "recipients": {
                    "$all": [ user_a, user_b ]
                }
            })
            .with_options(FindOptions::builder().projection(doc! { "_id": 1 }).build())
            .await
            .map_err(|_| create_database_error!("find", "channels"))?
            .filter_map(|s| async { s.ok() })
            .map(|user| user.id)
            .collect()
            .await)
    }

    /// Fetch ids of servers that both users share
    async fn fetch_mutual_server_ids(&self, user_a: &str, user_b: &str) -> Result<Vec<String>> {
        Ok(self
            .col::<DocumentId>("server_members")
            .aggregate(vec![
                doc! {
                    "$match": {
                        "_id.user": user_a
                    }
                },
                doc! {
                    "$lookup": {
                        "from": "server_members",
                        "as": "members",
                        "let": {
                            "server": "$_id.server"
                        },
                        "pipeline": [
                            {
                                "$match": {
                                    "$expr": {
                                        "$and": [
                                            { "$eq": [ "$_id.user", user_b ] },
                                            { "$eq": [ "$_id.server", "$$server" ] }
                                        ]
                                    }
                                }
                            }
                        ]
                    }
                },
                doc! {
                    "$match": {
                        "members": {
                            "$size": 1_i32
                        }
                    }
                },
                doc! {
                    "$project": {
                        "_id": "$_id.server"
                    }
                },
            ])
            .await
            .map_err(|_| create_database_error!("aggregate", "server_members"))?
            .filter_map(|s| async { s.ok() })
            .filter_map(|doc| async move { doc.get_str("_id").map(|id| id.to_string()).ok() })
            .collect()
            .await)
    }

    /// Update a user by their id given some data
    async fn update_user(
        &self,
        id: &str,
        partial: &PartialUser,
        remove: Vec<FieldsUser>,
    ) -> Result<()> {
        if remove.contains(&FieldsUser::StatusText) && partial.status.is_some() {
            // stupid-ass workaround to fix mongo conflicting the same item
            let _: Result<()> = query!(
                self,
                update_one_by_id,
                COL,
                id,
                PartialUser {
                    ..Default::default()
                },
                remove.iter().map(|x| x as &dyn IntoDocumentPath).collect(),
                None
            )
            .map(|_| ());

            query!(self, update_one_by_id, COL, id, partial, vec![], None).map(|_| ())
        } else {
            query!(
                self,
                update_one_by_id,
                COL,
                id,
                partial,
                remove.iter().map(|x| x as &dyn IntoDocumentPath).collect(),
                None
            )
            .map(|_| ())
        }
    }

    /// Set relationship with another user
    ///
    /// This should use pull_relationship if relationship is None.
    async fn set_relationship(
        &self,
        user_id: &str,
        target_id: &str,
        relationship: &RelationshipStatus,
        note: Option<&str>,
    ) -> Result<()> {
        if let RelationshipStatus::None = relationship {
            return self.pull_relationship(user_id, target_id).await;
        }

        // Entry is built by hand, not serde: keep in sync with Relationship
        let mut entry = doc! {
            "_id": target_id,
            "status": format!("{relationship:?}")
        };

        if let Some(note) = note {
            entry.insert("note", note);
        }

        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id
                },
                vec![doc! {
                    "$set": {
                        "relations": {
                            "$concatArrays": [
                                {
                                    "$ifNull": [
                                        {
                                            "$filter": {
                                                "input": "$relations",
                                                "cond": {
                                                    "$ne": [
                                                        "$$this._id",
                                                        target_id
                                                    ]
                                                }
                                            }
                                        },
                                        []
                                    ]
                                },
                                [entry]
                            ]
                        }
                    }
                }],
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", "user"))
    }

    /// Remove relationship with another user
    async fn pull_relationship(&self, user_id: &str, target_id: &str) -> Result<()> {
        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id
                },
                doc! {
                    "$pull": {
                        "relations": {
                            "_id": target_id
                        }
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Delete a user by their id
    async fn delete_user(&self, id: &str) -> Result<()> {
        query!(self, delete_one_by_id, COL, id).map(|_| ())
    }

    /// Removes all relationships with the user from the list of users
    async fn clear_user_relationships(&self, target_id: &str, user_ids: Vec<String>) -> Result<()> {
        self.col::<User>(COL)
            .update_many(
                doc! { "_id": { "$in": user_ids } },
                doc! {
                    "$pull": {
                        "relations": {
                            "_id": target_id.to_string()
                        }
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("bulk_write", COL))
    }

    /// Fetch the user whose supporter payer hashes contain the given hash
    async fn fetch_user_by_payer_hmac(&self, hmac: &str) -> Result<Option<User>> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "supporter.payer_hmacs": hmac
            }
        )
    }

    /// Fetch all users with a referral count of at least `n`
    async fn fetch_users_with_referral_count_at_least(&self, n: i32) -> Result<Vec<User>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "referral_count": {
                    "$gte": n
                }
            }
        )
    }

    /// Fetch all users welcomed between the given timestamps (in milliseconds)
    async fn fetch_users_welcomed_between(&self, from_ms: i64, to_ms: i64) -> Result<Vec<User>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "welcomed_at": {
                    "$gte": from_ms,
                    "$lt": to_ms
                }
            }
        )
    }

    /// Fetch all users whose monthly supporter status ends between the given
    /// timestamps (in milliseconds)
    async fn fetch_users_monthly_until_between(
        &self,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<User>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "supporter.monthly_until": {
                    "$gte": from_ms,
                    "$lt": to_ms
                }
            }
        )
    }

    /// Fetch all users with a pending referral
    async fn fetch_users_with_referral_pending(&self) -> Result<Vec<User>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "referral_pending": true
            }
        )
    }

    /// Claim a payer hash for a user
    async fn claim_payer_hmac(&self, user_id: &str, hmac: &str) -> Result<Vec<String>> {
        ensure_supporter(self, user_id).await?;

        // Add to this user first, so a missing user never costs anyone else the hash
        let result = self
            .col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id
                },
                doc! {
                    "$addToSet": {
                        "supporter.payer_hmacs": hmac
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))?;

        if result.matched_count == 0 {
            return Err(create_error!(NotFound));
        }

        let losers: Vec<String> = self
            .col::<DocumentId>(COL)
            .find(doc! {
                "supporter.payer_hmacs": hmac,
                "_id": {
                    "$ne": user_id
                }
            })
            .with_options(FindOptions::builder().projection(doc! { "_id": 1 }).build())
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .map(|user| user.id)
            .collect()
            .await;

        if !losers.is_empty() {
            self.col::<User>(COL)
                .update_many(
                    doc! {
                        "_id": {
                            "$in": &losers
                        }
                    },
                    doc! {
                        "$pull": {
                            "supporter.payer_hmacs": hmac
                        }
                    },
                )
                .await
                .map_err(|_| create_database_error!("update_many", COL))?;
        }

        Ok(losers)
    }

    /// Set a user's supporter totals
    async fn set_supporter_totals(
        &self,
        user_id: &str,
        lifetime_usd_cents: i64,
        monthly_until: Option<i64>,
    ) -> Result<()> {
        ensure_supporter(self, user_id).await?;

        let update = if let Some(monthly_until) = monthly_until {
            doc! {
                "$set": {
                    "supporter.lifetime_usd_cents": lifetime_usd_cents,
                    "supporter.monthly_until": monthly_until
                }
            }
        } else {
            doc! {
                "$set": {
                    "supporter.lifetime_usd_cents": lifetime_usd_cents
                },
                "$unset": {
                    "supporter.monthly_until": 1_i32
                }
            }
        };

        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id
                },
                update,
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))
            .and_then(|result| {
                if result.matched_count == 0 {
                    Err(create_error!(NotFound))
                } else {
                    Ok(())
                }
            })
    }

    /// Set whether a user's supporter badges are shown
    async fn set_supporter_show_badges(&self, user_id: &str, show: bool) -> Result<()> {
        ensure_supporter(self, user_id).await?;

        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id
                },
                doc! {
                    "$set": {
                        "supporter.show_badges": show
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))
            .and_then(|result| {
                if result.matched_count == 0 {
                    Err(create_error!(NotFound))
                } else {
                    Ok(())
                }
            })
    }

    /// Set a user's DM guard
    async fn claim_dm_guard(
        &self,
        user_id: &str,
        guard: &DmGuard,
        rearm_before: Timestamp,
    ) -> Result<bool> {
        // Same encoding as a typed insert, so the stored guard looks the
        // same whichever path wrote it
        let guard = to_raw_document_buf(guard)
            .ok()
            .and_then(|raw| raw.to_document().ok())
            .ok_or_else(|| create_database_error!("to_document", COL))?;

        // `cleared_at` is Int64 milliseconds when written by a typed insert or
        // the ops here, but an ISO string when written by `update_user`, and
        // `$lt` never matches across BSON types, so compare against both
        let rearm_iso =
            to_bson(&rearm_before).map_err(|_| create_database_error!("to_bson", COL))?;

        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "$or": [
                        { "dm_guard": null },
                        { "dm_guard.cleared_at": { "$lt": timestamp_ms(&rearm_before) } },
                        { "dm_guard.cleared_at": { "$lt": rearm_iso } }
                    ]
                },
                doc! {
                    "$set": {
                        "dm_guard": guard
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Lift the DM pause of the guard filed under `report_id`
    async fn clear_dm_guard_pause(
        &self,
        user_id: &str,
        report_id: &str,
        at: Timestamp,
    ) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "dm_guard.report_id": report_id
                },
                doc! {
                    "$set": {
                        "dm_guard.paused": false,
                        "dm_guard.cleared_at": timestamp_ms(&at)
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Remove the DM guard filed under `report_id`
    async fn release_dm_guard(&self, user_id: &str, report_id: &str) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "dm_guard.report_id": report_id
                },
                doc! {
                    "$unset": {
                        "dm_guard": 1_i32
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Fetch unguarded, unflagged human users created since `cutoff_id`,
    /// guests left out
    async fn fetch_users_created_since(&self, cutoff_id: &str) -> Result<Vec<User>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "_id": {
                    "$gte": cutoff_id
                },
                "bot": null,
                "privileged": {
                    "$ne": true
                },
                "$or": [
                    { "flags": null },
                    { "flags": 0_i32 }
                ],
                "dm_guard": null,
                "guest": null
            }
        )
    }

    /// Count the guests of a server whose time has not run out
    ///
    /// The `guest_server` index serves the server match; the expiry is
    /// checked on the guests it finds.
    async fn count_guests_in_server(&self, server_id: &str) -> Result<u64> {
        let mut filter = guest_live_filter(&Timestamp::now_utc())?;
        filter.insert("guest.server", server_id);

        self.col::<Document>(COL)
            .count_documents(filter)
            .await
            .map_err(|_| create_database_error!("count_documents", COL))
    }

    /// Stop accepting a guest of `server_id` from `now` on
    ///
    /// `$min` never raises the expiry. A number sorts below a string, so it
    /// also replaces an expiry stored as an ISO string.
    async fn expire_guest_in_server(
        &self,
        user_id: &str,
        server_id: &str,
        now: Timestamp,
    ) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "guest.server": server_id
                },
                doc! {
                    "$min": {
                        "guest.expires_at": timestamp_ms(&now)
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// The same for every guest of a server: one update through the
    /// `guest_server` index
    async fn expire_guests_of_server(&self, server_id: &str, now: Timestamp) -> Result<u64> {
        self.col::<User>(COL)
            .update_many(
                doc! {
                    "guest.server": server_id
                },
                doc! {
                    "$min": {
                        "guest.expires_at": timestamp_ms(&now)
                    }
                },
            )
            .await
            .map(|result| result.matched_count)
            .map_err(|_| create_database_error!("update_many", COL))
    }

    /// Fetch the ids of up to `limit` guests of a server (`guest_server`
    /// index)
    async fn fetch_guest_ids_of_server(
        &self,
        server_id: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        // A limit of 0 means "no limit" to MongoDB
        if limit == 0 {
            return Ok(vec![]);
        }

        Ok(self
            .col::<DocumentId>(COL)
            .find(doc! {
                "guest.server": server_id
            })
            .with_options(
                FindOptions::builder()
                    .projection(doc! { "_id": 1 })
                    .sort(doc! { "_id": 1_i32 })
                    .limit(limit_i64(limit))
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .map(|user| user.id)
            .collect()
            .await)
    }

    /// Claim one guest for removal, whatever its expiry
    ///
    /// With `server_id` the server match is part of both claim filters, so
    /// a guest of another server is never written to.
    async fn claim_guest_purge(
        &self,
        user_id: &str,
        server_id: Option<&str>,
        now: Timestamp,
        cause: &str,
        actor: Option<&str>,
    ) -> Result<Option<User>> {
        let mut scope = any_guest_filter();
        if let Some(server_id) = server_id {
            scope.insert("guest.server", server_id);
        }

        claim_guest_purge_where(self, user_id, &now, scope, cause, actor).await
    }

    /// Read up to `limit` candidates through the `guest_expires_at` index,
    /// then claim each with filtered `findOneAndUpdate`s that repeat the
    /// whole claimable predicate. Only the call whose update matched gets the
    /// guest back, so two concurrent claimers never both return it; a loser
    /// simply returns fewer.
    async fn claim_expired_guests(
        &self,
        now: Timestamp,
        limit: usize,
        ignore_expiry: bool,
    ) -> Result<Vec<User>> {
        if limit == 0 {
            return Ok(vec![]);
        }

        // Both shapes name `guest.expires_at`, which is what lets the sparse
        // index serve them; `guest: { $exists: true }` would not
        let scope = if ignore_expiry {
            any_guest_filter()
        } else {
            guest_expired_filter(&now)?
        };
        let unclaimed_or_stale = guest_purge_open_filter(&now)?;
        let candidate_scope = scope.clone();

        let candidates: Vec<String> = self
            .col::<DocumentId>(COL)
            .find(doc! {
                "guest.upgrading": null,
                "$and": [candidate_scope, unclaimed_or_stale]
            })
            .with_options(
                FindOptions::builder()
                    .projection(doc! { "_id": 1 })
                    .sort(doc! { "guest.expires_at": 1_i32, "_id": 1_i32 })
                    .limit(limit_i64(limit))
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .map(|user| user.id)
            .collect()
            .await;

        let mut claimed = Vec::with_capacity(candidates.len());
        for id in candidates {
            let won = claim_guest_purge_where(
                self,
                &id,
                &now,
                scope.clone(),
                super::GUEST_PURGE_CAUSE_EXPIRED,
                None,
            )
            .await?;

            if let Some(user) = won {
                claimed.push(user);
            }
        }

        Ok(claimed)
    }

    /// Add to the count of messages a purge has deleted, under its claim
    async fn add_guest_purge_progress(
        &self,
        user_id: &str,
        claimed_at: Timestamp,
        deleted: u32,
    ) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                guest_purge_fenced_filter(user_id, &claimed_at)?,
                doc! {
                    "$inc": {
                        "guest_purge.deleted": i64::from(deleted)
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// One filtered delete: only a guest row under this exact claim goes
    async fn delete_guest_user(&self, user_id: &str, claimed_at: Timestamp) -> Result<bool> {
        self.col::<User>(COL)
            .delete_one(guest_purge_fenced_filter(user_id, &claimed_at)?)
            .await
            .map(|result| result.deleted_count == 1)
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    /// Remember that a guest reacted to a message
    ///
    /// One filtered update: the row matches when the message is listed
    /// already or the list still has room, and `$addToSet` never adds a
    /// message twice.
    async fn record_guest_reaction(
        &self,
        user_id: &str,
        message_id: &str,
        cap: usize,
    ) -> Result<bool> {
        let cap = limit_i64(cap);

        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "guest.expires_at": { "$exists": true },
                    "guest_purge": null,
                    "$or": [
                        { "guest_reacted": message_id },
                        {
                            "$expr": {
                                "$lt": [
                                    { "$size": { "$ifNull": ["$guest_reacted", []] } },
                                    cap
                                ]
                            }
                        }
                    ]
                },
                doc! {
                    "$addToSet": {
                        "guest_reacted": message_id
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Mark a guest as being upgraded
    ///
    /// The purge claims need `guest.upgrading` unset and this needs
    /// `guest_purge` unset, each in one filtered write on the same row, so
    /// only one of them can apply.
    async fn claim_guest_upgrade(&self, user_id: &str, now: Timestamp) -> Result<bool> {
        let now_iso = timestamp_iso(&now)?;

        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "guest.upgrading": null,
                    "guest_purge": null,
                    "$or": [
                        { "guest.expires_at": { "$gt": timestamp_ms(&now) } },
                        { "guest.expires_at": { "$gt": now_iso } }
                    ]
                },
                doc! {
                    "$set": {
                        "guest.upgrading": timestamp_ms(&now)
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Take the upgrade mark off again
    async fn rollback_guest_upgrade(&self, user_id: &str) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "guest.upgrading": { "$ne": null }
                },
                doc! {
                    "$unset": {
                        "guest.upgrading": ""
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Turn a marked guest into an ordinary user
    async fn finish_guest_upgrade(&self, user_id: &str, at: Timestamp) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "guest.upgrading": { "$ne": null }
                },
                doc! {
                    "$unset": {
                        "guest": "",
                        "guest_purge": "",
                        "guest_reacted": ""
                    },
                    "$set": {
                        "upgraded_at": timestamp_ms(&at)
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Finish an upgrade from under a held purge claim
    ///
    /// One filtered update on the fence the purge's progress and delete use,
    /// so it and the delete can never both apply.
    async fn finish_guest_upgrade_claimed(
        &self,
        user_id: &str,
        claimed_at: Timestamp,
        at: Timestamp,
    ) -> Result<bool> {
        self.col::<User>(COL)
            .update_one(
                guest_purge_fenced_filter(user_id, &claimed_at)?,
                doc! {
                    "$unset": {
                        "guest": "",
                        "guest_purge": "",
                        "guest_reacted": ""
                    },
                    "$set": {
                        "upgraded_at": timestamp_ms(&at)
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Fetch up to `limit` guests carrying the upgrade mark
    ///
    /// `guest.expires_at: { $exists: true }` is true of every guest and of
    /// nobody else, and it is the one part of this filter an index covers:
    /// the sparse `guest_expires_at` index, which holds exactly the guests.
    /// The sort follows the same index. The mark itself is checked on the
    /// guests found.
    async fn fetch_guests_mid_upgrade(&self, limit: usize) -> Result<Vec<User>> {
        if limit == 0 {
            return Ok(vec![]);
        }

        self.find_with_options::<_, User>(
            COL,
            doc! {
                "guest.expires_at": { "$exists": true },
                "guest.upgrading": { "$ne": null }
            },
            FindOptions::builder()
                .sort(doc! { "guest.expires_at": 1_i32, "_id": 1_i32 })
                .limit(limit_i64(limit))
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find", COL))
    }

    /// Fetch up to `limit` unexpired guests after `after_id`
    ///
    /// Both expiry ranges are on `guest.expires_at`, so the sparse
    /// `guest_expires_at` index bounds the read to the guests.
    async fn fetch_live_guests(&self, after_id: Option<&str>, limit: usize) -> Result<Vec<User>> {
        if limit == 0 {
            return Ok(vec![]);
        }

        let mut filter = guest_live_filter(&Timestamp::now_utc())?;
        if let Some(after_id) = after_id {
            filter.insert("_id", doc! { "$gt": after_id });
        }

        self.find_with_options::<_, User>(
            COL,
            filter,
            FindOptions::builder()
                .sort(doc! { "_id": 1_i32 })
                .limit(limit_i64(limit))
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find", COL))
    }
}

/// A timestamp as `to_bson` and `update_user` store it: an ISO string
fn timestamp_iso(at: &Timestamp) -> Result<Bson> {
    to_bson(at).map_err(|_| create_database_error!("to_bson", COL))
}

/// A row limit as the driver takes it
fn limit_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// Any guest row. Named by `guest.expires_at`, which every guest has: it is
/// the indexed field, and unlike `guest: { $exists: true }` it cannot match a
/// row whose `guest` is an explicit null.
fn any_guest_filter() -> Document {
    doc! {
        "guest.expires_at": { "$exists": true }
    }
}

/// A guest whose time is up at `now`.
///
/// `guest.expires_at` is Int64 milliseconds when written by a typed insert
/// or the ops here, but an ISO string when written through `update_user`,
/// and a comparison never matches across BSON types, so both are compared.
/// The ISO strings are fixed-width, so they sort by time.
fn guest_expired_filter(now: &Timestamp) -> Result<Document> {
    let now_iso = timestamp_iso(now)?;
    Ok(doc! {
        "$or": [
            { "guest.expires_at": { "$lte": timestamp_ms(now) } },
            { "guest.expires_at": { "$lte": now_iso } }
        ]
    })
}

/// A guest whose time is not up at `now`, in either stored encoding
fn guest_live_filter(now: &Timestamp) -> Result<Document> {
    let now_iso = timestamp_iso(now)?;
    Ok(doc! {
        "$or": [
            { "guest.expires_at": { "$gt": timestamp_ms(now) } },
            { "guest.expires_at": { "$gt": now_iso } }
        ]
    })
}

/// A purge claim that is stale at `now`, in either stored encoding
fn guest_purge_stale_filter(now: &Timestamp) -> Result<Document> {
    let cutoff = super::guest_purge_cutoff(*now);
    let cutoff_iso = timestamp_iso(&cutoff)?;
    Ok(doc! {
        "$or": [
            { "guest_purge.claimed_at": { "$lte": timestamp_ms(&cutoff) } },
            { "guest_purge.claimed_at": { "$lte": cutoff_iso } }
        ]
    })
}

/// No purge claim, or a stale one: what the candidate read of
/// `claim_expired_guests` looks for
fn guest_purge_open_filter(now: &Timestamp) -> Result<Document> {
    let cutoff = super::guest_purge_cutoff(*now);
    let cutoff_iso = timestamp_iso(&cutoff)?;
    Ok(doc! {
        "$or": [
            { "guest_purge": null },
            { "guest_purge.claimed_at": { "$lte": timestamp_ms(&cutoff) } },
            { "guest_purge.claimed_at": { "$lte": cutoff_iso } }
        ]
    })
}

/// The filter of one purge claim: this row, in `scope` (any guest, a guest
/// of one server, or an expired one), not being upgraded, and in the claim
/// state `claim` names
fn guest_purge_claim_filter(user_id: &str, scope: Document, claim: Document) -> Document {
    doc! {
        "_id": user_id,
        "guest.upgrading": null,
        "$and": [scope, claim]
    }
}

/// A guest row still under the purge claim stamped `claimed_at`
fn guest_purge_fenced_filter(user_id: &str, claimed_at: &Timestamp) -> Result<Document> {
    let claimed_iso = timestamp_iso(&super::guest_stamp(*claimed_at))?;
    Ok(doc! {
        "_id": user_id,
        "guest.expires_at": { "$exists": true },
        "guest.upgrading": null,
        "guest_purge.claimed_at": { "$in": [timestamp_ms(claimed_at), claimed_iso] }
    })
}

/// One purge claim on one row, as two filtered writes that each repeat the
/// whole predicate: first for an unclaimed row, then for one whose claim is
/// stale. A new claim writes its cause and actor; a stale one keeps what it
/// has and only gets the new stamp. Both lower the expiry to `now`.
async fn claim_guest_purge_where(
    db: &MongoDb,
    user_id: &str,
    now: &Timestamp,
    scope: Document,
    cause: &str,
    actor: Option<&str>,
) -> Result<Option<User>> {
    // Whole milliseconds, the fence the fenced ops compare against
    let stamp = timestamp_ms(now);

    let mut purge = doc! {
        "claimed_at": stamp.clone(),
        "cause": cause,
        "deleted": 0_i64
    };
    if let Some(actor) = actor {
        purge.insert("actor", actor);
    }

    let unclaimed = doc! {
        "guest_purge": null
    };
    let fresh = db
        .col::<User>(COL)
        .find_one_and_update(
            guest_purge_claim_filter(user_id, scope.clone(), unclaimed),
            doc! {
                "$set": {
                    "guest_purge": purge
                },
                "$min": {
                    "guest.expires_at": stamp.clone()
                }
            },
        )
        .with_options(
            FindOneAndUpdateOptions::builder()
                .return_document(ReturnDocument::After)
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find_one_and_update", COL))?;

    if fresh.is_some() {
        return Ok(fresh);
    }

    let stale = guest_purge_stale_filter(now)?;
    db.col::<User>(COL)
        .find_one_and_update(
            guest_purge_claim_filter(user_id, scope, stale),
            doc! {
                "$set": {
                    "guest_purge.claimed_at": stamp.clone()
                },
                "$min": {
                    "guest.expires_at": stamp
                }
            },
        )
        .with_options(
            FindOneAndUpdateOptions::builder()
                .return_document(ReturnDocument::After)
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find_one_and_update", COL))
}

/// A timestamp as a typed write stores it: Int64 unix milliseconds
fn timestamp_ms(at: &Timestamp) -> Bson {
    Bson::Int64(
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64,
    )
}

/// Create an empty `supporter` for the user if they have none yet
async fn ensure_supporter(db: &MongoDb, user_id: &str) -> Result<()> {
    db.col::<User>(COL)
        .update_one(
            doc! {
                "_id": user_id,
                "supporter": {
                    "$exists": false
                }
            },
            doc! {
                "$set": {
                    "supporter": {
                        "lifetime_usd_cents": 0_i64,
                        "show_badges": true
                    }
                }
            },
        )
        .await
        .map(|_| ())
        .map_err(|_| create_database_error!("update_one", COL))
}

impl IntoDocumentPath for FieldsUser {
    fn as_path(&self) -> Option<&'static str> {
        Some(match self {
            FieldsUser::Avatar => "avatar",
            FieldsUser::ProfileBackground => "profile.background",
            FieldsUser::ProfileContent => "profile.content",
            FieldsUser::ProfileLinks => "profile.links",
            FieldsUser::StatusPresence => "status.presence",
            FieldsUser::StatusActivity => "status.activity",
            FieldsUser::StatusText => "status.text",
            FieldsUser::DisplayName => "display_name",
            FieldsUser::Pronouns => "pronouns",
            FieldsUser::Connections => "connections",
            FieldsUser::NameStyle => "name_style",
            FieldsUser::CustomBadge => "custom_badge",
            FieldsUser::Suspension => "suspended_until",
            FieldsUser::Supporter => "supporter",
            FieldsUser::ReferralPending => "referral_pending",
            FieldsUser::WelcomedAt => "welcomed_at",
            FieldsUser::ReferralCount => "referral_count",
            FieldsUser::DmGuard => "dm_guard",
            FieldsUser::None => "none",
            FieldsUser::Cipher => "cipher",
        })
    }
}
