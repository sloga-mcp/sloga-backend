use bson::{to_document, Bson, Document};
use futures::StreamExt;
use mongodb::options::FindOptions;
use revolt_result::Result;

use crate::{FieldsRole, FieldsServer, PartialRole, PartialServer, Role, Server};
use crate::{IntoDocumentPath, MongoDb};

use super::AbstractServers;

static COL: &str = "servers";

#[async_trait]
impl AbstractServers for MongoDb {
    /// Insert a new server into database
    async fn insert_server(&self, server: &Server) -> Result<()> {
        query!(self, insert_one, COL, &server).map(|_| ())
    }

    /// Fetch a server by its id
    async fn fetch_server(&self, id: &str) -> Result<Server> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(NotFound))
    }

    /// Fetch a servers by their ids
    async fn fetch_servers<'a>(&self, ids: &'a [String]) -> Result<Vec<Server>> {
        Ok(self
            .col::<Server>(COL)
            .find(doc! {
                "_id": {
                    "$in": ids
                }
            })
            .await
            .map_err(|_| create_database_error!("find", "servers"))?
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

    async fn fetch_owned_servers(&self, user_id: &str) -> Result<Vec<Server>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "owner": user_id
            }
        )
    }

    /// Update a server with new information
    async fn update_server(
        &self,
        id: &str,
        partial: &PartialServer,
        remove: Vec<FieldsServer>,
    ) -> Result<()> {
        partial.refuse_protected_mode()?;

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

    /// Add a channel to the end of a server's stored channel list
    async fn push_server_channel(&self, server_id: &str, channel_id: &str) -> Result<()> {
        let result = self
            .col::<Document>(COL)
            .update_one(
                doc! { "_id": server_id },
                doc! { "$push": { "channels": channel_id } },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))?;

        if result.matched_count == 0 {
            return Err(create_error!(NotFound));
        }

        Ok(())
    }

    /// Delete a server by its id
    async fn delete_server(&self, id: &str) -> Result<()> {
        self.delete_associated_server_objects(id).await?;
        query!(self, delete_one_by_id, COL, id).map(|_| ())
    }

    /// Fetch a page of publicly discoverable servers plus the total match count
    async fn fetch_discoverable_servers(
        &self,
        query: Option<&str>,
        skip: u64,
        limit: i64,
    ) -> Result<(Vec<Server>, u64)> {
        // Sparse booleans: false is an absent field, so nsfw must be matched
        // with $ne, never {nsfw: false}.
        let mut filter = doc! {
            "discoverable": true,
            "nsfw": { "$ne": true }
        };

        if let Some(q) = query.filter(|q| !q.is_empty()) {
            // User input is regex-escaped so it can never inject regex syntax.
            let pattern = regex::escape(q);
            filter.insert(
                "$or",
                vec![
                    doc! { "name": { "$regex": &pattern, "$options": "i" } },
                    doc! { "description": { "$regex": &pattern, "$options": "i" } },
                ],
            );
        }

        let total = self
            .count_documents(COL, filter.clone())
            .await
            .map_err(|_| create_database_error!("count_documents", COL))?;

        let servers = self
            .find_with_options::<_, Server>(
                COL,
                filter,
                FindOptions::builder()
                    .sort(doc! { "_id": -1 })
                    .skip(skip)
                    .limit(limit)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        Ok((servers, total))
    }

    /// Fetch a page of servers with a pending discovery listing request
    async fn fetch_discovery_requests(&self, skip: u64, limit: i64) -> Result<Vec<Server>> {
        self.find_with_options::<_, Server>(
            COL,
            doc! {
                "discovery_requested": true,
                "discoverable": { "$ne": true }
            },
            FindOptions::builder()
                .sort(doc! { "_id": -1 })
                .skip(skip)
                .limit(limit)
                .build(),
        )
        .await
        .map_err(|_| create_database_error!("find", COL))
    }

    async fn fetch_server_ids_with_boost_counts(&self) -> Result<Vec<String>> {
        // `boost_count` is skip-serialized when None, but a recount always
        // writes a concrete number, so a stale-perk server has a stored
        // positive value — exactly the set this query serves.
        self.col::<Document>(COL)
            .distinct(
                "_id",
                doc! {
                    "boost_count": { "$gt": 0_i32 }
                },
            )
            .await
            .map(|values| {
                values
                    .into_iter()
                    .filter_map(|value| value.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .map_err(|_| create_database_error!("distinct", COL))
    }

    /// Insert a new role into server object
    async fn insert_role(&self, server_id: &str, role: &Role) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": server_id
                },
                doc! {
                    "$set": {
                        "roles.".to_owned() + role.id.as_str(): to_document(role)
                            .map_err(|_| create_database_error!("to_document", "role"))?
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", "server"))
    }

    /// Update an existing role on a server
    async fn update_role(
        &self,
        server_id: &str,
        role_id: &str,
        partial: &PartialRole,
        remove: Vec<FieldsRole>,
    ) -> Result<()> {
        query!(
            self,
            update_one_by_id,
            COL,
            server_id,
            partial,
            remove.iter().map(|x| x as &dyn IntoDocumentPath).collect(),
            "roles.".to_owned() + role_id + "."
        )
        .map(|_| ())
    }

    /// Delete a role from a server
    ///
    /// Also updates channels and members.
    async fn delete_role(&self, server_id: &str, role_id: &str) -> Result<()> {
        self.col::<Document>("server_members")
            .update_many(
                doc! {
                    "_id.server": server_id
                },
                doc! {
                    "$pull": {
                        "roles": &role_id
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_many", "server_members"))?;

        self.col::<Document>("channels")
            .update_many(
                doc! {
                    "server": server_id
                },
                doc! {
                    "$unset": {
                        "role_permissions.".to_owned() + role_id: 1_i32
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_many", "channels"))?;

        self.col::<Document>("servers")
            .update_one(
                doc! {
                    "_id": server_id
                },
                doc! {
                    "$unset": {
                        "roles.".to_owned() + role_id: 1_i32
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", "servers"))
    }
}

impl IntoDocumentPath for FieldsServer {
    fn as_path(&self) -> Option<&'static str> {
        Some(match self {
            FieldsServer::Banner => "banner",
            FieldsServer::Categories => "categories",
            FieldsServer::Description => "description",
            FieldsServer::Icon => "icon",
            FieldsServer::SystemMessages => "system_messages",
            FieldsServer::VoiceRegion => "voice_region",
            FieldsServer::AfkChannel => "afk_channel_id",
            FieldsServer::AfkTimeout => "afk_timeout",
            FieldsServer::GuestVoiceChannel => "guest_voice_channel",
        })
    }
}

impl IntoDocumentPath for FieldsRole {
    fn as_path(&self) -> Option<&'static str> {
        Some(match self {
            FieldsRole::Colour => "colour",
            FieldsRole::Icon => "icon",
        })
    }
}

impl MongoDb {
    pub async fn delete_associated_server_objects(&self, server_id: &str) -> Result<()> {
        // Find all channels
        let channels: Vec<String> = self
            .col::<Document>("channels")
            .find(doc! {
                "server": server_id
            })
            .await
            .map_err(|_| create_database_error!("find", "channels"))?
            .filter_map(|s| async {
                s.map(|d| d.get_str("_id").map(|s| s.to_string()).ok())
                    .ok()
                    .flatten()
            })
            .collect()
            .await;

        // Check if there are any attachments we need to delete.
        self.delete_bulk_messages(doc! {
            "channel": {
                "$in": &channels
            }
        })
        .await?;

        // Delete all emoji.
        self.col::<Document>("emojis")
            .update_many(
                doc! {
                    "parent.id": &server_id
                },
                doc! {
                    "$set": {
                        "parent": {
                            "type": "Detached"
                        }
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_many", "emojis"))?;

        // Delete all channels.
        self.col::<Document>("channels")
            .delete_many(doc! {
                "server": &server_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "channels"))?;

        // Delete any associated objects, e.g. unreads and invites.
        self.delete_associated_channel_objects(Bson::Document(doc! { "$in": &channels }))
            .await?;

        // Delete members and bans.
        for with in &["server_members", "server_bans"] {
            self.col::<Document>(with)
                .delete_many(doc! {
                    "_id.server": &server_id
                })
                .await
                .map_err(|_| create_database_error!("delete_many", with))?;
        }

        // Update many attachments with parent id.
        self.delete_many_attachments(doc! {
            "used_for.id": &server_id
        })
        .await?;

        // Delete polls and their ballots (messages are dropped wholesale
        // above, so the per-message cascade never runs on this path). Poll
        // docs carry `server`; ballots carry `channel`, and the channel
        // list above includes threads (they carry `server` too).
        self.col::<Document>("poll_votes")
            .delete_many(doc! {
                "channel": {
                    "$in": &channels
                }
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "poll_votes"))?;

        self.col::<Document>("polls")
            .delete_many(doc! {
                "server": &server_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "polls"))?;

        // Delete soft-res sheets and their reserve rows (same wholesale
        // rule as polls: the per-message cascade never runs on this
        // path). Reuses the one cascade implementation rather than
        // inlining a second copy that could drift.
        crate::AbstractSoftRes::delete_softres_for_server(self, server_id).await?;

        // Delete scheduled messages targeting the server's channels so they
        // don't sit as pending rows that can only fail at fire time. Rows
        // carry `server`, so this also covers thread-targeted rows.
        self.col::<Document>("scheduled_messages")
            .delete_many(doc! {
                "server": &server_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "scheduled_messages"))?;

        // Delete server-scoped slash commands (global commands untouched;
        // a deleted server must not linger in bots' command lists forever).
        self.col::<Document>("application_commands")
            .delete_many(doc! {
                "server": &server_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "application_commands"))?;

        // Delete the server's audit log. Entries carry `server`; there is no
        // separate trait op for this, the cascade lives here only.
        self.col::<Document>("server_audit_log")
            .delete_many(doc! {
                "server": &server_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "server_audit_log"))?;

        Ok(())
    }
}

/// Server-delete cascade of `server_audit_log`.
///
/// MongoDB only: this must run under `TEST_DB=MONGODB`. The cascade is a raw
/// `delete_many` in `MongoDb::delete_associated_server_objects`, and the
/// Reference driver's `delete_server` removes only the server row (it does not
/// cascade at all), so under `TEST_DB=REFERENCE` the test returns early and
/// proves nothing.
#[cfg(test)]
mod tests {
    use bson::{doc, Document};

    const SERVER_A: &str = "01AUDITSERVERA000000000000";
    const SERVER_B: &str = "01AUDITSERVERB000000000000";

    #[tokio::test]
    async fn delete_associated_server_objects_drops_that_servers_audit_log_only() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            // Raw documents on purpose: the cascade filters on the stored
            // `server` field, independent of the entry model.
            let audit_log = mongo.col::<Document>("server_audit_log");
            for (id, server) in [
                ("01AUDITENTRYA1000000000000", SERVER_A),
                ("01AUDITENTRYA2000000000000", SERVER_A),
                ("01AUDITENTRYB1000000000000", SERVER_B),
            ] {
                audit_log
                    .insert_one(doc! {
                        "_id": id,
                        "server": server,
                        "action": "member_kick",
                    })
                    .await
                    .expect("seed server_audit_log");
            }

            // Control: both of A's entries are present before the cascade.
            assert_eq!(
                audit_log
                    .count_documents(doc! { "server": SERVER_A })
                    .await
                    .unwrap(),
                2
            );

            mongo
                .delete_associated_server_objects(SERVER_A)
                .await
                .expect("delete_associated_server_objects");

            assert_eq!(
                audit_log
                    .count_documents(doc! { "server": SERVER_A })
                    .await
                    .unwrap(),
                0
            );

            let survivors: Vec<String> = audit_log
                .distinct("_id", doc! {})
                .await
                .unwrap()
                .into_iter()
                .filter_map(|id| id.as_str().map(str::to_string))
                .collect();
            assert_eq!(survivors, vec!["01AUDITENTRYB1000000000000".to_string()]);
        });
    }
}
