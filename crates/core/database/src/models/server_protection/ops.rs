use revolt_result::Result;

use crate::ServerProtection;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

#[async_trait]
pub trait AbstractServerProtection: Sync + Send {
    /// Fetch the protection row of a server. `None` = the server has none;
    /// any other failure is an error
    async fn fetch_server_protection(&self, server_id: &str) -> Result<Option<ServerProtection>>;
}

#[cfg(test)]
pub(crate) mod server_protection_tests {
    use iso8601_timestamp::{Duration, Timestamp};

    use crate::{ChannelEntitlementSource, Database, ServerProtection, ServerProtectionState};

    /// A row in `state`, with everything else as a grant writes it
    pub(crate) fn protection(server_id: &str, state: ServerProtectionState) -> ServerProtection {
        ServerProtection {
            id: server_id.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            tank_id: None,
            slot_cap: 10,
            device_cap: 5,
            state,
            granted_by: "01ADMIN".to_string(),
            txn_serial: 0,
            // Whole milliseconds, as Mongo stores them
            created_at: Timestamp::UNIX_EPOCH
                .checked_add(Duration::milliseconds(1_790_812_800_000))
                .expect("timestamp"),
            ending_from: None,
        }
    }

    /// Store a row, replacing the server's row if there is one. No driver
    /// method writes one yet
    pub(crate) async fn put_protection(db: &Database, row: &ServerProtection) {
        match db {
            Database::Reference(reference) => {
                reference
                    .server_protections
                    .lock()
                    .await
                    .insert(row.id.clone(), row.clone());
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ServerProtection>("server_protections")
                    .replace_one(bson::doc! { "_id": &row.id }, row)
                    .upsert(true)
                    .await
                    .expect("put protection");
            }
        }
    }

    #[tokio::test]
    async fn fetch_reads_the_servers_own_row_or_none() {
        database_test!(|db| async move {
            let row = protection("01PROTECTED", ServerProtectionState::Grace);
            put_protection(&db, &row).await;

            assert_eq!(
                db.fetch_server_protection("01PROTECTED")
                    .await
                    .expect("fetch"),
                Some(row)
            );
            assert_eq!(
                db.fetch_server_protection("01ORDINARY")
                    .await
                    .expect("fetch"),
                None
            );
        });
    }

    /// A row that does not decode is an error, never "no row"; a state this
    /// build does not know still decodes. Both need a stored document, so
    /// the Reference driver has nothing to check here
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn an_unreadable_row_is_an_error() {
        database_test!(|db| async move {
            if let Database::MongoDb(mongo) = &db {
                let rows = mongo.col::<bson::Document>("server_protections");
                rows.insert_one(bson::doc! { "_id": "01BROKEN", "state": "active" })
                    .await
                    .expect("insert");
                db.fetch_server_protection("01BROKEN")
                    .await
                    .expect_err("a row without its fields");

                put_protection(&db, &protection("01LATER", ServerProtectionState::Active)).await;
                rows.update_one(
                    bson::doc! { "_id": "01LATER" },
                    bson::doc! { "$set": { "state": "paused" } },
                )
                .await
                .expect("update");
                let row = db
                    .fetch_server_protection("01LATER")
                    .await
                    .expect("fetch")
                    .expect("a row");
                assert_eq!(row.state, ServerProtectionState::Frozen);
            }
        });
    }
}
