use bson::Document;
use revolt_result::Result;

use crate::models::protected_channels::ops::mongodb::COL_PROTECTIONS;
use crate::{MongoDb, ServerLegalHold};

use super::AbstractServerLegalHolds;

static COL: &str = "server_legal_holds";

#[async_trait]
impl AbstractServerLegalHolds for MongoDb {
    /// Fetch the hold on a server, if one is set
    async fn fetch_server_legal_hold(&self, server_id: &str) -> Result<Option<ServerLegalHold>> {
        query!(self, find_one_by_id, COL, server_id)
    }

    /// Set the hold, replacing any stored row whole. A replace, not a `$set`:
    /// a `$set` of a hold without a note would keep a stale stored note.
    async fn set_server_legal_hold(&self, hold: &ServerLegalHold) -> Result<()> {
        self.col::<ServerLegalHold>(COL)
            .replace_one(doc! { "_id": &hold.id }, hold)
            .upsert(true)
            .await
            .map_err(|_| create_database_error!("replace_one", COL))?;
        // After the hold: a deletion that did not see it writes this row
        // too, so this waits until it is through, or makes it look again. An
        // ordinary server has no such row
        self.col::<Document>(COL_PROTECTIONS)
            .update_one(
                doc! { "_id": &hold.id },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL_PROTECTIONS))
    }

    /// Clear the hold; no row is not an error
    async fn clear_server_legal_hold(&self, server_id: &str) -> Result<()> {
        query!(self, delete_one_by_id, COL, server_id).map(|_| ())
    }
}
