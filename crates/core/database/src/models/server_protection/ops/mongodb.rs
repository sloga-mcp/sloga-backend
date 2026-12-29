use revolt_result::Result;

use crate::{MongoDb, ServerProtection};

use super::AbstractServerProtection;

static COL: &str = "server_protections";

#[async_trait]
impl AbstractServerProtection for MongoDb {
    /// Fetch the protection row of a server, if there is one
    async fn fetch_server_protection(&self, server_id: &str) -> Result<Option<ServerProtection>> {
        // Not `query!`: under debug assertions it unwraps the driver error,
        // and the tests check that a row that does not decode is an error
        self.find_one_by_id(COL, server_id).await.map_err(|error| {
            revolt_config::capture_internal_error!(error);
            create_database_error!("find_one_by_id", COL)
        })
    }
}
