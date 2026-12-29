use revolt_result::Result;

use crate::{ReferenceDb, ServerProtection};

use super::AbstractServerProtection;

#[async_trait]
impl AbstractServerProtection for ReferenceDb {
    /// Fetch the protection row of a server, if there is one
    async fn fetch_server_protection(&self, server_id: &str) -> Result<Option<ServerProtection>> {
        let protections = self.server_protections.lock().await;
        Ok(protections.get(server_id).cloned())
    }
}
