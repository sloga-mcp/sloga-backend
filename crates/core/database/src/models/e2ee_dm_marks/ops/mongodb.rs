use bson::{to_document, Document};
use futures::StreamExt;
use mongodb::options::UpdateOptions;
use revolt_result::Result;

use crate::{E2EEDmMark, MongoDb};

use super::AbstractE2EEDmMarks;

/// Created with its `recipients` index by init.rs and the dm-mark migration
/// block; keyed by `_id` (the channel id)
static COL: &str = "e2ee_dm_marks";

/// 11000: two concurrent first sets of one channel, the loser's upsert
/// insert hits the stored `_id`
fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    matches!(
        &*error.kind,
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(write_error))
            if write_error.code == 11000
    )
}

#[async_trait]
impl AbstractE2EEDmMarks for MongoDb {
    /// A read error is an error, never `None`
    async fn fetch_e2ee_dm_mark(&self, channel_id: &str) -> Result<Option<E2EEDmMark>> {
        self.col::<E2EEDmMark>(COL)
            .find_one(doc! { "_id": channel_id })
            .await
            .map_err(|_| create_database_error!("find_one", COL))
    }

    /// One upsert carrying the row in `$setOnInsert` only, so an existing
    /// mark is never written. A lost race to insert is an existing mark.
    async fn set_e2ee_dm_mark(&self, mark: &E2EEDmMark) -> Result<bool> {
        let mut document =
            to_document(mark).map_err(|_| create_database_error!("to_document", COL))?;
        // The upsert takes `_id` from the filter
        document.remove("_id");

        match self
            .col::<Document>(COL)
            .update_one(doc! { "_id": &mark.id }, doc! { "$setOnInsert": document })
            .with_options(UpdateOptions::builder().upsert(true).build())
            .await
        {
            Ok(result) => Ok(result.upserted_id.is_some()),
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("update_one", COL)),
        }
    }

    async fn clear_e2ee_dm_mark(&self, channel_id: &str) -> Result<bool> {
        self.col::<Document>(COL)
            .delete_one(doc! { "_id": channel_id })
            .await
            .map(|result| result.deleted_count > 0)
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    /// Served by the `recipients` index. A row that does not read back
    /// fails the call rather than shortening the list.
    async fn fetch_e2ee_dm_marks_for_user(&self, user_id: &str) -> Result<Vec<String>> {
        let mut cursor = self
            .col::<Document>(COL)
            .find(doc! { "recipients": user_id })
            .projection(doc! { "_id": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        let mut channel_ids = Vec::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL))?;
            let id = row
                .get_str("_id")
                .map_err(|_| create_database_error!("find", COL))?;
            channel_ids.push(id.to_string());
        }

        channel_ids.sort_unstable();
        Ok(channel_ids)
    }

    /// Served by the `recipients` index
    async fn delete_e2ee_dm_marks_for_user(&self, user_id: &str) -> Result<usize> {
        self.col::<Document>(COL)
            .delete_many(doc! { "recipients": user_id })
            .await
            .map(|result| result.deleted_count as usize)
            .map_err(|_| create_database_error!("delete_many", COL))
    }
}
