use std::sync::Arc;

use crate::utils::Consumer;
use anyhow::Result;
use async_trait::async_trait;
use lapin::{message::Delivery, Channel, Connection};
use log::debug;
use revolt_database::{events::rabbit::*, Database};

/// Takes seat requests off the queue and sends nothing: this build has no push for them
#[derive(Clone)]
#[allow(unused)]
pub struct ProtectedSeatRequestConsumer {
    db: Database,
    connection: Arc<Connection>,
    channel: Arc<Channel>,
}

#[async_trait]
impl Consumer for ProtectedSeatRequestConsumer {
    async fn create(db: Database, connection: Arc<Connection>, channel: Arc<Channel>) -> Self {
        Self {
            db,
            connection,
            channel,
        }
    }

    fn channel(&self) -> &Arc<Channel> {
        &self.channel
    }

    async fn consume(&self, delivery: Delivery) -> Result<()> {
        let payload: InternalProtectedSeatRequestPayload = serde_json::from_slice(&delivery.data)?;

        debug!(
            "Not sending a seat request push for server {}",
            payload.payload.server_id
        );

        Ok(())
    }
}
