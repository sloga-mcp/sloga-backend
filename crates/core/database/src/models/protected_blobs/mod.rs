//! Protected-channel files (S3): the `protected_channel_blobs` rows, the
//! per-channel `protected_channel_storage` counters (S3 plan 2.2, 2.5) and
//! the daily `protected_channel_egress` counters (one per channel, and one
//! per user in a channel) and the daily `protected_upload_releases`
//! counters (one per uploader in a channel, Phase 4 slice 2).
//!
//! In a Protected server one pool takes the place of its channels':
//! `protected_server_storage` and `protected_server_egress` hold what the
//! two channel collections hold for a channel, and the release counters are
//! kept under the server. Fetching and claiming a file, and marking a
//! deleted channel's files, stay per channel.
//!
//! Reference lock order: `protected_channel_blobs -> protected_channel_storage
//! -> protected_server_storage -> protected_channel_egress ->
//! protected_server_egress -> protected_upload_releases`, taken after any of
//! the protected-channel collections (`messages` first when a send claims
//! its files inside `insert_message`).

mod model;
pub(crate) mod ops;
#[cfg(test)]
mod pool_tests;
#[cfg(test)]
mod tests;

pub use model::*;
pub use ops::{
    protected_slot_allowance, protected_storage_quota, AbstractProtectedChannelBlobs,
    ProtectedRecount, ProtectedStorageQuota,
};
