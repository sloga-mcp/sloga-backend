//! Protected-channel files (S3): the `protected_channel_blobs` rows and the
//! per-channel `protected_channel_storage` counters (S3 plan 2.2, 2.5).
//!
//! Reference lock order: `protected_channel_blobs -> protected_channel_storage`,
//! taken after any of the protected-channel collections (`messages` first when
//! a send claims its files inside `insert_message`).

mod model;
mod ops;
#[cfg(test)]
mod tests;

pub use model::*;
pub use ops::AbstractProtectedChannelBlobs;
