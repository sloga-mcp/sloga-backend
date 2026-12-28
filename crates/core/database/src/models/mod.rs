mod admin_migrations;
mod application_commands;
mod audit_log;
mod bots;
mod calendar_events;
mod channel_follows;
mod channel_invites;
mod channel_unreads;
mod channel_webhooks;
mod channels;
mod discord_import_jobs;
mod donations;
mod e2ee;
mod e2ee_device_ledger;
mod e2ee_dm_marks;
mod emojis;
mod file_hashes;
mod files;
mod interactions;
mod messages;
mod message_expiries;
mod mls;
mod polls;
mod scheduled_messages;
mod softres;
mod soundboard;
mod stream_connections;
mod stickers;
mod thread_members;
mod upload_sessions;
mod policy_changes;
mod ratelimit_events;
mod referrals;
mod remote_control_audit;
mod safety_reports;
mod safety_snapshots;
mod staff_audit;
mod takedown;
mod upload_hash_blocks;
mod server_bans;
mod server_boosts;
mod server_legal_holds;
mod server_protection;
mod history_wipe_leases;
mod protected_channels;
mod protected_blobs;
mod server_members;
mod servers;
mod notification_prefs;
mod user_respect;
mod user_settings;
mod users;
mod accounts;
mod account_invites;
mod sessions;
mod mfa_tickets;
mod passkeys;
mod payment_events;
mod payment_orders;
mod cipher_numbers;
mod cipher_memberships;
mod prot;
mod prot_store;
mod tv;

pub use admin_migrations::*;
pub use application_commands::*;
pub use audit_log::*;
pub use bots::*;
pub use calendar_events::*;
pub use channel_follows::*;
pub use channel_invites::*;
pub use channel_unreads::*;
pub use channel_webhooks::*;
pub use channels::*;
pub use discord_import_jobs::*;
pub use donations::*;
pub use e2ee::*;
pub use e2ee_device_ledger::*;
pub use e2ee_dm_marks::*;
pub use emojis::*;
pub use file_hashes::*;
pub use files::*;
pub use interactions::*;
pub use messages::*;
pub use message_expiries::*;
pub use mls::*;
pub use polls::*;
pub use scheduled_messages::*;
pub use softres::*;
pub use soundboard::*;
pub use stream_connections::*;
pub use stickers::*;
pub use thread_members::*;
pub use upload_sessions::*;
pub use policy_changes::*;
pub use ratelimit_events::*;
pub use referrals::*;
// calendar_events also glob-exports a crate-private `now_ms`; this explicit
// import keeps `crate::now_ms` from being ambiguous between the two globs.
pub use referrals::now_ms;
pub use remote_control_audit::*;
pub use safety_reports::*;
pub use safety_snapshots::*;
pub use staff_audit::*;
pub use takedown::*;
pub use upload_hash_blocks::*;
pub use server_bans::*;
pub use server_boosts::*;
pub use server_legal_holds::*;
pub use server_protection::*;
pub use history_wipe_leases::*;
pub use protected_channels::*;
pub use protected_blobs::*;
pub use server_members::*;
pub use servers::*;
pub use notification_prefs::*;
pub use user_respect::*;
pub use user_settings::*;
pub use users::*;
pub use accounts::*;
pub use account_invites::*;
pub use sessions::*;
pub use mfa_tickets::*;
pub use passkeys::*;
pub use payment_events::*;
pub use payment_orders::*;
pub use cipher_numbers::*;
pub use cipher_memberships::*;
pub use prot::*;
pub use prot_store::*;
pub use tv::*;

use crate::{Database, ReferenceDb};

#[cfg(feature = "mongodb")]
use crate::MongoDb;

pub trait AbstractDatabase:
    Sync
    + Send
    + admin_migrations::AbstractMigrations
    + application_commands::AbstractApplicationCommands
    + audit_log::AbstractAuditLog
    + bots::AbstractBots
    + calendar_events::AbstractCalendarEvents
    + channel_follows::AbstractChannelFollows
    + channels::AbstractChannels
    + channel_invites::AbstractChannelInvites
    + channel_unreads::AbstractChannelUnreads
    + channel_webhooks::AbstractWebhooks
    + discord_import_jobs::AbstractDiscordImportJobs
    + donations::AbstractDonations
    + e2ee::AbstractE2EE
    + e2ee_device_ledger::AbstractE2EEDeviceLedgers
    + e2ee_dm_marks::AbstractE2EEDmMarks
    + emojis::AbstractEmojis
    + mls::AbstractMls
    + file_hashes::AbstractAttachmentHashes
    + files::AbstractAttachments
    + stickers::AbstractStickers
    + thread_members::AbstractThreadMembers
    + upload_sessions::AbstractUploadSessions
    + interactions::AbstractInteractions
    + messages::AbstractMessages
    + message_expiries::AbstractMessageExpiries
    + polls::AbstractPolls
    + scheduled_messages::AbstractScheduledMessages
    + softres::AbstractSoftRes
    + soundboard::AbstractSoundboard
    + stream_connections::AbstractStreamConnections
    + policy_changes::AbstractPolicyChange
    + ratelimit_events::AbstractRatelimitEvents
    + referrals::AbstractReferrals
    + remote_control_audit::AbstractRemoteControlAudit
    + safety_reports::AbstractReport
    + safety_snapshots::AbstractSnapshot
    + staff_audit::AbstractStaffAudit
    + takedown::AbstractTakedownRequests
    + upload_hash_blocks::AbstractUploadHashBlocks
    + server_bans::AbstractServerBans
    + server_boosts::AbstractServerBoosts
    + server_legal_holds::AbstractServerLegalHolds
    + server_protection::AbstractServerProtection
    + history_wipe_leases::AbstractHistoryWipeLeases
    + protected_channels::AbstractProtectedChannels
    + protected_blobs::AbstractProtectedChannelBlobs
    + server_members::AbstractServerMembers
    + servers::AbstractServers
    + notification_prefs::AbstractNotificationPrefs
    + user_respect::AbstractUserRespect
    + user_settings::AbstractUserSettings
    + users::AbstractUsers
    + accounts::AbstractAccounts
    + account_invites::AbstractAccountInvites
    + sessions::AbstractSessions
    + mfa_tickets::AbstractMFATickets
    + passkeys::AbstractPasskeys
    + payment_events::AbstractPaymentEvents
    + payment_orders::AbstractPaymentOrders
    + cipher_numbers::AbstractCipherNumbers
    + cipher_memberships::AbstractCipherMemberships
    + prot::AbstractProtLedger
    + prot::AbstractProtTanks
    + prot_store::AbstractProtStore
    + tv::AbstractTv
{
}

impl AbstractDatabase for ReferenceDb {}

#[cfg(feature = "mongodb")]
impl AbstractDatabase for MongoDb {}

impl std::ops::Deref for Database {
    type Target = dyn AbstractDatabase;

    fn deref(&self) -> &Self::Target {
        match &self {
            Database::Reference(dummy) => dummy,
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => mongo,
        }
    }
}
