use std::{collections::HashMap, sync::Arc};

use futures::lock::Mutex;

use crate::{
    ApplicationCommand, Bot, CalendarEvent, Channel, ChannelCompositeKey, ChannelEntitlement,
    ChannelFollow, ChannelSeat, ChannelUnread,
    AuditLogEntry, DiscordImportJob, Donation, DonationClaimCode,
    E2EEBackup, E2EEBlob, E2EEEnvelope, E2EEIdentity, E2EEOneTimeKey, Emoji, EventRsvp,
    E2EERemovedDevice,
    EventRsvpKey, File, FileHash, HistoryWipeLease, Interaction, Invite, Member, MemberCompositeKey, Message,
    MessageExpiry,
    MlsCommit, MlsGroup, MlsHistoryLink, MlsJoinIntent, MlsKeyPackage, PolicyChange, Poll,
    PollVote, RatelimitEvent, Referral, ReferralCode, ReminderSent, RemoteControlAuditEntry,
    ReminderSentKey, Report, Respect, ScheduledMessage, SeatList, Server, ServerBan, ServerBoost,
    ServerLegalHold, Snapshot,
    SoftResReserveRow, SoftResSheet, SoundboardSound,
    Sticker, StreamConnection, ThreadMember,
    ThreadMemberCompositeKey, UploadSession, User, UserSettings, Webhook, Account, AccountInvite, Session,
    MFATicket, Passkey
};
use crate::{
    CipherMembership, CipherNumber, PaymentEvent, PaymentOrder, ProtAccount, ProtContributorPref,
    ProtGoal, ProtLedgerEntry, ProtNotice, ProtPledge, ProtRuntime, ProtTank,
};
use crate::{ProtStoreCursor, ProtStoreIntent, ProtStorePurchase};
use crate::{
    ProtectedChannelBlob, ProtectedChannelEgress, ProtectedChannelStorage, ProtectedUploadRelease,
};
use crate::{StaffAuditEntry, TakedownRequest, UploadHashBlock};
use crate::E2EEDeviceLedger;
use crate::E2EEDmMark;
use crate::{
    ChannelReservation, ProtectedServerEgress, ProtectedServerStorage, ServerProtection,
    ServerSeatRequest, ServerSlot,
};
use crate::{TvCertificate, TvDevice, TvPairing, TvRequest, TvServer, TvShare, TvShareKey};

database_derived!(
    /// Reference implementation
    #[derive(Default, Debug)]
    pub struct ReferenceDb {
        pub application_commands: Arc<Mutex<HashMap<String, ApplicationCommand>>>,
        pub bots: Arc<Mutex<HashMap<String, Bot>>>,
        pub interactions: Arc<Mutex<HashMap<String, Interaction>>>,
        pub calendar_events: Arc<Mutex<HashMap<String, CalendarEvent>>>,
        pub event_rsvps: Arc<Mutex<HashMap<EventRsvpKey, EventRsvp>>>,
        pub event_reminders: Arc<Mutex<HashMap<ReminderSentKey, ReminderSent>>>,
        pub channels: Arc<Mutex<HashMap<String, Channel>>>,
        pub channel_follows: Arc<Mutex<HashMap<String, ChannelFollow>>>,
        pub channel_invites: Arc<Mutex<HashMap<String, Invite>>>,
        pub channel_unreads: Arc<Mutex<HashMap<ChannelCompositeKey, ChannelUnread>>>,
        pub channel_webhooks: Arc<Mutex<HashMap<String, Webhook>>>,
        pub discord_import_jobs: Arc<Mutex<HashMap<String, DiscordImportJob>>>,
        pub emojis: Arc<Mutex<HashMap<String, Emoji>>>,
        pub stickers: Arc<Mutex<HashMap<String, Sticker>>>,
        pub soundboard_sounds: Arc<Mutex<HashMap<String, SoundboardSound>>>,
        pub thread_members: Arc<Mutex<HashMap<ThreadMemberCompositeKey, ThreadMember>>>,
        pub file_hashes: Arc<Mutex<HashMap<String, FileHash>>>,
        pub files: Arc<Mutex<HashMap<String, File>>>,
        pub upload_sessions: Arc<Mutex<HashMap<String, UploadSession>>>,
        pub messages: Arc<Mutex<HashMap<String, Message>>>,
        /// Keyed by message id; its own lock, never held with another
        pub message_expiries: Arc<Mutex<HashMap<String, MessageExpiry>>>,
        pub polls: Arc<Mutex<HashMap<String, Poll>>>,
        pub poll_votes: Arc<Mutex<HashMap<String, PollVote>>>,
        pub softres_sheets: Arc<Mutex<HashMap<String, SoftResSheet>>>,
        pub softres_reserves: Arc<Mutex<HashMap<String, SoftResReserveRow>>>,
        pub scheduled_messages: Arc<Mutex<HashMap<String, ScheduledMessage>>>,
        pub stream_connections: Arc<Mutex<HashMap<String, StreamConnection>>>,
        pub policy_changes: Arc<Mutex<HashMap<String, PolicyChange>>>,
        pub ratelimit_events: Arc<Mutex<HashMap<String, RatelimitEvent>>>,
        pub remote_control_audit: Arc<Mutex<HashMap<String, RemoteControlAuditEntry>>>,
        pub user_respect: Arc<Mutex<HashMap<String, Respect>>>,
        pub user_settings: Arc<Mutex<HashMap<String, UserSettings>>>,
        /// Keyed by `_id` (the user id); its own lock, never held with another
        pub notification_prefs: Arc<Mutex<HashMap<String, crate::NotificationPrefs>>>,
        pub users: Arc<Mutex<HashMap<String, User>>>,
        pub referrals: Arc<Mutex<HashMap<String, Referral>>>,
        pub referral_codes: Arc<Mutex<HashMap<String, ReferralCode>>>,
        pub donations: Arc<Mutex<HashMap<String, Donation>>>,
        pub donation_claim_codes: Arc<Mutex<HashMap<String, DonationClaimCode>>>,
        pub server_audit_log: Arc<Mutex<HashMap<String, AuditLogEntry>>>,
        pub server_bans: Arc<Mutex<HashMap<MemberCompositeKey, ServerBan>>>,
        pub server_boosts: Arc<Mutex<HashMap<String, ServerBoost>>>,
        /// Keyed by server id; its own lock, never held with another
        /// (design 2.9)
        pub server_legal_holds: Arc<Mutex<HashMap<String, ServerLegalHold>>>,
        pub server_protections: Arc<Mutex<HashMap<String, ServerProtection>>>,
        pub server_slots: Arc<Mutex<HashMap<String, ServerSlot>>>,
        pub channel_reservations: Arc<Mutex<HashMap<String, ChannelReservation>>>,
        pub server_seat_requests: Arc<Mutex<HashMap<String, ServerSeatRequest>>>,
        pub protected_server_storage: Arc<Mutex<HashMap<String, ProtectedServerStorage>>>,
        pub protected_server_egress: Arc<Mutex<HashMap<String, ProtectedServerEgress>>>,
        /// Keyed by channel id; its own lock, never held with another (the
        /// `history_wipes` job's lease, design 7.5 "S4")
        pub history_wipe_leases: Arc<Mutex<HashMap<String, HistoryWipeLease>>>,
        pub channel_entitlements: Arc<Mutex<HashMap<String, ChannelEntitlement>>>,
        pub channel_seats: Arc<Mutex<HashMap<String, ChannelSeat>>>,
        pub channel_seat_lists: Arc<Mutex<HashMap<String, SeatList>>>,
        // S3 protected-channel files; lock order: models/protected_blobs/mod.rs
        /// Keyed by `_id` (blob ULID); locked before `protected_channel_storage`
        pub protected_channel_blobs: Arc<Mutex<HashMap<String, ProtectedChannelBlob>>>,
        /// Keyed by channel id
        pub protected_channel_storage: Arc<Mutex<HashMap<String, ProtectedChannelStorage>>>,
        /// Keyed by `<channel_id>:<yyyymmdd>`; locked after
        /// `protected_channel_storage` (no TTL here: the reference store
        /// keeps every day)
        pub protected_channel_egress: Arc<Mutex<HashMap<String, ProtectedChannelEgress>>>,
        /// Keyed by `ProtectedUploadRelease::key`; locked after
        /// `protected_channel_egress` (no TTL here either)
        pub protected_upload_releases: Arc<Mutex<HashMap<String, ProtectedUploadRelease>>>,
        pub server_members: Arc<Mutex<HashMap<MemberCompositeKey, Member>>>,
        pub servers: Arc<Mutex<HashMap<String, Server>>>,
        pub safety_reports: Arc<Mutex<HashMap<String, Report>>>,
        pub safety_snapshots: Arc<Mutex<HashMap<String, Snapshot>>>,
        pub staff_audit: Arc<Mutex<HashMap<String, StaffAuditEntry>>>,
        pub takedown_requests: Arc<Mutex<HashMap<String, TakedownRequest>>>,
        /// Keyed by the block key (`orig:<hash>` etc.)
        pub upload_hash_blocks: Arc<Mutex<HashMap<String, UploadHashBlock>>>,
        pub accounts: Arc<Mutex<HashMap<String, Account>>>,
        pub account_invites: Arc<Mutex<HashMap<String, AccountInvite>>>,
        pub sessions: Arc<Mutex<HashMap<String, Session>>>,
        pub tickets: Arc<Mutex<HashMap<String, MFATicket>>>,
        pub passkeys: Arc<Mutex<HashMap<String, Passkey>>>,
        pub e2ee_identities: Arc<Mutex<HashMap<String, E2EEIdentity>>>,
        pub e2ee_one_time_keys: Arc<Mutex<HashMap<String, E2EEOneTimeKey>>>,
        pub e2ee_queue: Arc<Mutex<HashMap<String, E2EEEnvelope>>>,
        pub e2ee_blobs: Arc<Mutex<HashMap<String, E2EEBlob>>>,
        pub e2ee_backups: Arc<Mutex<HashMap<String, E2EEBackup>>>,
        pub e2ee_removed_devices: Arc<Mutex<HashMap<String, E2EERemovedDevice>>>,
        /// Keyed by `E2eeDayCounter::key`; its own lock, never held with
        /// another (no TTL here: the reference store keeps every day)
        pub e2ee_day_counters: Arc<Mutex<HashMap<String, crate::E2eeDayCounter>>>,
        /// Keyed by `_id` (the user id); its own lock, never held with
        /// another
        pub e2ee_device_ledgers: Arc<Mutex<HashMap<String, E2EEDeviceLedger>>>,
        /// Keyed by `_id` (the direct message channel id); its own lock,
        /// never held with another
        pub e2ee_dm_marks: Arc<Mutex<HashMap<String, E2EEDmMark>>>,
        pub mls_key_packages: Arc<Mutex<HashMap<String, MlsKeyPackage>>>,
        pub mls_groups: Arc<Mutex<HashMap<String, MlsGroup>>>,
        pub mls_commits: Arc<Mutex<HashMap<String, MlsCommit>>>,
        /// Keyed by `MlsHistoryLink::composite_id`; locked right after
        /// `mls_commits` (design 2.8)
        pub mls_history_links: Arc<Mutex<HashMap<String, MlsHistoryLink>>>,
        pub mls_join_intents: Arc<Mutex<HashMap<String, MlsJoinIntent>>>,
        pub payment_events: Arc<Mutex<HashMap<String, PaymentEvent>>>,
        pub payment_orders: Arc<Mutex<HashMap<String, PaymentOrder>>>,
        pub cipher_numbers: Arc<Mutex<HashMap<u32, CipherNumber>>>,
        pub cipher_memberships: Arc<Mutex<HashMap<String, CipherMembership>>>,
        /// Keyed by the ledger row's `key` (the idempotency key), NOT `_id`
        pub prot_ledger: Arc<Mutex<HashMap<String, ProtLedgerEntry>>>,
        /// Keyed by account id (`user:{id}`; S5b adds `tank:`/`hold:`)
        pub prot_accounts: Arc<Mutex<HashMap<String, ProtAccount>>>,
        // S5b fuel tanks and goals; lock order: models/prot/mod.rs
        /// Keyed by `_id` (pledge ULID)
        pub prot_pledges: Arc<Mutex<HashMap<String, ProtPledge>>>,
        /// Keyed by `_id` (goal ULID)
        pub prot_goals: Arc<Mutex<HashMap<String, ProtGoal>>>,
        /// Keyed by `_id` (tank ULID)
        pub prot_tanks: Arc<Mutex<HashMap<String, ProtTank>>>,
        /// The singleton under key "runtime"
        pub prot_runtime: Arc<Mutex<HashMap<String, ProtRuntime>>>,
        /// Keyed by the notice key (`_id`)
        pub prot_notices: Arc<Mutex<HashMap<String, ProtNotice>>>,
        /// Keyed by "{server_id}:{user_id}"
        pub prot_contributor_prefs: Arc<Mutex<HashMap<String, ProtContributorPref>>>,
        // S6 in-app purchases; lock order: models/prot/mod.rs
        /// Keyed by `_id` (intent ULID)
        pub prot_store_intents: Arc<Mutex<HashMap<String, ProtStoreIntent>>>,
        /// Keyed by `_id` (`apple:{prod|sandbox}:{transactionId}` / `play:{sha256hex}`)
        pub prot_store_purchases: Arc<Mutex<HashMap<String, ProtStorePurchase>>>,
        /// Keyed by `_id` (`apple-history` / `play-voided`)
        pub prot_store_cursors: Arc<Mutex<HashMap<String, ProtStoreCursor>>>,
        // Sloga TV; lock order: models/tv/ops/reference.rs
        pub tv_servers: Arc<Mutex<HashMap<String, TvServer>>>,
        pub tv_shares: Arc<Mutex<HashMap<TvShareKey, TvShare>>>,
        pub tv_requests: Arc<Mutex<HashMap<String, TvRequest>>>,
        pub tv_pairings: Arc<Mutex<HashMap<String, TvPairing>>>,
        pub tv_devices: Arc<Mutex<HashMap<String, TvDevice>>>,
        /// Keyed by server id
        pub tv_certificates: Arc<Mutex<HashMap<String, TvCertificate>>>,
    }
);
