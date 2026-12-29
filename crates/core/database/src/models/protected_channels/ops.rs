use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    Channel, ChannelEntitlement, ChannelSeat, MlsGroup, MlsGroupCreateOutcome, ProtServerLaunch,
    ProtectedChannelRows, RatelimitEventType, SeatList, SeatListCaller, SeatListSnapshot,
    SeatListSubmission, SeatListWriteOutcome, SeatReleaseCause, TextGroupCreator,
};

/// Its transaction helpers also serve the server rows
/// (`server_protection`), which change together with the rows here
#[cfg(feature = "mongodb")]
pub(in crate::models) mod mongodb;
pub(in crate::models) mod reference;

/// The configuration flags a seat-list write reads (7.1): S2's `formats_v2`,
/// S4's `history_setting` and `recovery_signer_rule` (the signer continuity
/// rule). Both drivers read them once per call, before any lock or
/// transaction, and hand them to the planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SeatListFlags {
    pub formats_v2: bool,
    pub history_setting: bool,
    pub recovery_signer_rule: bool,
}

impl SeatListFlags {
    /// The configured flags
    pub(super) async fn read() -> SeatListFlags {
        // Test-only (compiled out of every build but `cargo test`): a test
        // may scope other flags over its own task (`tests::with_flags`); the
        // configuration cannot be overwritten per test in this crate
        #[cfg(test)]
        if let Some(flags) = super::tests::seat_list_flags_override() {
            return flags;
        }

        let config = revolt_config::config().await;
        let features = &config.features.protected_channels;
        SeatListFlags {
            formats_v2: features.formats_v2,
            history_setting: features.history_setting,
            recovery_signer_rule: features.recovery_signer_rule,
        }
    }
}

/// Protected-channel data (design 2.2 to 2.5).
///
/// Atomicity: every method that writes more than one document does so in
/// ONE multi-document Mongo transaction (retried as a whole on
/// `TransientTransactionError` within a time budget, the commit retried on
/// `UnknownTransactionCommitResult` at most 5 times; see `ops/mongodb.rs`),
/// or, in the Reference driver, while holding its collection locks in the
/// order `channels -> messages -> channel_entitlements -> servers ->
/// server_protections -> server_members -> channel_seat_lists ->
/// channel_seats -> server_slots -> mls_groups -> mls_commits ->
/// mls_history_links -> mls_join_intents -> e2ee_identities -> e2ee_queue`,
/// with `channel_reservations` and `server_seat_requests` last (the 2.5 (d)
/// order with collections prefixed and appended, and S4's
/// `mls_history_links` where 2.8 puts it; see
/// `ops/reference.rs`). On Mongo, a
/// transaction that only READS a document it depends on also writes it
/// (`txn_serial`), so the dependency cannot write-skew: Text create writes
/// the seat-list row it binds, and a seat claim writes the entitlement whose
/// `slot_cap` it checked.
///
/// Claim order (decision 13 (W2)): protect and the seat PUT write the
/// documents they depend on in the order `mls_groups` (the open Text group)
/// -> `servers` (protect only: the owner) -> `server_members` (every newly
/// claimed or reactivated user, sorted by user id) -> the seat-list row and
/// `channel_seats`. A kick that lands first makes the member claim match
/// nothing (refused); one that lands after waits for the claim's commit and
/// is followed by the kick's second release (design 6.3). An ownership
/// transfer that lands first makes the owner claim match nothing; one that
/// lands after is the accepted R16 order. The Text commit transaction takes
/// no member claim: its conditional seat-row write already refuses an Add
/// once a kick's release lands.
///
/// A channel whose entitlement follows its server (`server_scope`) also
/// writes the server's rows: a claim writes `server_protections` (only while
/// it is active) before the entitlement, and `server_slots` after the seats.
/// Every release writes `server_slots` in the same transaction and reads no
/// `server_protections` row, so removing people never waits for a grant.
#[async_trait]
pub trait AbstractProtectedChannels: Sync + Send {
    /// Grant or update a channel's entitlement (7.2 admin grant). Upsert by
    /// `channel_id`: an existing row keeps its id, server, source, state and
    /// `created_at`, and takes the new `slot_cap`, `device_cap` and
    /// `granted_by`. A `slot_cap` below the seats in use at `now` (active +
    /// cooling) is `SeatCapReached { max: slot_cap }`; outside `1..=100` it
    /// is `FailedValidation`. Returns the stored row.
    async fn upsert_channel_entitlement(
        &self,
        entitlement: &ChannelEntitlement,
        now: Timestamp,
    ) -> Result<ChannelEntitlement>;

    /// The channel's entitlement, if any
    async fn fetch_channel_entitlement(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelEntitlement>>;

    /// The channel ids of every entitlement whose `server_id` is
    /// `server_id`, sorted and unique (C4, W2 audit). Mongo reads them
    /// through a `channel_id` projection, so an undecodable entitlement row
    /// does not fail it (the WA#6 pattern); a row whose `channel_id` is not
    /// a string does (`DatabaseError`), because a caller that enumerates a
    /// server's protected channels must never skip one. `Server::delete`
    /// and the ownership-transfer refusal walk these ids together with
    /// `server.channels`, so a protected channel missing from that list is
    /// neither left behind nor transferable.
    async fn fetch_entitled_channel_ids(&self, server_id: &str) -> Result<Vec<String>>;

    /// Delete every `AdminGrant` entitlement of `server_id` that
    /// `granted_by` granted and no protect has used (its channel is not
    /// protected, or is gone), and return their channel ids, sorted and
    /// unique. S1 amendment 2026-12 ("staff owner", final audit 1): an
    /// ownership transfer calls it for the old owner after the owner write,
    /// so a grant a staff creator-owner gave itself never reaches the next
    /// owner as free protection, and a ticketless grant calls it for its
    /// own account when the server it re-reads after its write is no longer
    /// one it created (`protected_entitlement_grant`). The channels are
    /// read under the same lock (Reference, `channels` before
    /// `channel_entitlements`) or in the same transaction, which writes each
    /// unprotected channel whose row it deletes (Mongo, `touch`): a protect
    /// that commits first keeps its row, and one that commits after finds
    /// none. `Prot` and `Crowdfund` rows, `server_scope` rows and other
    /// accounts' grants are never touched.
    async fn delete_unused_admin_grants(
        &self,
        server_id: &str,
        granted_by: &str,
    ) -> Result<Vec<String>>;

    /// Every seat row of a channel (active, cooling and expired)
    async fn fetch_channel_seats(&self, channel_id: &str) -> Result<Vec<ChannelSeat>>;

    /// Every seat row of a user, across channels
    async fn fetch_channel_seats_for_user(&self, user_id: &str) -> Result<Vec<ChannelSeat>>;

    /// The channel's newest seat list, if any (no snapshot; use
    /// `fetch_seat_list_snapshot` for `GET .../seats`)
    async fn fetch_seat_list(&self, channel_id: &str) -> Result<Option<SeatList>>;

    /// The newest seat list and the channel's open Text group, read in ONE
    /// snapshot (7.2, W0-fix4), so `(list.version, as_of_epoch,
    /// as_of_group_id)` is always a consistent triple under a racing PUT
    async fn fetch_seat_list_snapshot(&self, channel_id: &str) -> Result<SeatListSnapshot>;

    /// The stored channels among `ids`, and the ids of those that are stored
    /// but can't be decoded. An id in neither is no channel (any more). One
    /// read.
    async fn fetch_readable_channels(&self, ids: &[String]) -> Result<(Vec<Channel>, Vec<String>)>;

    /// The list, the open Text group, its join intents and the seats of each
    /// of `channel_ids`, by channel id; an entry for every id, also when
    /// nothing is stored. At most four reads, however many channels, in that
    /// order and not of one moment (Mongo): use `fetch_seat_list_snapshot`
    /// where the list and the group must fit together.
    async fn fetch_protected_channel_rows(
        &self,
        channel_ids: &[String],
    ) -> Result<HashMap<String, ProtectedChannelRows>>;

    /// When a stored limit (`RatelimitEvent`) of `kind` was last used up for
    /// `target_id`; `None` when that was longer than `within` ago, or never
    async fn fetch_last_limited_at(
        &self,
        target_id: &str,
        kind: RatelimitEventType,
        within: Duration,
    ) -> Result<Option<SystemTime>>;

    /// [`Self::protect_channel_with_wipe`] without a `wipe_history` flag:
    /// the wipe state comes from the signed genesis alone (7.2 "S4": an
    /// absent flag takes the signed line)
    async fn protect_channel(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome> {
        self.protect_channel_with_wipe(channel_id, submission, None, now)
            .await
    }

    /// Protect a channel with its genesis seat list (7.2 protect), in one
    /// transaction.
    ///
    /// FIRST, before any write: a byte-identical retry of a protect that
    /// landed (the stored list is this genesis list, still version 1, and
    /// its signer still owns the server) returns `unchanged: true` and
    /// writes nothing (N3, #128 as amended by decision 4 (W2)).
    ///
    /// Otherwise: the channel must be a server `TextChannel` that is not
    /// protected, has no `voice`, is not an announcement channel and has no
    /// threads, else `InvalidOperation`; the list's signer must own the
    /// server (`NotOwner`; the server document is claimed, decision 13
    /// (W2)); the entitlement must be `Active` and belong to the channel's
    /// server (else `InvalidOperation`); the list is planned per 4.3
    /// (version 1, no stored list); every seated user must be a member of
    /// the server (its membership is claimed, else `FailedValidation`); then
    /// the list row is stored, the seats are claimed under the slot cap, and
    /// the channel's `protected` flag is set.
    ///
    /// Messages (S4, 7.2 "S4"; the boundary B is the signed genesis's
    /// `history_boundary`, never taken from anywhere else): with an EMPTY
    /// boundary (a v1 list included) the channel must hold no message at
    /// all (no stored message, not just `last_message_id` unset, which
    /// lags), else `InvalidOperation` (S1). With a boundary, first the
    /// genesis rules of `check_protect_genesis_history` (`history_setting`
    /// on, the signer seated alone, `ulid_time(B) <= now + 2 min`,
    /// `wipe_history` agreeing with the signed `pre_history`; each
    /// `FailedValidation`), then no message of the channel newer than B,
    /// else `ProtectHistoryMoved` with nothing written. The channel's
    /// `protected_history { boundary: B, wipe }` is written with the flag,
    /// `wipe` from the SIGNED line (`kept`: `None`; `wiped`: `Requested { at:
    /// now, by: signer }`). The legal hold is the route's (W2), not read
    /// here.
    async fn protect_channel_with_wipe(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        wipe_history: Option<bool>,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome>;

    /// Create a text channel of a Protected server with its first seat list,
    /// in one transaction: there is no moment at which the channel exists
    /// and is not protected.
    ///
    /// `channel` is a `TextChannel` as it will be stored, under a reserved
    /// id; it is stored `protected` whatever it says. The list brings no
    /// history boundary and no wipe, and `launch` must be `None`
    /// (`InvalidOperation` each).
    ///
    /// FIRST: the byte-identical retry of a create that landed answers the
    /// stored list (`unchanged: true`) and writes nothing; anything else
    /// under an id that is taken is `InvalidOperation`. Then, in this order:
    /// the list's signer owns the server, which must be a Protected one
    /// (`NotOwner`, `InvalidOperation`); the text channel limit and the
    /// channel limit of any server (`TooManyChannels`); the server's grant
    /// is active (`InvalidOperation` at once); the reservation is the
    /// signer's, for this id and server, and has not lapsed
    /// (`InvalidOperation`), and is used up; the list is planned as a
    /// genesis; every seated user is a member and has a slot or takes one
    /// (`FailedValidation`, `SeatCapReached`).
    async fn create_protected_channel(
        &self,
        channel: &Channel,
        submission: &SeatListSubmission,
        launch: Option<&ProtServerLaunch>,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome>;

    /// The history wipe write (`POST .../history_wipe`, 4.3 "S4",
    /// `SeatListWriteKind::Wipe`), in the seat-list write's transaction:
    /// the same version rule with the byte-identical retry first (it
    /// returns `unchanged: true` and writes nothing, so a repeated request
    /// is idempotent), the signer-leaf check (5b), the `signer_lost` and
    /// removed-user refusals, the open Text group's `seat_list_ad_sha256`
    /// and its 2.5 "Clearing", with 4c turned around (`kept -> wiped`
    /// required, every other line but `version`, `issued_at` and the signer
    /// lines equal to the stored list's). No growth gate, no seat claims,
    /// any entitlement state; `history_setting` must be on (read from the
    /// configuration). The channel must be protected with a
    /// `protected_history` carrying the list's boundary (else
    /// `InvalidOperation`); its `wipe` becomes `Requested { at: now, by:
    /// signer }` in the same transaction, unless it is already `Requested`
    /// or `Done`, which is never rewritten. The legal hold is the route's
    /// (W2), not read here.
    ///
    /// The signer continuity rule (`signer_continuity`) applies to it as
    /// [`Self::put_seat_list_as`] applies it, from `caller`, with one
    /// difference: the wipe is never a recovery. A list from the stored
    /// signer device, a listed device or the target of the last handover
    /// lands; while the stored signer is lost, no other device's wipe does
    /// (`NotOwner`).
    async fn request_history_wipe_as(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        now: Timestamp,
        caller: Option<&SeatListCaller>,
    ) -> Result<SeatListWriteOutcome>;

    /// TEST SUPPORT ONLY: [`Self::request_history_wipe_as`] with `caller:
    /// None`. This form hands the driver no identity directory facts, so
    /// the signer continuity rule is NOT applied and the handover floor is
    /// decided by device id alone. It is not compiled into a production
    /// build (`test-teardown` is the feature the route crate turns on for
    /// its tests only), and no route may call it.
    #[cfg(any(test, feature = "test-teardown"))]
    async fn request_history_wipe_unchecked(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome> {
        self.request_history_wipe_as(channel_id, submission, now, None)
            .await
    }

    /// Store a new seat list (`PUT .../seats`, 4.3 database-side steps 4,
    /// 5b, 7 and 8) in one transaction with the seat claims and releases,
    /// the open Text group's `seat_list_ad_sha256` and its new
    /// `pending_removals`. A byte-identical re-PUT of the stored row returns
    /// `unchanged: true` before any other check and writes nothing.
    ///
    /// After that return, and before the growth flag is looked at: a list
    /// that still names a user the server removed since the stored list
    /// (C1, see `seat_list_removed_users`) is refused with
    /// `SeatListNamesRemovedUsers` naming them, and writes nothing.
    ///
    /// Then: with `allow_claims == false` (the growth flag is
    /// off, decision 5 (W2)) a list that claims or reactivates any seat is
    /// `FeatureDisabled { feature: "protected_channels" }`, while a
    /// removal-only or `device_cap`-only list still lands, and in a
    /// Protected server one that claims only the signer's own seat while the
    /// stored list names them. Every newly claimed or reactivated user must
    /// be a member of the entitlement's server (its membership is claimed,
    /// else `FailedValidation`; decision 13 (W2)).
    ///
    /// S4: `history_setting` is read from the config too. Flag on or off,
    /// the list keeps the stored boundary and `pre_history` and never moves
    /// `kept -> wiped` (only `request_history_wipe_as` does), 4.3 "S4"; while
    /// the flag is off nothing may introduce history (no new boundary, no
    /// `wiped`, no wipe), so a list carrying the stored lines still lands.
    ///
    /// S2: `formats_v2` is read from the config. While the open Text group
    /// carries `signer_lost`, a list that does not resolve it (4.3 step 7)
    /// is `ProtectedChannelResecuring { reason: "owner_device_lost" }` and
    /// writes nothing; one that does clears it in the same transaction.
    /// Every write also drops the open group's `pending_device_removals`
    /// entries whose device holds no leaf (2.5 "Clearing"), and every seat
    /// it releases gets `OwnerUnseat` (or `DeviceNeverJoined`, 2.3).
    ///
    /// S2 step 4d (S2-D20): a list that releases anyone needs a non-empty
    /// `removal_reason` (the route's sanitized `X-Audit-Log-Reason`), else
    /// `RemovalReasonRequired` and nothing is written. It is decided inside
    /// the transaction against the planned releases, after the byte-identical
    /// return, so a retry without it still succeeds.
    ///
    /// The signer continuity rule (`signer_continuity`) is decided inside
    /// the transaction on the stored row it reads, from `caller`: what the
    /// route read from the identity directory (the submitting device's
    /// registered key and the caller's registered devices). After the
    /// byte-identical return and the signer-leaf check, while the stored
    /// list was signed by the same user and `recovery_signer_rule` is on,
    /// the list lands only from
    ///
    /// - (a) the stored signer device (its id, and the stored list's
    ///   signature verifies under its registered key);
    /// - (b) a device the stored authority lists, by id and registered key;
    /// - (c) with no stored authority, the device the last stored handover
    ///   above the handover floor names, by id and registered key;
    /// - (d) any OTHER registered device of the caller (never one under the
    ///   stored signer's own device id) while the stored signer is lost
    ///   (not registered, or named by the open group's `signer_lost`),
    ///   unless the stored authority lists another registered device of the
    ///   caller, which then recovers through (b);
    ///
    /// and is `NotOwner` otherwise. A list signed by another user than the
    /// stored one (a new owner) is not bound by it. With the flag off, or
    /// `caller: None`, nothing is refused by it.
    ///
    /// On a `server_scope` entitlement (a channel of a Protected server) the
    /// rule applies with the flag off too, and everyone a list seats needs a
    /// slot of the server or a free one (`SeatCapReached`). Without an active
    /// grant a list that seats anyone is `InvalidOperation`, except the
    /// signer's own seat while the stored list names them. Lists that only
    /// remove people land as anywhere.
    ///
    /// The handover floor (`SeatList::handover_floor`) is written either
    /// way: a list that is neither (a) nor (c) sets it to the length of the
    /// stored chain before this write appends to it, and every other write
    /// copies the stored value forward.
    ///
    /// While the open group carries `signer_lost`, a v1 list over a stored
    /// v1 list from another device of the same user clears it too
    /// (`resolve_signer_lost`); a v2 list still needs the authority change.
    async fn put_seat_list_as(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        allow_claims: bool,
        now: Timestamp,
        removal_reason: Option<&str>,
        caller: Option<&SeatListCaller>,
    ) -> Result<SeatListWriteOutcome>;

    /// TEST SUPPORT ONLY: [`Self::put_seat_list_as`] with `caller: None`.
    /// This form hands the driver no identity directory facts, so the
    /// signer continuity rule is NOT applied and the handover floor is
    /// decided by device id alone. It is not compiled into a production
    /// build (`test-teardown` is the feature the route crate turns on for
    /// its tests only), and no route may call it.
    #[cfg(any(test, feature = "test-teardown"))]
    async fn put_seat_list_unchecked(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        allow_claims: bool,
        now: Timestamp,
        removal_reason: Option<&str>,
    ) -> Result<SeatListWriteOutcome> {
        self.put_seat_list_as(
            channel_id,
            submission,
            allow_claims,
            now,
            removal_reason,
            None,
        )
        .await
    }

    /// A device that signs back in clears its own `signer_lost` (called at
    /// key publication, first or not). For every channel `user_id` holds
    /// an ACTIVE seat in, the open Text group's `signer_lost` is unset, in
    /// one transaction per call, when ALL hold:
    ///
    /// - the mark names `user_id` and `device_id`;
    /// - the channel's stored list names that device as its signer and its
    ///   signature verifies under `identity_key`, the key just published
    ///   (the server keeps no key of a device once its session is gone, so
    ///   this is the only way to tell the same device from another one
    ///   registered under its id);
    /// - the device still holds a leaf in that group (a replacement group
    ///   another device created for a recovery is left marked, so that
    ///   recovery can finish);
    /// - the user still holds an active seat in the channel (a mark set by
    ///   releasing the signer's own seat is not undone here);
    /// - the device is still registered under `identity_key`, checked in
    ///   the same transaction and ordered against a removal of the device
    ///   (the Reference driver holds the identity lock; Mongo writes the
    ///   identity row, so the removal's delete and this clear cannot both
    ///   land on the other's old state). A device removed while its
    ///   publication was still running clears nothing, or is marked again
    ///   by the removal's marking step, which runs after the delete.
    ///
    /// Starts from the user's seats (indexed by user): a user with no
    /// active seat stops after that one read, and one with no marked group
    /// after one more, with nothing written. Idempotent. Returns the
    /// channel ids whose mark this call cleared (sorted); the caller
    /// announces them. Not gated on any flag.
    ///
    /// This and the seat-list write (`resolve_signer_lost`) are the only
    /// two places `signer_lost` is ever cleared.
    async fn clear_returned_signer_lost(
        &self,
        user_id: &str,
        device_id: &str,
        identity_key: &str,
    ) -> Result<Vec<String>>;

    /// Create a Text group (or a Text successor), in one transaction with
    /// the read of the newest seat list whose AD hash it stores (2.5 (c)).
    ///
    /// The creator must be the current list signer's device; the group's
    /// `kind`, `seat_list_ad_sha256`, `pending_removals` and `member_added`
    /// are server-owned and set here. Without `supersedes` the generation
    /// must be 0; with it, the superseded group must be a Text group of the
    /// same channel and the generation its generation + 1, and the
    /// superseded group is closed with a `superseded_by` back-pointer. At
    /// most one open Text group per channel: a racing creator gets
    /// `Conflict` with the open Text group. A Call squat at the derived id
    /// (M9) is evicted in the same unit with its commits, join intents and
    /// queued E2EE envelopes (`group_id` = that id; A6, W2 audit).
    ///
    /// S2 (#213): the new group starts with both pending lists empty and
    /// no `rejoin_readd`; a successor COPIES the superseded group's
    /// `signer_lost`, so a create never clears it: only the 4.3 step-7 list
    /// write and the signer device signing back in
    /// ([`Self::clear_returned_signer_lost`]) do.
    ///
    /// The creator is the signer device; [`Self::create_text_mls_group_as`]
    /// names the creator rule explicitly.
    async fn create_text_mls_group(
        &self,
        group: &MlsGroup,
        supersedes: Option<&str>,
    ) -> Result<MlsGroupCreateOutcome> {
        self.create_text_mls_group_as(group, supersedes, &TextGroupCreator::SignerDevice).await
    }

    /// [`Self::create_text_mls_group`] under the 6.1 creator rule `creator`:
    /// `SignerUserRecovery` is the S2-D17d exception (#213), checked by
    /// `prepare_text_group` against the list this transaction reads;
    /// `SignerUserRecoveryAs` is that exception decided again under the
    /// signer continuity rule, on that list, the superseded group's mark
    /// and the creating user's registered devices, all three as this
    /// transaction reads them (the devices the route carried are replaced)
    async fn create_text_mls_group_as(
        &self,
        group: &MlsGroup,
        supersedes: Option<&str>,
        creator: &TextGroupCreator,
    ) -> Result<MlsGroupCreateOutcome>;

    /// Server-forced removal (kick, ban, leave, account deletion; 6.3):
    /// release the user's active seats and add a pending removal on each
    /// open Text group where the user has a device, in one transaction.
    /// `server_id = Some` limits it to that server's channels (by the
    /// entitlement's `server_id`); `None` covers every channel. Idempotent.
    /// Returns the affected channel ids (sorted).
    ///
    /// S2: each release writes `release_cause = ServerRemoval` and the 14-day
    /// cooldown, or `DeviceNeverJoined` and no cooldown when the user never
    /// received the keys (2.3, `ChannelSeat::release`). Where the user signed
    /// the channel's stored list, the open group gets `signer_lost` instead
    /// of a pending removal (S2-D15, `plan_release_group_effect`).
    ///
    /// The release never decodes a whole seat or group document (C9, W2
    /// audit): Mongo reads only `channel_id` through a projection and
    /// writes with `update_many` on the same filter, so a row carrying a
    /// field no typed read decodes still releases (and the user can still
    /// be kicked, banned or join). A row whose `channel_id` is not a string
    /// fails it closed. A list that still names a user released here is
    /// refused (`SeatListNamesRemovedUsers`, see `seat_list_removed_users`).
    async fn release_channel_seats_for_user(
        &self,
        user_id: &str,
        server_id: Option<&str>,
        now: Timestamp,
    ) -> Result<Vec<String>>;

    /// The reconciler's per-channel compare-and-set release (6.3
    /// "Reconciler"), in one transaction: the seat `{channel_id}:{user_id}`
    /// is released only while it is active AND its `seated_at` equals
    /// `expected_seated_at` (so a stale reconcile never undoes an owner
    /// re-seat); otherwise `false` and nothing is written. The release
    /// writes `cause` and the cooldown, or `DeviceNeverJoined` and no
    /// cooldown when the user never received the keys (2.3). A user with a
    /// member device in the open Text group gets one pending removal (none
    /// if one is pending).
    ///
    /// Called on the user who signed the stored list (the reconciler never
    /// does that, #222, but the primitive must not wedge): the seat is
    /// released and the open group gets `signer_lost` naming the list's
    /// signer device instead of an entry (S2-D15). Sends pause on it and the
    /// 4.3 step-7 recovery list (another owner device, an authority omitting
    /// that device) clears it and, naming the signer, reactivates the seat
    /// (a cooling seat takes no new slot); a pending entry for the signer
    /// would instead block every Add for good.
    ///
    /// Mongo claims the open Text group first; Reference takes
    /// `channel_seat_lists -> channel_seats -> mls_groups` (a suffix of the
    /// 2.5 (d) order). `true` when the seat was released.
    async fn release_channel_seat(
        &self,
        channel_id: &str,
        user_id: &str,
        expected_seated_at: Timestamp,
        cause: SeatReleaseCause,
        now: Timestamp,
    ) -> Result<bool>;

    /// The pending pass of a device revocation (6.3 "Device revocation",
    /// S2-D17a), in one transaction: every OPEN Text group holding the
    /// device gets one `pending_device_removals` entry (idempotent), except
    /// on a channel whose stored list that device signed, where the open
    /// group gets `signer_lost { cause: DeviceRevoked }` instead (if not
    /// set; whether or not the device still holds a leaf), never an entry
    /// (S2-D15). The signer is read inside the same claimed transaction
    /// (#222). Returns the channel ids whose group this call wrote (sorted;
    /// empty on a repeat). Not gated on `formats_v2`: the caller is.
    async fn add_pending_device_removal(
        &self,
        user_id: &str,
        device_id: &str,
        now: Timestamp,
    ) -> Result<Vec<String>>;

    /// One page of the channel ids holding at least one ACTIVE seat, sorted
    /// ascending, strictly after `after`, at most `limit` (`limit <= 0`:
    /// empty). The protected-access sweep pages it (6.3, S2-D14).
    async fn fetch_channels_with_active_seats(
        &self,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>>;

    /// Delete cascade (7.5): remove the channel's entitlement, seats and
    /// seat list, and every Text group of the channel (open or closed) with
    /// its commits, history links (S4, 2.8: every `mls_history_links` row
    /// held by those groups) and join intents, in one transaction. The Text
    /// group rows are deleted, not only closed (C7, W2 audit): the channel
    /// goes with this cascade and its Text group ids derive from its id, so
    /// no row is ever read again.
    ///
    /// S3: once that cascade is committed, and outside it, the channel's
    /// live, unheld blobs are marked `Deleted { ChannelDeleted }` (paged: a
    /// channel can hold more rows than one transaction should). After, not
    /// before: the cascade can fail and leave the channel in place, whose
    /// files must then still be there; and from the commit on no new upload
    /// is admitted for want of the entitlement, so the mark sees every blob
    /// but those of a request already past its checks, which the reconciler
    /// collects. A mark that fails is an error, so the caller keeps the
    /// channel and the retry marks the rest. Held rows and the storage
    /// record are kept.
    async fn delete_protected_channel_data(&self, channel_id: &str) -> Result<()>;
}
