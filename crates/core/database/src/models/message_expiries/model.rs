use iso8601_timestamp::{Duration, Timestamp};

auto_derived!(
    /// Lifecycle of a timed message's expiry row
    ///
    /// `Pending` until its deadline; the expiry task moves a due row to
    /// `Claimed` atomically (crond has no lock, so the claim is what keeps
    /// two replicas from both deleting it). A claim is fenced by its
    /// `claimed_at`: anything that changes the row (a newer claim, a hold)
    /// voids the older claim, and the task's fenced calls then answer false.
    ///
    /// `Releasing` means the task has begun releasing the message's files
    /// (`begin_file_release`). It is one way: a hold can no longer change
    /// the row, and a stale `Releasing` row is re-claimed with a new fence
    /// but stays `Releasing`, so a report can never be told the files were
    /// kept after their release began.
    #[serde(rename_all = "lowercase")]
    pub enum MessageExpiryState {
        Pending,
        Claimed,
        Releasing,
    }

    /// When the server deletes a timed (disappearing) message
    ///
    /// Written by the send path before the message itself, so a stored
    /// timed message always has one. Keyed by the message id.
    ///
    /// The expiry task's order. Any fenced call answering `false` means the
    /// claim was voided: stop and leave the row for the next run.
    ///
    /// 1. `claim_due_message_expiries`.
    /// 2. Fetch the message. Missing: delete the row only once it is older
    ///    than a grace period (the send path keeps a row whose insert failed
    ///    without proving the message absent), else leave it. Present but
    ///    not a timed message in the row's channel with the row's
    ///    `expires_at`: delete the row and leave the message alone.
    /// 3. `confirm_message_expiry_claim`.
    /// 4. Files. If the row's state is already `Releasing`, or `keep_files`
    ///    is false and `begin_file_release` answers true: mark the message's
    ///    attachments, and its forwarded snapshot's attachments, deleted. If
    ///    `keep_files` is true, the holders alive now decide
    ///    (`fetch_held_file_ids`: open reports and Take It Down holds): a
    ///    held file is hidden (`hide_attachments`: deleted and reported), so
    ///    it stops being served but the deletion job keeps it as evidence;
    ///    any other file is only marked deleted, which leaves `reported` as
    ///    it is; then the holders are read again and a hidden file no longer
    ///    held is released (`release_attachment_hold`). Nothing is ever
    ///    released on a failed read. A failed second read stops the run and
    ///    leaves the row. A failed first read stops the run with nothing
    ///    changed until the row is `MESSAGE_EXPIRY_RECLAIM_AFTER` past its
    ///    deadline; after that it is read once more, and if that fails too
    ///    every file is hidden as evidence and the run goes on. If
    ///    `begin_file_release` answers false: stop and leave the row.
    /// 5. Remove the message's mentions and unreads, in the order
    ///    `crond/src/tasks/history_wipes.rs` uses.
    /// 6. `Message::delete_keeping_files` (the files were handled in 4).
    /// 7. `finish_message_expiry`.
    pub struct MessageExpiry {
        /// The message id
        #[serde(rename = "_id")]
        pub id: String,
        /// The message's channel
        pub channel: String,
        /// When the message is due for deletion
        pub expires_at: Timestamp,
        /// Lifecycle state
        pub state: MessageExpiryState,
        /// When the row was last claimed (whole milliseconds), the fence of
        /// that claim. A claim older than [`MESSAGE_EXPIRY_RECLAIM_AFTER`] is
        /// taken again, so a run that crashed after claiming is retried
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub claimed_at: Option<Timestamp>,
        /// Set by a report (`hold_message_expiry`); nothing clears it. The
        /// message is still deleted on schedule, so the sender does not
        /// learn of the report. The flag sends the task down the held file
        /// path, where the holders alive at expiry decide each file: one an
        /// open report or a Take It Down request still holds is hidden and
        /// kept (and released by the report review when its last holder
        /// closes); one no holder holds any more (the report was closed
        /// before the expiry) is only marked deleted, so the file deletion
        /// task takes it. It is also the claim fence: a hold voids a claim
        /// in progress, and `begin_file_release` refuses a held row
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub keep_files: bool,
    }
);

/// How long a claim stands before another run may take the row again
pub const MESSAGE_EXPIRY_RECLAIM_AFTER: Duration = Duration::minutes(10);

impl MessageExpiryState {
    /// The stored (serde) name, for hand-built database filters
    pub fn as_str(&self) -> &'static str {
        match self {
            MessageExpiryState::Pending => "pending",
            MessageExpiryState::Claimed => "claimed",
            MessageExpiryState::Releasing => "releasing",
        }
    }
}

impl MessageExpiry {
    /// A claim made at or before this instant is stale at `now`
    pub fn reclaim_cutoff(now: Timestamp) -> Timestamp {
        now - MESSAGE_EXPIRY_RECLAIM_AFTER
    }

    /// `now` as a claim stores it: whole milliseconds (MongoDB's precision),
    /// so the fence a claim returns compares equal on both drivers
    pub fn claim_stamp(now: Timestamp) -> Timestamp {
        let millis = now
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64;
        Timestamp::UNIX_EPOCH + Duration::milliseconds(millis)
    }

    /// Whether a claim at `now` may take this row: a `Pending` row at or
    /// past its deadline, or a `Claimed` or `Releasing` row whose claim is
    /// stale. The MongoDB filter expresses the same predicate.
    pub fn is_claimable(&self, now: Timestamp) -> bool {
        match self.state {
            MessageExpiryState::Pending => self.expires_at <= now,
            MessageExpiryState::Claimed | MessageExpiryState::Releasing => self
                .claimed_at
                .is_none_or(|claimed_at| claimed_at <= Self::reclaim_cutoff(now)),
        }
    }

    /// The state a claim moves this row to: `Releasing` stays `Releasing`
    /// (the file release already began), anything else becomes `Claimed`
    pub fn claimed_state(&self) -> MessageExpiryState {
        match self.state {
            MessageExpiryState::Releasing => MessageExpiryState::Releasing,
            MessageExpiryState::Pending | MessageExpiryState::Claimed => {
                MessageExpiryState::Claimed
            }
        }
    }

    /// Whether this row is still under the claim fenced by `claimed_at`,
    /// in `Claimed` or `Releasing`
    pub fn is_claimed_at(&self, claimed_at: Timestamp) -> bool {
        matches!(
            self.state,
            MessageExpiryState::Claimed | MessageExpiryState::Releasing
        ) && self.claimed_at == Some(claimed_at)
    }
}
