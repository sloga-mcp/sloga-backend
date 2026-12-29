use iso8601_timestamp::Timestamp;
use revolt_config::config;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result};

use crate::{
    events::client::EventV1,
    util::{noemail_guard::is_welcome_server, permissions::DatabasePermissionQuery},
    Channel, Database, File, Server, SystemMessage, User, PROTECTED_SCOPE_SEATS,
    PROTECTED_SCOPE_TEXT_GROUP,
};

fn default_true() -> bool {
    true
}

fn is_true(x: &bool) -> bool {
    *x
}

auto_derived_partial!(
    /// Server Member
    pub struct Member {
        /// Unique member id
        #[serde(rename = "_id")]
        pub id: MemberCompositeKey,

        /// Time at which this user joined the server
        pub joined_at: Timestamp,

        /// Member's nickname
        #[serde(skip_serializing_if = "Option::is_none")]
        pub nickname: Option<String>,
        /// Member's pronouns
        #[serde(skip_serializing_if = "Option::is_none")]
        pub pronouns: Option<String>,
        /// Avatar attachment
        #[serde(skip_serializing_if = "Option::is_none")]
        pub avatar: Option<File>,

        /// Member's roles
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub roles: Vec<String>,
        /// Timestamp this member is timed out until
        #[serde(skip_serializing_if = "Option::is_none")]
        pub timeout: Option<Timestamp>,

        /// Whether the member is server-wide voice muted
        #[serde(skip_serializing_if = "is_true", default = "default_true")]
        pub can_publish: bool,
        /// Whether the member is server-wide voice deafened
        #[serde(skip_serializing_if = "is_true", default = "default_true")]
        pub can_receive: bool,
        // This value only exists in the database, not the models.
        // If it is not-None, the database layer should return None to member fetching queries.
        // pub pending_deletion_at: Option<Timestamp>
    },
    "PartialMember"
);

auto_derived!(
    /// Composite primary key consisting of server and user id
    #[derive(Hash, Default)]
    pub struct MemberCompositeKey {
        /// Server Id
        pub server: String,
        /// User Id
        pub user: String,
    }

    /// Optional fields on server member object
    pub enum FieldsMember {
        Nickname,
        Pronouns,
        Avatar,
        Roles,
        Timeout,
        CanReceive,
        CanPublish,
        JoinedAt,
        VoiceChannel,
    }

    /// Member removal intention
    pub enum RemovalIntention {
        Leave,
        Kick,
        Ban,
    }
);

/// What a removal that went through left the caller to answer (protected
/// channels 6.3, decision 11 (W2))
#[derive(Debug)]
#[must_use = "a pending release is an error the caller must return after its own follow-ups"]
pub enum RemovalOutcome {
    /// The member is removed and both seat releases succeeded
    Removed,
    /// The member is removed (the membership is gone and `ServerMemberLeave`
    /// went out), but the second seat release failed. The caller still runs
    /// its own follow-ups (audit entry, voice eviction), then returns this
    /// error: the removal fails (500, never "removed").
    ReleasePending(revolt_result::Error),
}

impl RemovalOutcome {
    /// `Ok` once removed with every seat released, the kept release error
    /// otherwise
    pub fn into_result(self) -> Result<()> {
        match self {
            RemovalOutcome::Removed => Ok(()),
            RemovalOutcome::ReleasePending(error) => Err(error),
        }
    }
}

impl Default for Member {
    fn default() -> Self {
        Self {
            id: Default::default(),
            joined_at: Timestamp::now_utc(),
            nickname: None,
            pronouns: None,
            avatar: None,
            roles: vec![],
            timeout: None,
            can_publish: true,
            can_receive: true,
        }
    }
}

/// Why a guest account is refused a membership
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuestJoinRefusal {
    /// Guest access is switched off (`[features.guests] enabled`)
    GuestsDisabled,
    /// The server does not take this guest
    GuestNotAllowed,
}

/// Whether the account joining `server_id` is refused for being a guest.
/// `None` lets the join go on to the checks every account gets.
///
/// An account that is not a guest is never refused here. A guest gets in
/// only when all of these hold: guest access is switched on, the server is
/// not the Welcome server, it is the one server the guest was made for
/// (`guest_server`, fixed when the guest is created), and that server's
/// owner has turned "Allow guests" on (`allow_guests`).
///
/// A guest is never a member of the Welcome server. That is deliberate, and
/// this is the one place the rule is enforced for every way of joining
/// (invite, discovery, onboarding, the join after an email is confirmed, an
/// import): they all go through [`Member::create`]. The Welcome server is
/// looked at first, and both ways out of that branch refuse, so no setting
/// below it (the switch, the guest's own server, "Allow guests") can let a
/// guest in. Only the reason differs: `GuestsDisabled` while guest access
/// is off, `GuestNotAllowed` otherwise. `welcome` is
/// `[features] welcome_server`; unset or empty, no server is the Welcome
/// server.
fn guest_join_refusal(
    is_guest: bool,
    guest_server: Option<&str>,
    server_id: &str,
    allow_guests: bool,
    welcome: Option<&str>,
    guests_enabled: bool,
) -> Option<GuestJoinRefusal> {
    if !is_guest {
        return None;
    }

    if is_welcome_server(server_id, welcome) {
        return Some(if guests_enabled {
            GuestJoinRefusal::GuestNotAllowed
        } else {
            GuestJoinRefusal::GuestsDisabled
        });
    }

    if !guests_enabled {
        return Some(GuestJoinRefusal::GuestsDisabled);
    }

    // A guest lives in exactly one server. A guest with no server on record
    // matches none.
    if guest_server != Some(server_id) {
        return Some(GuestJoinRefusal::GuestNotAllowed);
    }

    if !allow_guests {
        return Some(GuestJoinRefusal::GuestNotAllowed);
    }

    None
}

#[allow(clippy::disallowed_methods)]
impl Member {
    /// Create a new member in a server
    ///
    /// Every join goes through here, so this is where a guest account is
    /// held to its one server and kept out of the Welcome server (see
    /// `guest_join_refusal`), and where a bot is kept out of a Protected
    /// server.
    pub async fn create(
        db: &Database,
        server: &Server,
        user: &User,
        channels: Option<Vec<Channel>>,
    ) -> Result<(Member, Vec<Channel>)> {
        let config = config().await;

        Self::create_with_guest_settings(
            db,
            server,
            user,
            channels,
            config.features.welcome_server.as_deref(),
            config.features.guests.enabled,
        )
        .await
    }

    /// [`Member::create`], given the two settings the guest rules read: the
    /// Welcome server's id and whether guest access is switched on. Private,
    /// and called only by `create` (and by this file's tests, which cannot
    /// change the settings of a running process).
    async fn create_with_guest_settings(
        db: &Database,
        server: &Server,
        user: &User,
        channels: Option<Vec<Channel>>,
        welcome: Option<&str>,
        guests_enabled: bool,
    ) -> Result<(Member, Vec<Channel>)> {
        // The guest rules come first, before the ban lookup and before
        // anything is read or written for the join.
        if let Some(refusal) = guest_join_refusal(
            user.is_guest(),
            user.guest.as_ref().map(|guest| guest.server.as_str()),
            &server.id,
            server.allow_guests,
            welcome,
            guests_enabled,
        ) {
            return Err(match refusal {
                GuestJoinRefusal::GuestsDisabled => create_error!(GuestsDisabled),
                GuestJoinRefusal::GuestNotAllowed => create_error!(GuestNotAllowed),
            });
        }

        // A Protected server takes neither bots nor guests, whatever its
        // guest setting says
        if server.protected_mode && (user.bot.is_some() || user.is_guest()) {
            return Err(create_error!(InvalidOperation));
        }

        if db.fetch_ban(&server.id, &user.id).await.is_ok() {
            return Err(create_error!(Banned));
        }

        if db.fetch_member(&server.id, &user.id).await.is_ok() {
            return Err(create_error!(AlreadyInServer));
        }

        // Protected channels (6.3, decision 11 (W2)): a non-member never
        // legitimately holds a seat. One can be left behind by a removal whose
        // second release failed; it is released before the membership exists,
        // so a rejoin cannot quietly hand decryption access back. Runs after
        // the membership check, so a current member's seats are never touched.
        let released = db
            .release_channel_seats_for_user(&user.id, Some(&server.id), Timestamp::now_utc())
            .await?;
        Self::publish_seat_release(&released).await;

        let mut member = Member {
            id: MemberCompositeKey {
                server: server.id.to_string(),
                user: user.id.to_string(),
            },
            ..Default::default()
        };

        if let Some(updated) = db.insert_or_merge_member(&member).await? {
            member = updated;
        }

        let should_fetch = channels.is_none();
        let mut channels = channels.unwrap_or_default();

        if should_fetch {
            let query = DatabasePermissionQuery::new(db, user).server(server);
            let existing_channels = db.fetch_channels(&server.channels).await?;

            for channel in existing_channels {
                let mut channel_query = query.clone().channel(&channel);

                if calculate_channel_permissions(&mut channel_query)
                    .await
                    .has_channel_permission(ChannelPermission::ViewChannel)
                {
                    channels.push(channel);
                }
            }
        }

        let emojis = db.fetch_emoji_by_parent_id(&server.id).await?;
        let stickers = db.fetch_stickers_by_server_id(&server.id).await.unwrap_or_default();

        #[allow(unused_mut)]
        let mut voice_states = Vec::new();

        #[cfg(feature = "voice")]
        for channel in &channels {
            if let Ok(Some(voice_state)) = crate::voice::get_channel_voice_state(
                &crate::voice::UserVoiceChannel::from_channel(channel),
            )
            .await
            {
                voice_states.push(voice_state)
            }
        }

        EventV1::ServerMemberJoin {
            id: server.id.clone(),
            user: user.id.clone(),
            member: member.clone().into(),
        }
        .p(server.id.clone())
        .await;

        EventV1::ServerCreate {
            id: server.id.clone(),
            server: server.clone().into(),
            channels: channels
                .clone()
                .into_iter()
                .map(|channel| channel.into())
                .collect(),
            emojis: emojis.into_iter().map(|emoji| emoji.into()).collect(),
            stickers: stickers.into_iter().map(|s| s.into()).collect(),
            voice_states,
        }
        .private(user.id.clone())
        .await;

        // A guest joining posts no "joined" notice: guests come and go in
        // numbers and would flood the channel. Members still get
        // `ServerMemberJoin` above, so their member lists update.
        if !user.is_guest() {
            if let Some(id) = server
                .system_messages
                .as_ref()
                .and_then(|x| x.user_joined.as_ref())
            {
                SystemMessage::UserJoined {
                    id: user.id.clone(),
                }
                .into_message(id.to_string())
                .send_without_notifications(db, None, None, false, false, false)
                .await
                .ok();
            }
        }

        Ok((member, channels))
    }

    /// Update member data
    pub async fn update(
        &mut self,
        db: &Database,
        partial: PartialMember,
        remove: Vec<FieldsMember>,
    ) -> Result<()> {
        for field in &remove {
            self.remove_field(field);
        }

        self.apply_options(partial.clone());

        db.update_member(&self.id, &partial, remove.clone()).await?;

        EventV1::ServerMemberUpdate {
            id: self.id.clone().into(),
            data: partial.into(),
            clear: remove.into_iter().map(|field| field.into()).collect(),
        }
        .p(self.id.server.clone())
        .await;

        Ok(())
    }

    pub fn remove_field(&mut self, field: &FieldsMember) {
        match field {
            FieldsMember::JoinedAt => {}
            FieldsMember::Avatar => self.avatar = None,
            FieldsMember::Nickname => self.nickname = None,
            FieldsMember::Pronouns => self.pronouns = None,
            FieldsMember::Roles => self.roles.clear(),
            FieldsMember::Timeout => self.timeout = None,
            FieldsMember::CanReceive => self.can_receive = true,
            FieldsMember::CanPublish => self.can_publish = true,
            FieldsMember::VoiceChannel => {}
        }
    }

    /// Get this user's current ranking
    ///
    /// Lower is higher. The owner outranks every role, whatever roles they
    /// hold: an owner with no roles used to rank `i64::MAX`, the very bottom,
    /// so anyone with a moderation permission passed the rank check against them.
    pub fn get_ranking(&self, server: &Server) -> i64 {
        if self.id.user == server.owner {
            return i64::MIN;
        }

        let mut value = i64::MAX;
        for role in &self.roles {
            if let Some(role) = server.roles.get(role) {
                if role.rank < value {
                    value = role.rank;
                }
            }
        }

        value
    }

    /// Check whether this member is in timeout
    pub fn in_timeout(&self) -> bool {
        if let Some(timeout) = self.timeout {
            *timeout > *Timestamp::now_utc()
        } else {
            false
        }
    }

    /// Remove member from server
    ///
    /// A failed second seat release is returned as the error, once the
    /// removal is complete. A caller with follow-ups of its own (an audit
    /// entry, a voice eviction) uses [`Member::remove_with_outcome`] instead,
    /// so the release error cannot make it skip them.
    pub async fn remove(
        self,
        db: &Database,
        server: &Server,
        intention: RemovalIntention,
        silent: bool,
    ) -> Result<()> {
        self.remove_with_outcome(db, server, intention, silent)
            .await?
            .into_result()
    }

    /// Remove member from server. `Err` means the removal did not happen,
    /// or stopped part way before the membership was gone (the first seat
    /// release, the thread cascade or the soft delete failed): a retry runs
    /// it again. A removal that went through answers
    /// [`RemovalOutcome::ReleasePending`] when its second seat release
    /// failed: the caller runs its own follow-ups, then returns that error.
    pub async fn remove_with_outcome(
        self,
        db: &Database,
        server: &Server,
        intention: RemovalIntention,
        silent: bool,
    ) -> Result<RemovalOutcome> {
        // Protected channels (6.3, decision 11 (W2)), first release: the user's
        // seats in this server's protected channels, plus a pending removal on
        // each open Text group they are in. It runs before every other step, so
        // a failure has no side effect at all: the membership, the thread rows
        // and every event stay as they were. What it released is announced at
        // once, as a step below may still fail and a retry would release (and
        // announce) nothing.
        let first = db
            .release_channel_seats_for_user(
                &self.id.user,
                Some(&self.id.server),
                Timestamp::now_utc(),
            )
            .await?;
        Self::publish_seat_release(&first).await;

        // Thread membership cascade: drop the member's thread rows in this server
        // so a departed member stops being a thread push target. This is hygiene,
        // not the gate: the thread push path filters recipients by live server
        // membership itself. Runs before the soft delete and propagates errors, so
        // a failure leaves the member in place and a retried removal redoes it.
        for thread_id in db
            .fetch_joined_thread_ids(&self.id.user, &self.id.server)
            .await?
        {
            db.leave_thread(&thread_id, &self.id.user).await?;
            EventV1::ThreadMemberLeave {
                id: thread_id,
                user: self.id.user.to_string(),
            }
            .p(self.id.server.to_string())
            .await;
        }

        db.soft_delete_member(&self.id).await?;

        // Second release: a seat PUT that landed between the first release and
        // the soft delete could have seated the user again (from here on its
        // membership claim matches nothing). The result is kept, not returned
        // yet: `ServerMemberLeave` below is the only thing that unsubscribes the
        // removed user's live socket, so it must go out once the membership is
        // gone. The error is handed back at the very end, as
        // `RemovalOutcome::ReleasePending`.
        let released = db
            .release_channel_seats_for_user(
                &self.id.user,
                Some(&self.id.server),
                Timestamp::now_utc(),
            )
            .await;
        // Only a release that succeeded is announced
        if let Ok(second) = &released {
            Self::publish_seat_release(second).await;
        }

        // Someone who is gone no longer asks for a seat. Only a Protected
        // server keeps such requests. A failure is logged, never handed
        // back: the member is already removed.
        if server.protected_mode {
            if let Err(error) = db
                .delete_server_seat_requests(&self.id.user, Some(&self.id.server))
                .await
            {
                error!(
                    "a removed member's seat request stayed in {}: {error}",
                    self.id.server
                );
            }
        }

        // Calendar cascade (slice F): drop the member's RSVP rows for this server so
        // they stop appearing as attendees/counts. Best-effort — a leave/kick/ban must
        // never fail on calendar cleanup; crond reminder + cancel delivery also
        // live-filter by membership as the safety net for exactly this window.
        db.delete_rsvps_for_member(&self.id.server, &self.id.user)
            .await
            .ok();

        // Boost cascade (Discord parity): a departing member's boosts return
        // to their inventory. Best-effort like the RSVP cascade — a
        // leave/kick/ban must never fail on boost cleanup; the crond
        // self-heal recount is the safety net.
        if let Ok(freed) = db
            .deallocate_server_boosts(&self.id.user, &self.id.server, None)
            .await
        {
            if freed > 0 {
                crate::ServerBoost::recount_for_server(db, &self.id.server)
                    .await
                    .ok();
            }
        }

        EventV1::ServerMemberLeave {
            id: self.id.server.to_string(),
            user: self.id.user.to_string(),
            reason: intention.clone().into(),
        }
        .p(self.id.server.to_string())
        .await;

        // A guest stops being accepted the moment its membership is gone,
        // whichever path removed it, and the purge task deletes the account.
        // For any other account this by-id update matches nothing. A failure
        // is logged, never handed back: the member is already removed.
        if let Err(error) = db
            .expire_guest_in_server(&self.id.user, &self.id.server, Timestamp::now_utc())
            .await
        {
            error!("a removed guest could not be marked expired: {error}");
        }

        if !silent {
            if let Some(id) = server
                .system_messages
                .as_ref()
                .and_then(|x| match intention {
                    RemovalIntention::Leave => x.user_left.as_ref(),
                    RemovalIntention::Kick => x.user_kicked.as_ref(),
                    RemovalIntention::Ban => x.user_banned.as_ref(),
                })
            {
                // A guest leaving posts no "left" notice, as its join posted
                // none. Members still get `ServerMemberLeave` above. A kick
                // or a ban is a moderation action and is posted for a guest
                // as for anyone. The account is read only for a leave that
                // would post; when it cannot be read the notice is posted,
                // as before.
                let guest_leaving = matches!(intention, RemovalIntention::Leave)
                    && db
                        .fetch_user(&self.id.user)
                        .await
                        .is_ok_and(|user| user.is_guest());

                if !guest_leaving {
                    match intention {
                        RemovalIntention::Leave => SystemMessage::UserLeft { id: self.id.user },
                        RemovalIntention::Kick => SystemMessage::UserKicked { id: self.id.user },
                        RemovalIntention::Ban => SystemMessage::UserBanned { id: self.id.user },
                    }
                    .into_message(id.to_string())
                    // TODO: support notifications here in the future?
                    .send_without_notifications(db, None, None, false, false, false)
                    .await
                    .ok();
                }
            }
        }

        // A failed second release fails the removal (500, never "removed"),
        // though the membership is gone and the leave event went out. It is
        // handed back, not returned, so the caller's own follow-ups (the kick
        // and ban audit entries, every voice eviction) still run first. The
        // seat shows to the owner as `seated_without_access`; a ban releases
        // it with no member needed, and a rejoin releases it first
        // (`Member::create`).
        Ok(match released {
            Ok(_) => RemovalOutcome::Removed,
            Err(error) => RemovalOutcome::ReleasePending(error),
        })
    }

    /// `ProtectedChannelChanged` (7.5, S2-D18) for each channel a
    /// server-forced release (`release_channel_seats_for_user`: kick, ban,
    /// leave, rejoin, account deletion) returned, called only once that
    /// release succeeded. The result does not tell a released seat from a
    /// write to the open Text group (a pending removal, or `signer_lost`),
    /// so each event names both scopes: the remaining members' removal duty
    /// (S2-D19) reads `GET .../text_group`. On the channel topic, so only
    /// viewers receive it, as the reconciler's event.
    pub(crate) async fn publish_seat_release(channel_ids: &[String]) {
        for channel_id in channel_ids {
            let event = EventV1::ProtectedChannelChanged {
                id: channel_id.clone(),
                scope: vec![
                    PROTECTED_SCOPE_SEATS.to_string(),
                    PROTECTED_SCOPE_TEXT_GROUP.to_string(),
                ],
            };
            #[cfg(test)]
            record_seat_release_event(channel_id, &event);
            event.p(channel_id.clone()).await;
        }
    }
}

// What `Member::publish_seat_release` published inside
// `Member::capture_seat_release_events`, as `(topic, event JSON)`
#[cfg(test)]
tokio::task_local! {
    static SEAT_RELEASE_EVENTS: std::cell::RefCell<Vec<(String, String)>>;
}

#[cfg(test)]
fn record_seat_release_event(topic: &str, event: &EventV1) {
    let _ = SEAT_RELEASE_EVENTS.try_with(|sent| {
        sent.borrow_mut()
            .push((topic.to_string(), serde_json::to_string(event).unwrap()))
    });
}

#[cfg(test)]
impl Member {
    /// Run `run` and return what it published through
    /// [`Member::publish_seat_release`], as `(topic, event JSON)`. The
    /// capture is task-local, so tests running in parallel never see each
    /// other's events.
    pub(crate) async fn capture_seat_release_events<T>(
        run: impl std::future::Future<Output = T>,
    ) -> (T, Vec<(String, String)>) {
        SEAT_RELEASE_EVENTS
            .scope(std::cell::RefCell::new(Vec::new()), async move {
                let output = run.await;
                (output, SEAT_RELEASE_EVENTS.with(|sent| sent.take()))
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_models::v0::DataCreateServer;
    use revolt_result::ErrorType;

    use super::{guest_join_refusal, GuestJoinRefusal};
    use crate::{
        BotInformation, Channel, ChannelEntitlement, ChannelEntitlementSource,
        ChannelEntitlementState, ChannelSeat, Database, GuestInfo, Member, MessageFilter,
        MessageQuery, MessageTimePeriod, PartialMember, PartialUser, RemovalIntention,
        RemovalOutcome, SeatReleaseCause, Server, SystemMessage, SystemMessageChannels, User,
    };

    #[tokio::test]
    async fn muted_member_rejoin() {
        database_test!(|db| async move {
            match db {
                crate::Database::Reference(_) => return,
                crate::Database::MongoDb(_) => (),
            }
            let owner = User::create(&db, "Server Owner".to_string(), None, None)
                .await
                .unwrap();

            let kickable_user = User::create(&db, "Member".to_string(), None, None)
                .await
                .unwrap();

            let server = Server::create(
                &db,
                DataCreateServer {
                    name: "Server".to_string(),
                    description: None,
                    nsfw: None,
                    protected_mode: None,
                },
                &owner,
                false,
            )
            .await
            .unwrap()
            .0;

            Member::create(&db, &server, &owner, None).await.unwrap();
            let mut kickable_member = Member::create(&db, &server, &kickable_user, None)
                .await
                .unwrap()
                .0;

            kickable_member
                .update(
                    &db,
                    PartialMember {
                        timeout: Some(Timestamp::now_utc() + Duration::minutes(5)),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .unwrap();

            assert!(kickable_member.in_timeout());

            kickable_member
                .remove(&db, &server, RemovalIntention::Kick, false)
                .await
                .unwrap();

            let kickable_member = Member::create(&db, &server, &kickable_user, None)
                .await
                .unwrap()
                .0;

            assert!(kickable_member.in_timeout())
        });
    }

    /// Removing a member drops their thread rows in that server (so they stop
    /// being a thread push target) and leaves their rows in other servers alone.
    #[tokio::test]
    async fn remove_drops_thread_memberships_in_that_server_only() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MRT Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRT Member".to_string(), None, None)
                .await
                .unwrap();

            let new_server = |name: &str| DataCreateServer {
                name: name.to_string(),
                description: None,
                nsfw: None,
                protected_mode: None,
            };
            let server = Server::create(&db, new_server("01MRT S"), &owner, false)
                .await
                .unwrap()
                .0;
            let other_server = Server::create(&db, new_server("01MRT S2"), &owner, false)
                .await
                .unwrap()
                .0;

            let thread = |id: &str, server: &str| Channel::Thread {
                id: id.to_string(),
                server: server.to_string(),
                parent_channel: "01MRTPARENT".to_string(),
                name: id.to_string(),
                creator: owner.id.clone(),
                origin_message_id: None,
                last_message_id: None,
                archived: false,
                archived_timestamp: None,
                auto_archive_minutes: Channel::default_auto_archive_minutes(),
                locked: false,
                applied_tags: vec![],
            };
            for channel in [
                thread("01MRTTHREAD1", &server.id),
                thread("01MRTTHREAD2", &server.id),
                thread("01MRTTHREAD9", &other_server.id),
            ] {
                db.insert_channel(&channel).await.unwrap();
            }

            // No timeout on either membership: the reference driver panics on
            // soft-deleting a timed-out member.
            let member = Member::create(&db, &server, &user, None).await.unwrap().0;
            Member::create(&db, &other_server, &user, None)
                .await
                .unwrap();

            for thread_id in ["01MRTTHREAD1", "01MRTTHREAD2", "01MRTTHREAD9"] {
                assert!(db.join_thread_if_absent(thread_id, &user.id).await.unwrap());
            }

            let joined: HashSet<String> = db
                .fetch_joined_thread_ids(&user.id, &server.id)
                .await
                .unwrap()
                .into_iter()
                .collect();
            assert_eq!(
                joined,
                HashSet::from(["01MRTTHREAD1".to_string(), "01MRTTHREAD2".to_string()]),
                "precondition: the user has joined both threads in S"
            );

            member
                .remove(&db, &server, RemovalIntention::Ban, false)
                .await
                .unwrap();

            assert!(
                db.fetch_joined_thread_ids(&user.id, &server.id)
                    .await
                    .unwrap()
                    .is_empty(),
                "removal must drop the member's thread rows in S"
            );
            assert!(
                !db.fetch_thread_members("01MRTTHREAD1")
                    .await
                    .unwrap()
                    .iter()
                    .any(|row| row.id.user == user.id),
                "removal must drop the member from T1's member list"
            );
            assert_eq!(
                db.fetch_joined_thread_ids(&user.id, &other_server.id)
                    .await
                    .unwrap(),
                vec!["01MRTTHREAD9".to_string()],
                "thread rows in another server must survive"
            );
        });
    }

    // ---- protected channels: seat release on removal and rejoin ----------
    // (design 6.3, decision 11 (W2))

    const SEATED_HERE: &str = "01J9Z3K4M5N6P7Q8R9S0TMRS01";
    const SEATED_ELSEWHERE: &str = "01J9Z3K4M5N6P7Q8R9S0TMRS02";
    const SEATED_LATER: &str = "01J9Z3K4M5N6P7Q8R9S0TMRS03";

    fn new_server(name: &str) -> DataCreateServer {
        DataCreateServer {
            name: name.to_string(),
            description: None,
            nsfw: None,
            protected_mode: None,
        }
    }

    /// An active entitlement for `channel_id` in `server_id`: a server-scoped
    /// release finds the server's protected channels by it
    async fn entitle(db: &Database, channel_id: &str, server_id: &str) {
        let now = Timestamp::now_utc();
        db.upsert_channel_entitlement(
            &ChannelEntitlement {
                id: ulid::Ulid::new().to_string(),
                channel_id: channel_id.to_string(),
                server_id: server_id.to_string(),
                source: ChannelEntitlementSource::AdminGrant,
                slot_cap: 10,
                device_cap: None,
                state: ChannelEntitlementState::Active,
                granted_by: "admin".to_string(),
                created_at: now,
                server_scope: false,
            },
            now,
        )
        .await
        .unwrap();
    }

    /// An ACTIVE seat row written straight to the store, bypassing the seat
    /// PUT (which refuses to seat a non-member)
    async fn seat_raw(db: &Database, channel_id: &str, user_id: &str) {
        let seat = ChannelSeat {
            id: ChannelSeat::composite_id(channel_id, user_id),
            channel_id: channel_id.to_string(),
            user_id: user_id.to_string(),
            seated_at: Timestamp::now_utc(),
            released_at: None,
            cooldown_until: None,
            release_cause: None,
            keys_received_at: None,
        };
        match db {
            Database::Reference(reference) => {
                reference
                    .channel_seats
                    .lock()
                    .await
                    .insert(seat.id.clone(), seat);
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ChannelSeat>("channel_seats")
                    .insert_one(&seat)
                    .await
                    .unwrap();
            }
        }
    }

    /// Stamp the seat's `keys_received_at` in the store, as the Text commit
    /// adding the user's first device does (2.3): a forced release of it
    /// then cools 14 days instead of freeing it (S2-D21)
    async fn mark_keys_received(db: &Database, channel_id: &str, user_id: &str) {
        let id = ChannelSeat::composite_id(channel_id, user_id);
        let now = Timestamp::now_utc();
        match db {
            Database::Reference(reference) => {
                reference
                    .channel_seats
                    .lock()
                    .await
                    .get_mut(&id)
                    .expect("a seat row")
                    .keys_received_at = Some(now);
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let collection = mongo.col::<ChannelSeat>("channel_seats");
                let mut seat = collection
                    .find_one(bson::doc! { "_id": &id })
                    .await
                    .unwrap()
                    .expect("a seat row");
                seat.keys_received_at = Some(now);
                let result = collection
                    .replace_one(bson::doc! { "_id": &id }, &seat)
                    .await
                    .unwrap();
                assert_eq!(result.matched_count, 1);
            }
        }
    }

    /// The user's seat row in `channel_id`
    async fn seat_of(db: &Database, channel_id: &str, user_id: &str) -> ChannelSeat {
        db.fetch_channel_seats_for_user(user_id)
            .await
            .unwrap()
            .into_iter()
            .find(|seat| seat.channel_id == channel_id)
            .expect("a seat row")
    }

    /// The 7.5 event a server-forced release owes `channel_id`, as
    /// `(topic, event JSON)`: the exact topic is the CHANNEL topic (viewers
    /// only, never the server or a user topic), and the exact JSON names no
    /// user
    fn seat_release_event(channel_id: &str) -> (String, String) {
        (
            channel_id.to_string(),
            format!(
                r#"{{"type":"ProtectedChannelChanged","id":"{channel_id}","scope":["seats","text_group"]}}"#
            ),
        )
    }

    /// A kick releases the member's seat in that server's protected channels
    /// (active to cooling: the member had received the keys) and leaves
    /// their seat in another server alone. Mutation: both releases removed
    /// from `remove`.
    #[tokio::test]
    async fn a_kick_releases_the_seat_in_that_server_only() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MRS Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRS Member".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRS S"), &owner, false)
                .await
                .unwrap()
                .0;
            let other_server = Server::create(&db, new_server("01MRS S2"), &owner, false)
                .await
                .unwrap()
                .0;

            // No timeout on the membership: the reference driver panics on
            // soft-deleting a timed-out member.
            let member = Member::create(&db, &server, &user, None).await.unwrap().0;
            Member::create(&db, &other_server, &user, None)
                .await
                .unwrap();

            entitle(&db, SEATED_HERE, &server.id).await;
            entitle(&db, SEATED_ELSEWHERE, &other_server.id).await;
            seat_raw(&db, SEATED_HERE, &user.id).await;
            seat_raw(&db, SEATED_ELSEWHERE, &user.id).await;
            mark_keys_received(&db, SEATED_HERE, &user.id).await;

            member
                .remove(&db, &server, RemovalIntention::Kick, false)
                .await
                .unwrap();

            let released = seat_of(&db, SEATED_HERE, &user.id).await;
            assert!(
                !released.is_active(),
                "the kick must release the seat in S: {released:?}"
            );
            assert!(
                released.is_cooling(Timestamp::now_utc()),
                "a released seat cools down: {released:?}"
            );
            assert!(
                seat_of(&db, SEATED_ELSEWHERE, &user.id).await.is_active(),
                "the seat in another server must survive"
            );
            assert!(
                db.fetch_member(&server.id, &user.id).await.is_err(),
                "the member is removed"
            );
        });
    }

    /// 2.3 (S2-D21): a kick releases a seat whose user never received the
    /// keys with `DeviceNeverJoined` and no cooldown, so the slot is free at
    /// once
    #[tokio::test]
    async fn a_kick_frees_a_never_joined_seat_at_once() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MRN Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRN Member".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRN S"), &owner, false)
                .await
                .unwrap()
                .0;

            let member = Member::create(&db, &server, &user, None).await.unwrap().0;
            entitle(&db, SEATED_HERE, &server.id).await;
            seat_raw(&db, SEATED_HERE, &user.id).await;

            member
                .remove(&db, &server, RemovalIntention::Kick, false)
                .await
                .unwrap();

            let released = seat_of(&db, SEATED_HERE, &user.id).await;
            assert!(!released.is_active(), "released: {released:?}");
            assert_eq!(
                released.release_cause,
                Some(SeatReleaseCause::DeviceNeverJoined),
                "{released:?}"
            );
            assert_eq!(released.cooldown_until, None, "{released:?}");
            assert!(
                !released.is_cooling(Timestamp::now_utc()),
                "a never-joined seat must not cool: {released:?}"
            );
        });
    }

    /// 7.5 / S2-D18 (W2 audit MAJOR-1): a kick of a seated member announces
    /// the channel once, on the channel topic, naming both scopes. On
    /// MONGODB the member also holds a leaf in the open Text group, so the
    /// same release queues their pending removal: the event is what starts
    /// the remaining members' removal duty (S2-D19). Control: the first
    /// release's announcement dropped.
    #[tokio::test]
    async fn a_kick_of_a_seated_member_announces_the_channel() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MRE Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRE Member".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRE S"), &owner, false)
                .await
                .unwrap()
                .0;

            let member = Member::create(&db, &server, &user, None).await.unwrap().0;
            entitle(&db, SEATED_HERE, &server.id).await;
            seat_raw(&db, SEATED_HERE, &user.id).await;
            #[cfg(feature = "mongodb")]
            if let Database::MongoDb(mongo) = &db {
                text_group_raw(mongo, "01MREGROUP", SEATED_HERE, &[&owner.id, &user.id]).await;
            }

            let (removed, sent) = Member::capture_seat_release_events(member.remove(
                &db,
                &server,
                RemovalIntention::Kick,
                false,
            ))
            .await;
            removed.expect("the kick went through");

            assert!(!seat_of(&db, SEATED_HERE, &user.id).await.is_active());
            assert_eq!(
                sent,
                vec![seat_release_event(SEATED_HERE)],
                "a kick that released a seat announces its channel once (7.5)"
            );
            #[cfg(feature = "mongodb")]
            if let Database::MongoDb(_) = &db {
                let group = db.fetch_mls_group("01MREGROUP").await.unwrap();
                assert!(
                    group
                        .pending_removals
                        .iter()
                        .any(|pending| pending.user_id == user.id),
                    "precondition: the release queued the pending removal: {group:?}"
                );
            }
        });
    }

    /// A kick of a member seated in none of the server's protected channels
    /// announces nothing, not even the channel they are seated in in another
    /// server (the release is scoped to the server). Control: the
    /// announcement taken from the user's seats read before the release.
    #[tokio::test]
    async fn a_seat_free_kick_announces_nothing() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MRQ Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRQ Member".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRQ S"), &owner, false)
                .await
                .unwrap()
                .0;
            let other_server = Server::create(&db, new_server("01MRQ S2"), &owner, false)
                .await
                .unwrap()
                .0;

            let member = Member::create(&db, &server, &user, None).await.unwrap().0;
            Member::create(&db, &other_server, &user, None)
                .await
                .unwrap();
            entitle(&db, SEATED_HERE, &server.id).await;
            entitle(&db, SEATED_ELSEWHERE, &other_server.id).await;
            seat_raw(&db, SEATED_ELSEWHERE, &user.id).await;

            let (removed, sent) = Member::capture_seat_release_events(member.remove(
                &db,
                &server,
                RemovalIntention::Kick,
                false,
            ))
            .await;
            removed.expect("the kick went through");

            assert!(
                sent.is_empty(),
                "a kick that released nothing announces nothing: {sent:?}"
            );
            assert!(
                seat_of(&db, SEATED_ELSEWHERE, &user.id).await.is_active(),
                "precondition: the seat in another server survives"
            );
        });
    }

    /// A non-member never holds a seat: a rejoin releases one left behind (by
    /// a removal whose second release failed), and a repeated join by a
    /// CURRENT member is refused without touching their seats. Mutations: the
    /// release dropped from `create`; the release moved above the membership
    /// check.
    #[tokio::test]
    async fn a_rejoin_releases_a_seat_left_behind() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MRJ Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRJ Member".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRJ S"), &owner, false)
                .await
                .unwrap()
                .0;

            entitle(&db, SEATED_HERE, &server.id).await;
            entitle(&db, SEATED_LATER, &server.id).await;
            seat_raw(&db, SEATED_HERE, &user.id).await;
            assert!(
                db.fetch_member(&server.id, &user.id).await.is_err(),
                "precondition: the seated user is not a member"
            );

            let (joined, sent) =
                Member::capture_seat_release_events(Member::create(&db, &server, &user, None))
                    .await;
            joined.unwrap();

            let left_behind = seat_of(&db, SEATED_HERE, &user.id).await;
            assert!(
                !left_behind.is_active(),
                "the rejoin must release the seat left behind: {left_behind:?}"
            );
            assert_eq!(
                sent,
                vec![seat_release_event(SEATED_HERE)],
                "the rejoin's release is announced (7.5)"
            );

            // Now a member, seated legitimately: a repeated join is refused
            // and releases (and announces) nothing
            seat_raw(&db, SEATED_LATER, &user.id).await;
            let (joined, sent) =
                Member::capture_seat_release_events(Member::create(&db, &server, &user, None))
                    .await;
            let error = joined.unwrap_err();
            assert!(
                matches!(error.error_type, ErrorType::AlreadyInServer),
                "a repeated join is refused: {error:?}"
            );
            assert!(
                sent.is_empty(),
                "a refused join announces nothing: {sent:?}"
            );
            assert!(
                seat_of(&db, SEATED_LATER, &user.id).await.is_active(),
                "a current member's seat must survive a repeated join"
            );
        });
    }

    /// A first release that fails (its seat write refused) fails the removal
    /// with no side effect: the membership and the thread rows stay, so no
    /// `ThreadMemberLeave` went out (each one follows a successful thread
    /// leave). MONGODB only: the reference store cannot fail a write.
    /// Mutation: the first release placed after the thread loop.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn a_failed_first_release_leaves_the_member_and_thread_rows_intact() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                return;
            };

            let owner = User::create(&db, "01MRF Owner".to_string(), None, None)
                .await
                .unwrap();
            let user = User::create(&db, "01MRF Member".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRF S"), &owner, false)
                .await
                .unwrap()
                .0;

            let thread = |id: &str| Channel::Thread {
                id: id.to_string(),
                server: server.id.clone(),
                parent_channel: "01MRFPARENT".to_string(),
                name: id.to_string(),
                creator: owner.id.clone(),
                origin_message_id: None,
                last_message_id: None,
                archived: false,
                archived_timestamp: None,
                auto_archive_minutes: Channel::default_auto_archive_minutes(),
                locked: false,
                applied_tags: vec![],
            };
            for id in ["01MRFTHREAD1", "01MRFTHREAD2"] {
                db.insert_channel(&thread(id)).await.unwrap();
            }

            let member = Member::create(&db, &server, &user, None).await.unwrap().0;
            for thread_id in ["01MRFTHREAD1", "01MRFTHREAD2"] {
                assert!(db.join_thread_if_absent(thread_id, &user.id).await.unwrap());
            }

            // An active seat whose release is refused: a collection
            // validator admits no `channel_seats` row with `released_at` set.
            // (An undecodable row no longer fails a release: since C9 the
            // release projects and `update_many`s, decoding no row.)
            entitle(&db, SEATED_HERE, &server.id).await;
            seat_raw(&db, SEATED_HERE, &user.id).await;
            mongo
                .db()
                .run_command(bson::doc! {
                    "collMod": "channel_seats",
                    "validator": { "released_at": null },
                    "validationLevel": "strict",
                    "validationAction": "error",
                })
                .await
                .unwrap();
            let precondition = db
                .release_channel_seats_for_user(&user.id, Some(&server.id), Timestamp::now_utc())
                .await;
            assert!(
                precondition.is_err(),
                "precondition: the refused seat write fails a release"
            );

            let (removed, sent) = Member::capture_seat_release_events(member.remove(
                &db,
                &server,
                RemovalIntention::Kick,
                false,
            ))
            .await;
            assert!(removed.is_err(), "a failed release must fail the removal");
            assert!(
                sent.is_empty(),
                "a failed release must announce nothing (7.5): {sent:?}"
            );

            assert!(
                db.fetch_member(&server.id, &user.id).await.is_ok(),
                "a failed release must leave the member in place"
            );
            let joined: HashSet<String> = db
                .fetch_joined_thread_ids(&user.id, &server.id)
                .await
                .unwrap()
                .into_iter()
                .collect();
            assert_eq!(
                joined,
                HashSet::from(["01MRFTHREAD1".to_string(), "01MRFTHREAD2".to_string()]),
                "a failed release must leave the thread rows in place"
            );
            assert!(
                db.fetch_thread_members("01MRFTHREAD1")
                    .await
                    .unwrap()
                    .iter()
                    .any(|row| row.id.user == user.id),
                "a failed release must leave the member in T1's member list"
            );
        });
    }

    /// An open Text group `group_id` in `channel_id` with one device of each
    /// of `user_ids` as members, written straight to the store
    #[cfg(feature = "mongodb")]
    async fn text_group_raw(
        mongo: &crate::MongoDb,
        group_id: &str,
        channel_id: &str,
        user_ids: &[&str],
    ) {
        use crate::{MlsGroup, MlsGroupKind, MlsMemberDevice};

        let device = |user_id: &str| MlsMemberDevice {
            user_id: user_id.to_string(),
            device_id: format!("{user_id}DEV"),
        };
        let group = MlsGroup {
            id: group_id.to_string(),
            channel_id: channel_id.to_string(),
            open: true,
            created_by: device(user_ids[0]),
            created_at: Timestamp::now_utc(),
            current_epoch: 0,
            members: user_ids.iter().map(|user_id| device(user_id)).collect(),
            closed_at: None,
            superseded_by: None,
            kind: MlsGroupKind::Text,
            generation: Some(0),
            seat_list_ad_sha256: None,
            pending_removals: vec![],
            member_added: vec![],
            pending_device_removals: vec![],
            signer_lost: None,
            rejoin_readd: vec![],
            history_visible_at_create: None,
        };
        mongo
            .col::<MlsGroup>("mls_groups")
            .insert_one(&group)
            .await
            .unwrap();
    }

    /// From here on the NEXT claim of `group_id` goes through and the one
    /// after it fails. Every seat release opens by claiming the open Text
    /// groups the user is in (`$inc` of `txn_serial`, protected_channels
    /// `claim_groups_first`); a collection validator refuses a `txn_serial`
    /// past its current value plus one, so the claim after next aborts its
    /// release's transaction. The failed claim is rolled back, so calling
    /// this again arms it for the next pair of releases.
    #[cfg(feature = "mongodb")]
    async fn fail_the_claim_after_next(mongo: &crate::MongoDb, group_id: &str) {
        let serial = mongo
            .col::<bson::Document>("mls_groups")
            .find_one(bson::doc! { "_id": group_id })
            .await
            .unwrap()
            .expect("the group")
            .get_i64("txn_serial")
            .unwrap_or(0);
        mongo
            .db()
            .run_command(bson::doc! {
                "collMod": "mls_groups",
                "validator": { "$or": [
                    { "txn_serial": { "$exists": false } },
                    { "txn_serial": { "$lte": serial + 1 } },
                ] },
                "validationLevel": "strict",
                "validationAction": "error",
            })
            .await
            .unwrap();
    }

    /// A SECOND release that fails (its group claim refused, after the
    /// first release's claim went through) completes the removal and hands
    /// the error back (decision 11 (W2), audit C3): the membership and the
    /// thread rows are gone and the first release reached the seat;
    /// `remove_with_outcome` answers `ReleasePending` with the release's
    /// error, so a caller can run its follow-ups first, and `remove` answers
    /// that error. MONGODB only: the reference store cannot fail a write.
    /// Mutations: the second release returned with `?` (`Err`, not
    /// `ReleasePending`); the kept result mapped to `Removed`.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn a_failed_second_release_completes_the_removal_and_hands_the_error_back() {
        const GROUP: &str = "01MRPGROUP";

        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                return;
            };

            let owner = User::create(&db, "01MRP Owner".to_string(), None, None)
                .await
                .unwrap();
            let kicked = User::create(&db, "01MRP Kicked".to_string(), None, None)
                .await
                .unwrap();
            let leaving = User::create(&db, "01MRP Leaving".to_string(), None, None)
                .await
                .unwrap();
            let server = Server::create(&db, new_server("01MRP S"), &owner, false)
                .await
                .unwrap()
                .0;

            let kicked_member = Member::create(&db, &server, &kicked, None).await.unwrap().0;
            let leaving_member = Member::create(&db, &server, &leaving, None)
                .await
                .unwrap()
                .0;
            db.insert_channel(&Channel::Thread {
                id: "01MRPTHREAD".to_string(),
                server: server.id.clone(),
                parent_channel: "01MRPPARENT".to_string(),
                name: "thread".to_string(),
                creator: owner.id.clone(),
                origin_message_id: None,
                last_message_id: None,
                archived: false,
                archived_timestamp: None,
                auto_archive_minutes: Channel::default_auto_archive_minutes(),
                locked: false,
                applied_tags: vec![],
            })
            .await
            .unwrap();
            assert!(db
                .join_thread_if_absent("01MRPTHREAD", &kicked.id)
                .await
                .unwrap());

            entitle(&db, SEATED_HERE, &server.id).await;
            seat_raw(&db, SEATED_HERE, &kicked.id).await;
            seat_raw(&db, SEATED_HERE, &leaving.id).await;
            text_group_raw(mongo, GROUP, SEATED_HERE, &[&kicked.id, &leaving.id]).await;

            let is_group_error = |error: &revolt_result::Error| {
                matches!(
                    &error.error_type,
                    ErrorType::DatabaseError { collection, .. } if collection == "mls_groups"
                )
            };

            fail_the_claim_after_next(mongo, GROUP).await;
            let (outcome, sent) = Member::capture_seat_release_events(
                kicked_member.remove_with_outcome(&db, &server, RemovalIntention::Kick, false),
            )
            .await;
            let outcome = outcome.expect("the removal went through");
            assert_eq!(
                sent,
                vec![seat_release_event(SEATED_HERE)],
                "the first release is announced, the failed second one is not (7.5)"
            );
            let error = match outcome {
                RemovalOutcome::ReleasePending(error) => error,
                RemovalOutcome::Removed => {
                    panic!("a failed second release must be handed back, not dropped")
                }
            };
            assert!(
                is_group_error(&error),
                "the second release's error: {error:?}"
            );
            assert!(
                db.fetch_member(&server.id, &kicked.id).await.is_err(),
                "the membership is gone"
            );
            assert!(
                db.fetch_joined_thread_ids(&kicked.id, &server.id)
                    .await
                    .unwrap()
                    .is_empty(),
                "the thread rows are gone"
            );
            assert!(
                !seat_of(&db, SEATED_HERE, &kicked.id).await.is_active(),
                "the first release reached the seat"
            );

            fail_the_claim_after_next(mongo, GROUP).await;
            let error = leaving_member
                .remove(&db, &server, RemovalIntention::Leave, false)
                .await
                .expect_err("`remove` answers the kept error");
            assert!(
                is_group_error(&error),
                "the second release's error: {error:?}"
            );
            assert!(
                db.fetch_member(&server.id, &leaving.id).await.is_err(),
                "the membership is gone"
            );
        });
    }

    /// The body of `fn_name` in this file: comment lines dropped, and
    /// whitespace kept only between two identifier characters, so the
    /// needles below do not depend on line breaks or a trailing comma
    fn fn_body(fn_name: &str) -> String {
        body_from(&format!("pub async fn {fn_name}("))
    }

    /// As [`fn_body`], for the first fn in this file whose signature starts
    /// with `signature`
    fn body_from(signature: &str) -> String {
        const SOURCE: &str = include_str!("model.rs");
        let at = SOURCE.find(signature).expect("the fn is defined");
        let open = at + SOURCE[at..].find('{').expect("a body");
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let text = SOURCE[open..=close.expect("a closed body")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ");

        let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
        let chars: Vec<char> = text.chars().collect();
        let mut body = String::new();
        for (i, &ch) in chars.iter().enumerate() {
            if !ch.is_whitespace() {
                body.push(ch);
                continue;
            }
            let before = body.chars().last();
            let after = chars[i + 1..].iter().copied().find(|c| !c.is_whitespace());
            if before.is_some_and(ident) && after.is_some_and(ident) {
                body.push(' ');
            }
        }
        body.replace(",)", ")")
    }

    /// `Member::remove_with_outcome`'s body, as [`fn_body`] gives it
    fn remove_body() -> String {
        fn_body("remove_with_outcome")
    }

    /// Decision 11 (W2) on `remove_with_outcome`'s text: the ORDER, which
    /// no single fault can show (the behaviour of a failed first and of a
    /// failed second release is driven for real by the two MONGODB tests
    /// above). In order: the first release, returned, before the thread
    /// loop, and what it released announced right after it (7.5); the soft
    /// delete; the second release KEPT (no `?`, no `.ok()`);
    /// the leave event; the kept result handed back as the last statement,
    /// `ReleasePending` for its error, with nothing between the two able to
    /// return early. Exactly two releases, and no feature flag. `remove` is
    /// the outcome turned back into a `Result`, so every other caller still
    /// answers the kept error. Mutations: `?` on the second release; the
    /// kept result dropped; `remove` mapping the pending error to `Ok`.
    #[test]
    fn remove_releases_first_and_returns_the_kept_second_release_last() {
        const CALL: &str = "release_channel_seats_for_user(";
        const RELEASE: &str = "db.release_channel_seats_for_user(&self.id.user,\
             Some(&self.id.server),Timestamp::now_utc()).await";
        const THREADS: &str = "fetch_joined_thread_ids(";
        const SOFT_DELETE: &str = "db.soft_delete_member(&self.id).await?;";
        const LEAVE: &str = "EventV1::ServerMemberLeave";

        assert_eq!(
            fn_body("remove"),
            "{self.remove_with_outcome(db,server,intention,silent).await?.into_result()}",
            "`remove` must answer the outcome as a Result, the kept error included"
        );

        let body = remove_body();
        assert_eq!(
            body.matches(CALL).count(),
            2,
            "remove must release exactly twice: {body}"
        );
        let calls: Vec<usize> = body.match_indices(CALL).map(|(at, _)| at).collect();
        let statement = |at: usize| {
            let start = body[..at]
                .rfind(|c| matches!(c, ';' | '{' | '}'))
                .map_or(0, |i| i + 1);
            let end = at + body[at..].find(';').expect("a statement end") + 1;
            (end, &body[start..end])
        };

        // 1. The first release returns its error, before the thread loop,
        // and what it released is announced right after it (7.5)
        let (first_end, first) = statement(calls[0]);
        let announced = first
            .strip_prefix("let ")
            .and_then(|rest| rest.strip_suffix(format!("={RELEASE}?;").as_str()))
            .filter(|name| {
                *name != "_"
                    && !name.is_empty()
                    && name.chars().all(|c| c.is_alphanumeric() || c == '_')
            });
        let Some(announced) = announced else {
            panic!("the first release must return its error, its result bound to a name: {first}");
        };
        assert!(
            body[first_end..]
                .starts_with(&format!("Self::publish_seat_release(&{announced}).await;")),
            "the first release's channels must be announced right after it: {body}"
        );
        let threads = body.find(THREADS).expect("the thread loop");
        assert!(
            calls[0] < threads,
            "the first release must run before the thread loop: {body}"
        );

        // 2. The soft delete, after the loop and before the second release
        assert_eq!(
            body.matches(SOFT_DELETE).count(),
            1,
            "one soft delete: {body}"
        );
        let soft_delete = body.find(SOFT_DELETE).expect("counted above");
        assert!(
            threads < soft_delete && soft_delete < calls[1],
            "the soft delete sits between the thread loop and the second release: {body}"
        );

        // 3. The second release is kept: neither returned nor dropped
        let (second_end, second) = statement(calls[1]);
        assert!(
            !second.contains('?') && !second.contains(".ok()"),
            "the second release must be kept, not returned or dropped: {second}"
        );
        let kept = second
            .strip_prefix("let ")
            .and_then(|rest| rest.strip_suffix(format!("={RELEASE};").as_str()))
            .filter(|kept| {
                *kept != "_"
                    && !kept.is_empty()
                    && kept.chars().all(|c| c.is_alphanumeric() || c == '_')
            });
        let Some(kept) = kept else {
            panic!("the second release must be bound, whole, to a name: {second}");
        };

        // 4. The leave event goes out after it
        assert_eq!(body.matches(LEAVE).count(), 1, "one leave event: {body}");
        assert!(
            calls[1] < body.find(LEAVE).expect("counted above"),
            "the leave event follows the second release: {body}"
        );

        // 5. The kept result is handed back as the last statement, and
        // nothing between the two can return early and skip the leave event
        let tail = format!(
            "Ok(match {kept}{{Ok(_)=>RemovalOutcome::Removed,\
             Err(error)=>RemovalOutcome::ReleasePending(error),}})}}"
        );
        assert!(
            body.ends_with(&tail),
            "the kept second release must be handed back last, as `ReleasePending`: {body}"
        );
        let between = &body[second_end..body.len() - tail.len()];
        assert!(between.contains(LEAVE), "the leave event is in between");
        for early in ["?", "return"] {
            assert!(
                !between.contains(early),
                "nothing after the second release may return early (`{early}`): {between}"
            );
        }

        // No feature flag gates a release
        for flag in ["config(", "protected_channels"] {
            assert!(
                !body.contains(flag),
                "no flag may gate the removal's releases (`{flag}`): {body}"
            );
        }
    }

    // ---- guest accounts: who may join, and the join and leave notices ----

    const GUEST_HOME: &str = "01MGHOME";
    const GUEST_ELSEWHERE: &str = "01MGELSEWHERE";

    /// Every row of the table, against the rules written out a second time.
    ///
    /// Fails if: an account that is not a guest is ever refused, a guest is
    /// let in with guest access off, into the Welcome server, into a server
    /// other than its own (or with no server on record), or into a server
    /// whose owner has not opted in; or the one allowed row is refused.
    #[test]
    fn guest_join_refusal_matches_the_rules_on_every_row() {
        let guest_servers = [None, Some(GUEST_HOME), Some(GUEST_ELSEWHERE)];
        let welcomes = [None, Some(""), Some(GUEST_HOME), Some(GUEST_ELSEWHERE)];

        let mut rows = 0;
        for is_guest in [false, true] {
            for guest_server in guest_servers {
                for server_id in [GUEST_HOME, GUEST_ELSEWHERE] {
                    for allow_guests in [false, true] {
                        for welcome in welcomes {
                            for guests_enabled in [false, true] {
                                let expected = if !is_guest {
                                    None
                                } else if !guests_enabled {
                                    Some(GuestJoinRefusal::GuestsDisabled)
                                } else if welcome == Some(server_id)
                                    || guest_server != Some(server_id)
                                    || !allow_guests
                                {
                                    Some(GuestJoinRefusal::GuestNotAllowed)
                                } else {
                                    None
                                };

                                assert_eq!(
                                    guest_join_refusal(
                                        is_guest,
                                        guest_server,
                                        server_id,
                                        allow_guests,
                                        welcome,
                                        guests_enabled,
                                    ),
                                    expected,
                                    "guest {is_guest} of {guest_server:?} joining {server_id}, \
                                     allow_guests {allow_guests}, welcome {welcome:?}, \
                                     enabled {guests_enabled}"
                                );
                                rows += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(rows, 2 * 3 * 2 * 2 * 4 * 2, "the whole table was walked");
    }

    /// The owner's rule: a guest is refused the Welcome server under every
    /// combination of the switch, the server's "Allow guests" and the
    /// guest's own server, the Welcome server being the guest's own
    /// included. Only the reason follows the switch. An account that is not
    /// a guest is not refused. Control: the Welcome check dropped from
    /// `guest_join_refusal` lets in the row with everything else in favor.
    #[test]
    fn a_guest_is_refused_the_welcome_server_under_every_setting() {
        for guests_enabled in [false, true] {
            for allow_guests in [false, true] {
                for guest_server in [None, Some(GUEST_HOME), Some(GUEST_ELSEWHERE)] {
                    let expected = if guests_enabled {
                        GuestJoinRefusal::GuestNotAllowed
                    } else {
                        GuestJoinRefusal::GuestsDisabled
                    };
                    assert_eq!(
                        guest_join_refusal(
                            true,
                            guest_server,
                            GUEST_HOME,
                            allow_guests,
                            Some(GUEST_HOME),
                            guests_enabled,
                        ),
                        Some(expected),
                        "guest of {guest_server:?}, allow_guests {allow_guests}, \
                         enabled {guests_enabled}"
                    );
                }
            }
        }

        for guests_enabled in [false, true] {
            assert_eq!(
                guest_join_refusal(
                    false,
                    None,
                    GUEST_HOME,
                    false,
                    Some(GUEST_HOME),
                    guests_enabled,
                ),
                None,
                "an account that is not a guest joins the Welcome server as before"
            );
        }
    }

    /// The rows one at a time: the one way in, and each single reason out
    #[test]
    fn a_guest_joins_only_its_own_opted_in_server() {
        let home = Some(GUEST_HOME);

        assert_eq!(
            guest_join_refusal(true, home, GUEST_HOME, true, None, true),
            None,
            "its own server, opted in, guest access on"
        );
        assert_eq!(
            guest_join_refusal(true, home, GUEST_HOME, true, Some(GUEST_ELSEWHERE), true),
            None,
            "another server being the Welcome server changes nothing"
        );
        assert_eq!(
            guest_join_refusal(true, home, GUEST_ELSEWHERE, true, None, true),
            Some(GuestJoinRefusal::GuestNotAllowed),
            "a second server, even one that takes guests"
        );
        assert_eq!(
            guest_join_refusal(true, None, GUEST_HOME, true, None, true),
            Some(GuestJoinRefusal::GuestNotAllowed),
            "a guest with no server on record matches no server"
        );
        assert_eq!(
            guest_join_refusal(true, home, GUEST_HOME, false, None, true),
            Some(GuestJoinRefusal::GuestNotAllowed),
            "the owner has not opted in"
        );
        assert_eq!(
            guest_join_refusal(true, home, GUEST_HOME, true, None, false),
            Some(GuestJoinRefusal::GuestsDisabled),
            "guest access is off"
        );
        assert_eq!(
            guest_join_refusal(true, home, GUEST_ELSEWHERE, false, None, false),
            Some(GuestJoinRefusal::GuestsDisabled),
            "guest access off is the reason given before any other"
        );
    }

    /// What makes a new user a guest of `server_id`
    fn guest_of(server_id: &str) -> PartialUser {
        PartialUser {
            guest: Some(GuestInfo {
                expires_at: Timestamp::now_utc() + Duration::days(7),
                server: server_id.to_string(),
                upgrading: None,
            }),
            ..Default::default()
        }
    }

    /// A server with one text channel that takes every member notice, and
    /// that channel's id. The notice channels are set on the returned copy
    /// only: `Member::create` and `Member::remove` read them from the server
    /// they are handed.
    async fn server_with_notices(db: &Database, owner: &User, name: &str) -> (Server, String) {
        let (mut server, channels) = Server::create(db, new_server(name), owner, true)
            .await
            .unwrap();
        let channel_id = channels[0].id().to_string();
        server.system_messages = Some(SystemMessageChannels {
            user_joined: Some(channel_id.clone()),
            user_left: Some(channel_id.clone()),
            user_kicked: Some(channel_id.clone()),
            user_banned: Some(channel_id.clone()),
        });
        (server, channel_id)
    }

    /// Every system notice stored in `channel_id`
    async fn notices_in(db: &Database, channel_id: &str) -> Vec<SystemMessage> {
        db.fetch_messages(MessageQuery {
            limit: Some(50),
            filter: MessageFilter {
                channel: Some(channel_id.to_string()),
                ..Default::default()
            },
            time_period: MessageTimePeriod::Absolute {
                before: None,
                after: None,
                sort: None,
            },
        })
        .await
        .unwrap()
        .into_iter()
        .filter_map(|message| message.system)
        .collect()
    }

    /// The error a refused join answered
    fn refusal_of(joined: revolt_result::Result<(Member, Vec<Channel>)>) -> ErrorType {
        joined.expect_err("the join must be refused").error_type
    }

    /// A guest joins its own opted-in server with guest access on, and
    /// neither its join nor its leaving writes a notice; an ordinary member
    /// of the same server gets both (the control: without it the test would
    /// pass on a server that stores no notice at all). A kick and a ban of a
    /// guest are still posted. Mutations: the guest test dropped from the
    /// join notice, or from the leave notice; the leave test widened to
    /// every intention.
    #[tokio::test]
    async fn a_guest_joins_and_leaves_without_a_notice() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MGN Owner".to_string(), None, None)
                .await
                .unwrap();
            let (mut server, notices) = server_with_notices(&db, &owner, "01MGN S").await;
            server.allow_guests = true;

            let regular = User::create(&db, "01MGN Member".to_string(), None, None)
                .await
                .unwrap();
            let guest = User::create(&db, "01MGN Visitor".to_string(), None, guest_of(&server.id))
                .await
                .unwrap();
            let kicked = User::create(
                &db,
                "01MGN Visitor Two".to_string(),
                None,
                guest_of(&server.id),
            )
            .await
            .unwrap();
            let banned = User::create(
                &db,
                "01MGN Visitor Three".to_string(),
                None,
                guest_of(&server.id),
            )
            .await
            .unwrap();
            assert!(guest.is_guest() && !regular.is_guest());

            // Control: an ordinary join is posted
            let regular_member =
                Member::create_with_guest_settings(&db, &server, &regular, None, None, true)
                    .await
                    .unwrap()
                    .0;
            assert_eq!(
                notices_in(&db, &notices).await,
                vec![SystemMessage::UserJoined {
                    id: regular.id.clone()
                }],
                "control: an ordinary join writes its notice"
            );

            // The guests join: members, and nothing more is posted
            let guest_member =
                Member::create_with_guest_settings(&db, &server, &guest, None, None, true)
                    .await
                    .unwrap()
                    .0;
            let kicked_member =
                Member::create_with_guest_settings(&db, &server, &kicked, None, None, true)
                    .await
                    .unwrap()
                    .0;
            let banned_member =
                Member::create_with_guest_settings(&db, &server, &banned, None, None, true)
                    .await
                    .unwrap()
                    .0;
            for user in [&guest, &kicked, &banned] {
                assert!(
                    db.fetch_member(&server.id, &user.id).await.is_ok(),
                    "the guest is a member"
                );
            }
            assert_eq!(
                notices_in(&db, &notices).await.len(),
                1,
                "a guest joining must not write a notice"
            );

            // The guest leaves: gone, and nothing is posted
            guest_member
                .remove(&db, &server, RemovalIntention::Leave, false)
                .await
                .unwrap();
            assert!(db.fetch_member(&server.id, &guest.id).await.is_err());
            assert_eq!(
                notices_in(&db, &notices).await.len(),
                1,
                "a guest leaving must not write a notice"
            );

            // Control: an ordinary member leaving is posted
            regular_member
                .remove(&db, &server, RemovalIntention::Leave, false)
                .await
                .unwrap();
            let seen = notices_in(&db, &notices).await;
            assert_eq!(seen.len(), 2, "{seen:?}");
            assert!(
                seen.contains(&SystemMessage::UserLeft {
                    id: regular.id.clone()
                }),
                "control: an ordinary leave writes its notice: {seen:?}"
            );

            // Moderation actions on a guest are posted as for anyone
            kicked_member
                .remove(&db, &server, RemovalIntention::Kick, false)
                .await
                .unwrap();
            banned_member
                .remove(&db, &server, RemovalIntention::Ban, false)
                .await
                .unwrap();
            let seen = notices_in(&db, &notices).await;
            assert_eq!(seen.len(), 4, "{seen:?}");
            assert!(
                seen.contains(&SystemMessage::UserKicked {
                    id: kicked.id.clone()
                }),
                "a kicked guest is still announced: {seen:?}"
            );
            assert!(
                seen.contains(&SystemMessage::UserBanned {
                    id: banned.id.clone()
                }),
                "a banned guest is still announced: {seen:?}"
            );
        });
    }

    /// A guest is refused every server but its own opted-in one, and a
    /// refused join writes no membership. The Welcome server and the switch
    /// are handed in, as a test cannot change the settings of the process;
    /// the last refusal goes through `Member::create` itself, with the
    /// settings as they are, and holds whichever way the switch is set.
    #[tokio::test]
    async fn a_guest_is_refused_everywhere_but_its_own_opted_in_server() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MGR Owner".to_string(), None, None)
                .await
                .unwrap();
            let mut home = Server::create(&db, new_server("01MGR Home"), &owner, false)
                .await
                .unwrap()
                .0;
            let mut other = Server::create(&db, new_server("01MGR Other"), &owner, false)
                .await
                .unwrap()
                .0;
            home.allow_guests = true;
            other.allow_guests = true;

            let guest = User::create(&db, "01MGR Visitor".to_string(), None, guest_of(&home.id))
                .await
                .unwrap();

            // A second server, though it takes guests
            let refusal = refusal_of(
                Member::create_with_guest_settings(&db, &other, &guest, None, None, true).await,
            );
            assert!(
                matches!(refusal, ErrorType::GuestNotAllowed),
                "a second server: {refusal:?}"
            );

            // The Welcome server, though it is the guest's own and opted in
            let refusal = refusal_of(
                Member::create_with_guest_settings(
                    &db,
                    &home,
                    &guest,
                    None,
                    Some(home.id.as_str()),
                    true,
                )
                .await,
            );
            assert!(
                matches!(refusal, ErrorType::GuestNotAllowed),
                "the Welcome server: {refusal:?}"
            );
            let refusal = refusal_of(
                Member::create_with_guest_settings(
                    &db,
                    &home,
                    &guest,
                    None,
                    Some(home.id.as_str()),
                    false,
                )
                .await,
            );
            assert!(
                matches!(refusal, ErrorType::GuestsDisabled),
                "the Welcome server with guest access off: {refusal:?}"
            );

            // Guest access off
            let refusal = refusal_of(
                Member::create_with_guest_settings(&db, &home, &guest, None, None, false).await,
            );
            assert!(
                matches!(refusal, ErrorType::GuestsDisabled),
                "guest access off: {refusal:?}"
            );

            // The owner has not opted in
            home.allow_guests = false;
            let refusal = refusal_of(
                Member::create_with_guest_settings(&db, &home, &guest, None, None, true).await,
            );
            assert!(
                matches!(refusal, ErrorType::GuestNotAllowed),
                "the owner has not opted in: {refusal:?}"
            );
            home.allow_guests = true;

            // `Member::create` runs the same rules: a second server is
            // refused whether guest access is on or off in this process
            let refusal = refusal_of(Member::create(&db, &other, &guest, None).await);
            assert!(
                matches!(
                    refusal,
                    ErrorType::GuestsDisabled | ErrorType::GuestNotAllowed
                ),
                "`Member::create` on a second server: {refusal:?}"
            );

            for server in [&home, &other] {
                assert!(
                    db.fetch_member(&server.id, &guest.id).await.is_err(),
                    "a refused join must write no membership"
                );
            }

            // And its own opted-in server, with guest access on, takes it
            Member::create_with_guest_settings(&db, &home, &guest, None, None, true)
                .await
                .expect("the guest joins its own server");
            assert!(db.fetch_member(&home.id, &guest.id).await.is_ok());
        });
    }

    /// An account that is not a guest joins as it always did: the Welcome
    /// server, a server that takes no guests and guest access being off are
    /// nothing to it, and `Member::create` itself lets it in.
    #[tokio::test]
    async fn an_ordinary_user_is_untouched_by_the_guest_rules() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MGO Owner".to_string(), None, None)
                .await
                .unwrap();
            let welcome = Server::create(&db, new_server("01MGO Welcome"), &owner, false)
                .await
                .unwrap()
                .0;
            let other = Server::create(&db, new_server("01MGO Other"), &owner, false)
                .await
                .unwrap()
                .0;
            assert!(!welcome.allow_guests && !other.allow_guests);

            for (name, guests_enabled) in [("01MGO First", false), ("01MGO Second", true)] {
                let user = User::create(&db, name.to_string(), None, None)
                    .await
                    .unwrap();
                assert!(!user.is_guest());

                Member::create_with_guest_settings(
                    &db,
                    &welcome,
                    &user,
                    None,
                    Some(welcome.id.as_str()),
                    guests_enabled,
                )
                .await
                .expect("an ordinary user joins the Welcome server");
                assert!(db.fetch_member(&welcome.id, &user.id).await.is_ok());

                Member::create(&db, &other, &user, None)
                    .await
                    .expect("an ordinary user joins through `Member::create`");
                assert!(db.fetch_member(&other.id, &user.id).await.is_ok());
            }
        });
    }

    /// Where `needle` first is in `body`
    fn at_in(body: &str, needle: &str) -> usize {
        body.find(needle)
            .unwrap_or_else(|| panic!("`{needle}` is missing: {body}"))
    }

    /// On the text of `create`: it does nothing but read the two settings
    /// and hand them on, so no join gets past the rules; the rules are the
    /// first statement of the body, ahead of the ban lookup and of the
    /// write; the member-join event goes out for everyone and only the
    /// notice is kept from a guest. On `remove_with_outcome`: only a leave
    /// is kept quiet for a guest, after the leave event. Mutations: the
    /// guest check moved below the ban lookup; the join event moved inside
    /// the guest test.
    #[test]
    fn create_runs_the_guest_rules_first_and_keeps_only_the_notices_from_a_guest() {
        assert_eq!(
            fn_body("create"),
            "{let config=config().await;Self::create_with_guest_settings(db,server,user,channels,\
             config.features.welcome_server.as_deref(),config.features.guests.enabled).await}",
            "`create` must hand every join to the guest rules"
        );

        let body = body_from("async fn create_with_guest_settings(");
        assert!(
            body.starts_with(
                "{if let Some(refusal)=guest_join_refusal(user.is_guest(),\
                 user.guest.as_ref().map(|guest|guest.server.as_str()),&server.id,\
                 server.allow_guests,welcome,guests_enabled){return Err("
            ),
            "the guest rules must be the first statement: {body}"
        );
        assert_eq!(
            body.matches("guest_join_refusal(").count(),
            1,
            "one call of the rules: {body}"
        );

        let ban = at_in(&body, "db.fetch_ban(");
        let write = at_in(&body, "db.insert_or_merge_member(");
        let event = at_in(&body, "EventV1::ServerMemberJoin");
        let notice = at_in(
            &body,
            "if!user.is_guest(){if let Some(id)=server.system_messages.as_ref()\
             .and_then(|x|x.user_joined.as_ref()){SystemMessage::UserJoined{",
        );
        assert!(
            ban < write && write < event && event < notice,
            "ban lookup, write, join event, then the notice a guest does not get: {body}"
        );

        let remove = remove_body();
        let quiet = at_in(
            &remove,
            "let guest_leaving=matches!(intention,RemovalIntention::Leave)\
             &&db.fetch_user(&self.id.user).await.is_ok_and(|user|user.is_guest());\
             if!guest_leaving{match intention{",
        );
        assert!(
            at_in(&remove, "EventV1::ServerMemberLeave") < quiet,
            "the leave event goes out for a guest as for anyone: {remove}"
        );
    }

    /// A bot and a guest are refused a Protected server with nothing stored,
    /// also where the server's row lets guests in; a person joins it, and all
    /// three join the same server when it is not Protected. Control: the
    /// Protected server check dropped from `create_with_guest_settings`, or
    /// either half of it.
    #[tokio::test]
    async fn a_protected_server_takes_no_bot_and_no_guest() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MPS Owner".to_string(), None, None)
                .await
                .unwrap();
            let (created, _) = Server::create(&db, new_server("01MPS S"), &owner, false)
                .await
                .unwrap();

            for protected_mode in [false, true] {
                let server = Server {
                    id: ulid::Ulid::new().to_string(),
                    allow_guests: true,
                    protected_mode,
                    ..created.clone()
                };
                db.insert_server(&server).await.unwrap();

                let person = User::create(&db, "01MPS Person".to_string(), None, None)
                    .await
                    .unwrap();
                let bot = User::create(
                    &db,
                    "01MPS Bot".to_string(),
                    None,
                    PartialUser {
                        bot: Some(BotInformation {
                            owner: owner.id.clone(),
                        }),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
                let guest =
                    User::create(&db, "01MPS Visitor".to_string(), None, guest_of(&server.id))
                        .await
                        .unwrap();
                assert!(bot.bot.is_some() && guest.is_guest());

                for (user, refused) in [
                    (&person, false),
                    (&bot, protected_mode),
                    (&guest, protected_mode),
                ] {
                    let joined =
                        Member::create_with_guest_settings(&db, &server, user, None, None, true)
                            .await;
                    assert_eq!(
                        db.fetch_member(&server.id, &user.id).await.is_ok(),
                        !refused,
                        "{}, Protected: {protected_mode}",
                        user.username
                    );
                    if refused {
                        let error = refusal_of(joined);
                        assert!(matches!(error, ErrorType::InvalidOperation), "{error:?}");
                    } else {
                        joined.expect("the join");
                    }
                }
            }
        });
    }

    /// The Protected server check sits after the guest rules and before the
    /// ban lookup, so before every write. Control: the check moved below the
    /// insert
    #[test]
    fn create_refuses_a_bot_before_it_reads_or_writes() {
        let body = body_from("async fn create_with_guest_settings(");
        let check = at_in(
            &body,
            "if server.protected_mode&&(user.bot.is_some()||user.is_guest()){\
             return Err(create_error!(InvalidOperation));}if db.fetch_ban(",
        );
        assert!(at_in(&body, "guest_join_refusal(") < check, "{body}");
    }

    /// A leave, a kick and a ban each mark a guest expired at once (the row
    /// stays a guest of its server: the purge task deletes it), quiet or
    /// not. Removing an ordinary member writes nothing to its user row, and
    /// a guest of another server is not touched. Control: each guest is
    /// live right before its removal. Mutation: the expire statement
    /// dropped from `remove_with_outcome`.
    #[tokio::test]
    async fn removing_a_guest_expires_it_and_no_other_account() {
        database_test!(|db| async move {
            let owner = User::create(&db, "01MGX Owner".to_string(), None, None)
                .await
                .unwrap();
            let (mut server, _) = server_with_notices(&db, &owner, "01MGX S").await;
            server.allow_guests = true;
            let (elsewhere, _) = server_with_notices(&db, &owner, "01MGX T").await;

            let regular = User::create(&db, "01MGX Member".to_string(), None, None)
                .await
                .unwrap();
            let regular_member =
                Member::create_with_guest_settings(&db, &server, &regular, None, None, true)
                    .await
                    .unwrap()
                    .0;
            let bystander = User::create(
                &db,
                "01MGX Bystander".to_string(),
                None,
                guest_of(&elsewhere.id),
            )
            .await
            .unwrap();
            let regular_before = db.fetch_user(&regular.id).await.unwrap();
            let bystander_before = db.fetch_user(&bystander.id).await.unwrap();
            assert!(!regular_before.is_guest());
            assert!(bystander_before.is_guest() && !bystander_before.guest_expired());

            for (name, intention, silent) in [
                ("01MGX Leaver", RemovalIntention::Leave, false),
                ("01MGX Kicked", RemovalIntention::Kick, false),
                ("01MGX Banned", RemovalIntention::Ban, true),
            ] {
                let guest = User::create(&db, name.to_string(), None, guest_of(&server.id))
                    .await
                    .unwrap();
                let member =
                    Member::create_with_guest_settings(&db, &server, &guest, None, None, true)
                        .await
                        .unwrap()
                        .0;
                let before = db.fetch_user(&guest.id).await.unwrap();
                assert!(
                    before.is_guest() && !before.guest_expired(),
                    "{name}: a guest that just joined is live"
                );

                member
                    .remove(&db, &server, intention, silent)
                    .await
                    .unwrap();

                let after = db.fetch_user(&guest.id).await.unwrap();
                let was = before.guest.as_ref().expect("a guest");
                let is = after
                    .guest
                    .as_ref()
                    .unwrap_or_else(|| panic!("{name}: the row is still a guest"));
                assert!(
                    is.expires_at <= Timestamp::now_utc() && is.expires_at < was.expires_at,
                    "{name}: a removed guest is expired now: {is:?}, was {was:?}"
                );
                assert_eq!(is.server, server.id, "{name}: its server is kept");
                assert!(after.guest_expired(), "{name}");
            }

            regular_member
                .remove(&db, &server, RemovalIntention::Kick, false)
                .await
                .unwrap();
            assert!(db.fetch_member(&server.id, &regular.id).await.is_err());
            assert_eq!(
                db.fetch_user(&regular.id).await.unwrap(),
                regular_before,
                "removing an ordinary member writes nothing to its user row"
            );
            assert_eq!(
                db.fetch_user(&bystander.id).await.unwrap(),
                bystander_before,
                "a guest of another server is not touched"
            );
        });
    }

    /// On the text of `remove_with_outcome`: the guest is marked expired by
    /// one statement, right after the leave event and before anything a
    /// quiet removal skips, under no condition, and its error is logged and
    /// never returned (the last part is also held by
    /// `remove_releases_first_and_returns_the_kept_second_release_last`,
    /// which allows no early return there). Mutations: the statement moved
    /// inside `if !silent`; a `?` on it.
    #[test]
    fn remove_expires_a_guest_right_after_the_leave_event() {
        const LEAVE: &str = "EventV1::ServerMemberLeave";
        const EXPIRE: &str = ".p(self.id.server.to_string()).await;\
             if let Err(error)=db.expire_guest_in_server(&self.id.user,&self.id.server,\
             Timestamp::now_utc()).await{error!(";
        const QUIET: &str = "if!silent{";

        let remove = remove_body();
        assert_eq!(
            remove.matches("expire_guest_in_server(").count(),
            1,
            "one expire statement: {remove}"
        );

        let expire = at_in(&remove, EXPIRE);
        let leave = at_in(&remove, LEAVE);
        let quiet = at_in(&remove, QUIET);
        assert_eq!(remove.matches(QUIET).count(), 1, "{remove}");
        assert!(
            leave < expire && expire < quiet,
            "the leave event, the expire statement, then the notice: {remove}"
        );

        // Nothing but the log line sits between the call and the notice
        let rest = &remove[expire + EXPIRE.len()..quiet];
        assert!(
            rest.ends_with(");}") && rest.matches(';').count() == 1,
            "the expire statement only logs its error: {rest}"
        );
    }
}
