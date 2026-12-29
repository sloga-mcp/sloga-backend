//! Removing a guest account for good
//!
//! A guest is removed when it leaves or logs out, is kicked or banned, when
//! its time runs out, when its server stops taking guests, and when its
//! server is deleted. Every one of those ends here: the membership, the
//! calls, the sessions, the messages, the reactions and the two rows of the
//! account all go, in that order, and members of the server get one audit
//! log entry for it.
//!
//! The users row is the work queue. A removal first claims it
//! (`claim_guest_purge`), every later write that matters is fenced on that
//! claim, and the row is the last thing deleted. A removal that stops part
//! way leaves the claim in place; once the claim is older than
//! `GUEST_PURGE_LEASE` the purge task claims the row again and runs every
//! step again. Each step does nothing when its work is already done.
//!
//! Nothing here reads the guest access switch: a guest is removed whether
//! guest access is on or off.
//!
//! A server only ever removes its own guests. Every removal a server asks
//! for (a kick, a ban, a leave, the opt-out, its deletion) names that server
//! (`GuestScope::Server`), and the claim itself is held to it: for a guest of
//! any other server nothing is claimed and nothing is written. A route that
//! takes any user id, like the ban, can therefore not reach a guest that is
//! not its server's.
//!
//! The voice eviction is handed in as a closure, so this compiles and is
//! tested without the `voice` feature; the wrappers at the end supply it.

use std::{future::Future, time::SystemTime};

use iso8601_timestamp::Timestamp;
use revolt_result::{Error, ErrorType, Result};
use ulid::Ulid;

use crate::{
    events::client::EventV1, AuditLogAction, AuditLogChange, AuditLogDraft, AuditLogEntry,
    AuditValue, Database, FieldsMember, MemberCompositeKey, Message, PartialMember,
    RemovalIntention, RemovalOutcome, Server, User,
};

use super::guest_upgrade;

#[cfg(feature = "voice")]
use crate::voice::{remove_user_from_voice_channels, VoiceClient};

/// How many of a guest's messages go in one `BulkMessageDelete`
const MESSAGE_CHUNK: usize = 100;

/// The most guests `remove_server_guests` removes before it answers. Every
/// guest of the server is expired by its first write whatever this is; the
/// purge task removes the rest.
pub const INLINE_GUEST_REMOVALS: usize = 25;

/// Why a guest is being removed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestRemovalCause {
    /// The guest left its server or logged out
    Left,
    /// A moderator kicked the guest
    Kicked,
    /// A moderator banned the guest
    Banned,
    /// The guest's time ran out
    Expired,
    /// The server stopped taking guests
    GuestsTurnedOff,
    /// The guest's server was deleted
    ServerDeleted,
}

impl GuestRemovalCause {
    /// The stored form, also the `cause` of the audit log entry
    pub fn as_str(&self) -> &'static str {
        match self {
            GuestRemovalCause::Left => "left",
            GuestRemovalCause::Kicked => "kicked",
            GuestRemovalCause::Banned => "banned",
            GuestRemovalCause::Expired => "expired",
            GuestRemovalCause::GuestsTurnedOff => "guests_turned_off",
            GuestRemovalCause::ServerDeleted => "server_deleted",
        }
    }

    /// Read a stored cause; one this build does not know reads as `Expired`
    pub fn parse(stored: &str) -> Self {
        match stored {
            "left" => GuestRemovalCause::Left,
            "kicked" => GuestRemovalCause::Kicked,
            "banned" => GuestRemovalCause::Banned,
            "guests_turned_off" => GuestRemovalCause::GuestsTurnedOff,
            "server_deleted" => GuestRemovalCause::ServerDeleted,
            _ => GuestRemovalCause::Expired,
        }
    }

    /// Whether a moderator did this, so the audit log entry names one
    fn by_moderator(&self) -> bool {
        matches!(
            self,
            GuestRemovalCause::Kicked
                | GuestRemovalCause::Banned
                | GuestRemovalCause::GuestsTurnedOff
        )
    }

    /// Whether a server does this to its guest, so the removal must name
    /// that server
    fn needs_server(&self) -> bool {
        matches!(
            self,
            GuestRemovalCause::Kicked
                | GuestRemovalCause::Banned
                | GuestRemovalCause::GuestsTurnedOff
                | GuestRemovalCause::ServerDeleted
        )
    }
}

/// On whose behalf a guest is removed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestScope<'a> {
    /// The server with this id asks: a kick, a ban, a leave, the opt-out,
    /// its deletion. Only a guest of that server is removed. Anyone else is
    /// `NotAGuest` and nothing is written.
    Server(&'a str),
    /// No server asks: the guest logs out, or its time is up
    Own,
}

impl<'a> GuestScope<'a> {
    /// The server the claim is held to, if any
    fn server(self) -> Option<&'a str> {
        match self {
            GuestScope::Server(server_id) => Some(server_id),
            GuestScope::Own => None,
        }
    }

    /// Whether `user` is a guest this scope reaches
    fn reaches(self, user: &User) -> bool {
        match (user.guest.as_ref(), self) {
            (Some(guest), GuestScope::Server(server_id)) => guest.server == server_id,
            (Some(_), GuestScope::Own) => true,
            (None, _) => false,
        }
    }
}

/// What a finished removal took with it
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestTeardownReport {
    /// Messages deleted, over every run of this removal
    pub messages_deleted: u32,
    /// Reactions taken back by the run that finished
    pub reactions_removed: u32,
}

/// How a removal ended
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestTeardownOutcome {
    /// No such user, not a guest, or not a guest of the server that asked.
    /// Nothing was touched.
    NotAGuest,
    /// Not ours to remove now: another worker holds a fresh claim, the
    /// guest is being turned into a full account, or the claim this run
    /// held was taken over. Whoever holds the row finishes it.
    Busy,
    /// The account has a password, so the guest had become a full account
    /// in all but the last step. That step was run instead and nothing was
    /// deleted.
    Upgraded,
    /// Everything of the guest is gone
    Done(GuestTeardownReport),
}

/// The steps a run can be stopped after. Only tests stop one; a stopped run
/// ends the way a crash at that point would, with the claim in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Membership,
    Voice,
    Sessions,
    Messages,
    Reactions,
    Residue,
    Stragglers,
    Audit,
    Account,
}

/// What the accounts collection holds for a guest
enum AccountState {
    /// No row: a run before this one already removed it
    Gone,
    /// The row a guest has: no email and no password
    Guest,
    /// The row has a password: the upgrade wrote its credentials
    HasPassword,
    /// An email and no password. No guest flow writes that, so nothing is
    /// deleted on its strength.
    Unexpected,
}

/// Claim a guest and remove it
///
/// `scope` says on whose behalf. A server passes its own id
/// (`GuestScope::Server`) and reaches its own guests only: the claim is
/// held to that server, so a guest of another one is `NotAGuest` with
/// nothing written, whatever id the caller was handed. `GuestScope::Own` is
/// for the guest acting on itself.
///
/// `evict` takes the user out of every call it is in. `cause` and `actor`
/// are recorded with a new claim; a removal that is taken over keeps the
/// ones it started with.
///
/// `Err` means the removal stopped part way. The claim stays on the row
/// and the purge task finishes the removal once the claim's lease is over.
/// The one exception is the error of a failed eviction or seat release: it
/// is handed back after everything else is gone. A cause that only a server
/// brings (a kick, a ban, the opt-out, the server's deletion) with no server
/// named is also an `Err`, before anything is claimed.
pub async fn teardown_guest_with<E, Fut>(
    db: &Database,
    user_id: &str,
    scope: GuestScope<'_>,
    cause: GuestRemovalCause,
    actor: Option<&str>,
    evict: E,
) -> Result<GuestTeardownOutcome>
where
    E: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    // What a server does, it does to its own guests only. A caller that
    // names no server for it made a mistake: nothing is claimed.
    if cause.needs_server() && scope.server().is_none() {
        error!(
            "guest {user_id} was to be removed ({}) with no server named; nothing was done",
            cause.as_str()
        );
        return Err(create_error!(InternalError));
    }

    let claimed = db
        .claim_guest_purge(user_id, scope.server(), Timestamp::now_utc(), cause.as_str(), actor)
        .await?;

    match claimed {
        Some(claimed) => run(db, claimed, evict, None).await,
        // Not claimable: tell a guest somebody else is working on from an
        // account that is no guest, or no guest of the server that asked
        None => match db.fetch_user(user_id).await {
            Ok(user) if scope.reaches(&user) => Ok(GuestTeardownOutcome::Busy),
            Ok(_) => Ok(GuestTeardownOutcome::NotAGuest),
            Err(error) if is_not_found(&error) => Ok(GuestTeardownOutcome::NotAGuest),
            Err(error) => Err(error),
        },
    }
}

/// Remove a guest that is already claimed
///
/// `claimed` is a row a claim op returned (`claim_guest_purge`,
/// `claim_expired_guests`). Before anything is touched the stored row is
/// checked to still be a guest under that same claim, so a stale or wrong
/// copy ends as `Busy`. Errors as for `teardown_guest_with`.
pub async fn resume_guest_teardown_with<E, Fut>(
    db: &Database,
    claimed: User,
    evict: E,
) -> Result<GuestTeardownOutcome>
where
    E: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    run(db, claimed, evict, None).await
}

/// `teardown_guest_with` for a caller that cannot fail on it (a route whose
/// own work is already done)
///
/// An error is logged and reported. The claim it leaves is finished by the
/// purge task.
pub async fn finish_guest_removal_with<E, Fut>(
    db: &Database,
    user_id: &str,
    scope: GuestScope<'_>,
    cause: GuestRemovalCause,
    actor: Option<&str>,
    evict: E,
) where
    E: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    if let Err(error) = teardown_guest_with(db, user_id, scope, cause, actor, evict).await {
        report_unfinished(user_id, &error);
    }
}

/// Remove the guests of a server that stopped taking guests
///
/// The first write expires every guest of the server at once, so none of
/// them is accepted from here on and the purge task will remove each one.
/// Only a failure of that write is returned: the caller must not report
/// success while guests of the server are still let in.
///
/// Then up to `INLINE_GUEST_REMOVALS` guests are removed right away, with
/// `actor` as the moderator. The rest, and any removal that stops part way,
/// are left to the purge task.
pub async fn remove_server_guests_with<E, Fut>(
    db: &Database,
    server: &Server,
    actor: &str,
    evict: E,
) -> Result<()>
where
    E: Fn(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    db.expire_guests_of_server(&server.id, Timestamp::now_utc())
        .await?;

    let guests = match db
        .fetch_guest_ids_of_server(&server.id, INLINE_GUEST_REMOVALS)
        .await
    {
        Ok(guests) => guests,
        Err(error) => {
            // Every guest is expired already; the purge task takes them
            error!(
                "the guests of server {} could not be listed for removal: {error:?}",
                server.id
            );
            revolt_config::capture_error(&error);
            return Ok(());
        }
    };

    for user_id in guests {
        finish_guest_removal_with(
            db,
            &user_id,
            GuestScope::Server(&server.id),
            GuestRemovalCause::GuestsTurnedOff,
            Some(actor),
            &evict,
        )
        .await;
    }

    Ok(())
}

/// Log and report a removal that stopped part way
fn report_unfinished(user_id: &str, error: &Error) {
    error!(
        "removing guest {user_id} stopped part way; the purge task finishes it, or the upgrade \
         reconciler if the guest had become a full account: {error:?}"
    );
    revolt_config::capture_error(error);
}

fn is_not_found(error: &Error) -> bool {
    matches!(error.error_type, ErrorType::NotFound)
}

/// Stop a run after `done` when a test asked for that
fn halted(halt_after: Option<Step>, done: Step) -> Result<()> {
    if halt_after == Some(done) {
        Err(create_error!(InternalError))
    } else {
        Ok(())
    }
}

/// Whether the stored row is still a guest under this run's claim
async fn holds_claim(db: &Database, user_id: &str, claimed_at: Timestamp) -> Result<bool> {
    db.add_guest_purge_progress(user_id, claimed_at, 0).await
}

/// The steps, for a row this run holds the claim on
async fn run<E, Fut>(
    db: &Database,
    claimed: User,
    evict: E,
    halt_after: Option<Step>,
) -> Result<GuestTeardownOutcome>
where
    E: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let (Some(guest), Some(purge)) = (&claimed.guest, &claimed.guest_purge) else {
        return Ok(GuestTeardownOutcome::NotAGuest);
    };
    let user_id = claimed.id.as_str();
    let claimed_at = purge.claimed_at;
    let cause = GuestRemovalCause::parse(&purge.cause);
    let mut deleted = purge.deleted;

    // The stored row must be a guest under this very claim before anything
    // is removed on the word of the copy in hand
    if !db.add_guest_purge_progress(user_id, claimed_at, 0).await? {
        return Ok(GuestTeardownOutcome::Busy);
    }

    // An account with a password is a full account whose upgrade did not
    // reach its last step. Finish that; delete nothing.
    match account_state(db, user_id).await? {
        AccountState::Gone | AccountState::Guest => {}
        AccountState::HasPassword => return finish_upgrade(db, user_id, claimed_at).await,
        AccountState::Unexpected => return Err(unexpected_account(user_id)),
    }

    // 1. Membership. The server is read fresh: `None` means it is gone.
    let server = match db.fetch_server(&guest.server).await {
        Ok(server) => Some(server),
        Err(error) if is_not_found(&error) => None,
        Err(error) => return Err(error),
    };

    // An error that does not stop the removal; handed back at the very end
    let mut kept: Option<Error> = None;

    match &server {
        Some(server) => kept = remove_membership(db, server, user_id).await?,
        None => {
            // Nobody is left to tell, and the server's delete may not have
            // taken these rows with it
            db.clear_memberships(user_id).await?;
            db.delete_messages_by_user(user_id).await?;
        }
    }
    halted(halt_after, Step::Membership)?;

    // 2. Calls. A failure is kept: the rest must still go.
    if let Err(error) = evict(user_id.to_string()).await {
        error!("guest {user_id} could not be taken out of its calls: {error:?}");
        kept.get_or_insert(error);
    }
    halted(halt_after, Step::Voice)?;

    // The steps above can take a while. If the claim was taken over
    // meanwhile, the row is no longer this run's to empty.
    if !holds_claim(db, user_id, claimed_at).await? {
        return Ok(GuestTeardownOutcome::Busy);
    }

    // 3. Sessions. The event is what makes a connected socket log out. It
    // comes after the membership so the socket sees the leave first.
    db.delete_all_sessions(user_id, None).await?;
    EventV1::DeleteAllSessions {
        user_id: user_id.to_string(),
        exclude_session_id: None,
    }
    .private(user_id.to_string())
    .await;
    halted(halt_after, Step::Sessions)?;

    // 4. Messages
    if let Some(server) = &server {
        match delete_messages(db, server, user_id, claimed_at).await? {
            Some(named) => deleted = deleted.saturating_add(named),
            None => return Ok(GuestTeardownOutcome::Busy),
        }
    }
    halted(halt_after, Step::Messages)?;

    // 5. Reactions on other people's messages
    let mut reactions_removed = 0;
    if server.is_some() {
        reactions_removed = remove_reactions(db, &claimed).await?;
    }
    halted(halt_after, Step::Reactions)?;

    // 6. What else is keyed by the user. Reports the guest filed are kept
    // on purpose, and so are the snapshots of reported messages.
    db.delete_unreads_for_user(user_id).await?;
    match db.delete_user_settings(user_id).await {
        Ok(()) => {}
        Err(error) if is_not_found(&error) => {}
        Err(error) => return Err(error),
    }
    // The push copy of the notification setting goes with the setting
    db.delete_notification_prefs(user_id).await?;
    halted(halt_after, Step::Residue)?;

    // 7. A send that was already past its checks when the claim landed
    if let Some(server) = &server {
        match delete_messages(db, server, user_id, claimed_at).await? {
            Some(named) => deleted = deleted.saturating_add(named),
            None => return Ok(GuestTeardownOutcome::Busy),
        }
    }
    halted(halt_after, Step::Stragglers)?;

    // One entry for the server's moderators. A run that is taken over
    // after this point writes it again.
    if let Some(server) = &server {
        AuditLogEntry::record(
            db,
            audit_draft(&server.id, &claimed, cause, purge.actor.as_deref(), deleted),
        )
        .await;
    }
    halted(halt_after, Step::Audit)?;

    // 8. The rows: the account first, the user row last. While the account
    // row is still there the user row stays, so the account is never left
    // without the row the purge task finds it by.
    if !db.delete_guest_account(user_id).await? {
        match account_state(db, user_id).await? {
            AccountState::Gone => {}
            AccountState::HasPassword => return finish_upgrade(db, user_id, claimed_at).await,
            AccountState::Guest | AccountState::Unexpected => {
                return Err(unexpected_account(user_id));
            }
        }
    }
    halted(halt_after, Step::Account)?;

    if !db.delete_guest_user(user_id, claimed_at).await? {
        return Ok(GuestTeardownOutcome::Busy);
    }

    // 9.
    match kept {
        Some(error) => Err(error),
        None => Ok(GuestTeardownOutcome::Done(GuestTeardownReport {
            messages_deleted: deleted,
            reactions_removed,
        })),
    }
}

/// Read what the accounts collection holds for a guest
async fn account_state(db: &Database, user_id: &str) -> Result<AccountState> {
    match db.fetch_account(user_id).await {
        Ok(account) if !account.password_absent => Ok(AccountState::HasPassword),
        Ok(account) if !account.email_absent => Ok(AccountState::Unexpected),
        Ok(_) => Ok(AccountState::Guest),
        Err(error)
            if matches!(
                error.error_type,
                ErrorType::UnknownUser | ErrorType::NotFound
            ) =>
        {
            Ok(AccountState::Gone)
        }
        Err(error) => Err(error),
    }
}

/// The error for an account row this removal will not delete
fn unexpected_account(user_id: &str) -> Error {
    error!("guest {user_id} has an account row that is not a guest's; it is left in place");
    create_error!(InternalError)
}

/// Turn the claimed guest into the full account its credentials say it is
///
/// The user write is what makes it one. When a later part of that step
/// fails, the step is run once more, which finishes what is left. When
/// that fails too and the stored user is a full account by now, the answer
/// is still `Upgraded`: it is announced from here, and the upgrade
/// reconciler takes the guest mark off the sessions that still carry it.
/// `Err` is left for a user that is still a guest (the claim is still on
/// it) or that cannot be read.
async fn finish_upgrade(
    db: &Database,
    user_id: &str,
    claimed_at: Timestamp,
) -> Result<GuestTeardownOutcome> {
    let first = match complete_upgrade(db, user_id, claimed_at).await {
        Ok(()) => return Ok(GuestTeardownOutcome::Upgraded),
        Err(error) => error,
    };

    if complete_upgrade(db, user_id, claimed_at).await.is_ok() {
        return Ok(GuestTeardownOutcome::Upgraded);
    }

    match db.fetch_user(user_id).await {
        // Read again, and no longer a guest
        Ok(user) if !user.is_guest() && user.upgraded_at.is_some() => {
            error!(
                "guest {user_id} is a full account now, but its sessions may still carry the \
                 guest mark; the upgrade reconciler takes it off: {first:?}"
            );
            revolt_config::capture_error(&first);
            guest_upgrade::announce(db, &user).await;
            Ok(GuestTeardownOutcome::Upgraded)
        }
        _ => Err(first),
    }
}

/// The last step of an upgrade from under this run's claim, and its
/// announcement. Can be run again.
async fn complete_upgrade(db: &Database, user_id: &str, claimed_at: Timestamp) -> Result<()> {
    let user =
        guest_upgrade::release_claimed(db, user_id, claimed_at, Timestamp::now_utc()).await?;
    guest_upgrade::announce(db, &user).await;
    Ok(())
}

/// Take the guest out of its server
///
/// Members get `ServerMemberLeave` and no notice is posted: a kick or a ban
/// posted its own when the route removed the member, and nothing else posts
/// one for a guest. Returns the error of a failed second seat release, for
/// the caller to hand back at the end.
async fn remove_membership(
    db: &Database,
    server: &Server,
    user_id: &str,
) -> Result<Option<Error>> {
    let mut kept = None;

    match db.fetch_member(&server.id, user_id).await {
        Ok(member) => {
            // A member in timeout is kept as a hidden row, so the timeout
            // survives a rejoin. A guest never rejoins: drop the timeout
            // first and the removal deletes the row outright. (The
            // Reference driver cannot keep such a row at all.)
            if member.timeout.is_some() {
                db.update_member(
                    &member.id,
                    &PartialMember::default(),
                    vec![FieldsMember::Timeout],
                )
                .await?;
            }

            if let RemovalOutcome::ReleasePending(error) = member
                .remove_with_outcome(db, server, RemovalIntention::Leave, true)
                .await?
            {
                kept = Some(error);
            }
        }
        Err(error) if is_not_found(&error) => {}
        Err(error) => return Err(error),
    }

    // The hidden row a kick or a ban of a timed-out guest left behind
    let key = MemberCompositeKey {
        server: server.id.clone(),
        user: user_id.to_string(),
    };
    match db.force_delete_member(&key).await {
        Ok(()) => {}
        Err(error) if is_not_found(&error) => {}
        Err(error) => return Err(error),
    }

    Ok(kept)
}

/// The earliest moment the user can have written anything: the time in its
/// id
fn first_possible_message(user_id: &str) -> SystemTime {
    Ulid::from_string(user_id)
        .map(|id| id.datetime())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Delete the guest's messages in its server and add them to the stored
/// count. `None` when the claim was lost; it is checked before anything is
/// deleted and again when the count is stored.
async fn delete_messages(
    db: &Database,
    server: &Server,
    user_id: &str,
    claimed_at: Timestamp,
) -> Result<Option<u32>> {
    if !holds_claim(db, user_id, claimed_at).await? {
        return Ok(None);
    }

    let channels = server.message_channel_ids(db).await?;
    let named = Message::bulk_delete_by_author_chunked(
        db,
        &channels,
        user_id,
        first_possible_message(user_id),
        MESSAGE_CHUNK,
    )
    .await?;
    let named = u32::try_from(named).unwrap_or(u32::MAX);

    Ok(db
        .add_guest_purge_progress(user_id, claimed_at, named)
        .await?
        .then_some(named))
}

/// Take back every reaction of the guest on the messages its list names,
/// each with its own `MessageUnreact`. Returns how many went.
async fn remove_reactions(db: &Database, user: &User) -> Result<u32> {
    let mut removed: u32 = 0;

    for message_id in &user.guest_reacted {
        let message = match db.fetch_message(message_id).await {
            Ok(message) => message,
            Err(error) if is_not_found(&error) => continue,
            Err(error) => return Err(error),
        };

        let emojis: Vec<String> = message
            .reactions
            .iter()
            .filter(|(_, users)| users.contains(&user.id))
            .map(|(emoji, _)| emoji.clone())
            .collect();

        for emoji in emojis {
            match message.remove_reaction(db, &user.id, &emoji).await {
                Ok(()) => removed = removed.saturating_add(1),
                Err(error) if is_not_found(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }

    Ok(removed)
}

/// The audit log entry for a removed guest
///
/// The names are stored because the account is deleted and `target` no
/// longer resolves to a user. Nothing the guest wrote is stored.
fn audit_draft(
    server_id: &str,
    user: &User,
    cause: GuestRemovalCause,
    actor: Option<&str>,
    deleted: u32,
) -> AuditLogDraft {
    let text = |value: &str| Some(AuditValue::String(value.to_string()));

    let mut changes = vec![AuditLogChange::new("cause", None, text(cause.as_str()))];
    if let Some(display_name) = &user.display_name {
        changes.push(AuditLogChange::new("display_name", None, text(display_name)));
    }
    changes.push(AuditLogChange::new("username", None, text(&user.username)));

    AuditLogDraft {
        server: server_id.to_string(),
        // Only a kick, a ban and the opt-out have a moderator
        actor: actor.filter(|_| cause.by_moderator()).map(str::to_string),
        action: AuditLogAction::GuestRemove,
        target: Some(user.id.clone()),
        changes,
        count: Some(deleted),
        ..Default::default()
    }
}

/// Take a user out of every call it is in
#[cfg(feature = "voice")]
async fn evict_from_calls(
    db: &Database,
    voice_client: &VoiceClient,
    user_id: String,
) -> Result<()> {
    remove_user_from_voice_channels(db, voice_client, &user_id).await
}

/// Claim a guest and remove it; see `teardown_guest_with`
#[cfg(feature = "voice")]
pub async fn teardown_guest(
    db: &Database,
    voice_client: &VoiceClient,
    user_id: &str,
    scope: GuestScope<'_>,
    cause: GuestRemovalCause,
    actor: Option<&str>,
) -> Result<GuestTeardownOutcome> {
    teardown_guest_with(db, user_id, scope, cause, actor, |user_id| {
        evict_from_calls(db, voice_client, user_id)
    })
    .await
}

/// Remove a guest that is already claimed; see `resume_guest_teardown_with`
#[cfg(feature = "voice")]
pub async fn resume_guest_teardown(
    db: &Database,
    voice_client: &VoiceClient,
    claimed: User,
) -> Result<GuestTeardownOutcome> {
    resume_guest_teardown_with(db, claimed, |user_id| {
        evict_from_calls(db, voice_client, user_id)
    })
    .await
}

/// Remove a guest from a route that has already done its own work (a kick,
/// a ban, a leave, a logout). Never fails: an error is logged and reported,
/// and the claim it leaves is finished by the purge task.
///
/// A route of a server passes `GuestScope::Server` with its own server's
/// id, which is what keeps it from removing another server's guest.
#[cfg(feature = "voice")]
pub async fn finish_guest_removal(
    db: &Database,
    voice_client: &VoiceClient,
    user_id: &str,
    scope: GuestScope<'_>,
    cause: GuestRemovalCause,
    actor: Option<&str>,
) {
    finish_guest_removal_with(db, user_id, scope, cause, actor, |user_id| {
        evict_from_calls(db, voice_client, user_id)
    })
    .await
}

/// Remove the guests of a server that stopped taking guests; see
/// `remove_server_guests_with`. An `Err` is the failed write that expires
/// them: answer the request with it.
#[cfg(feature = "voice")]
pub async fn remove_server_guests(
    db: &Database,
    voice_client: &VoiceClient,
    server: &Server,
    actor: &str,
) -> Result<()> {
    remove_server_guests_with(db, server, actor, |user_id| {
        evict_from_calls(db, voice_client, user_id)
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        future::{ready, Ready},
        sync::{Arc, Mutex},
    };

    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_models::v0::DataCreateServer;
    use revolt_result::{ErrorType, Result};
    use ulid::Ulid;

    use super::{
        audit_draft, finish_guest_removal_with, finish_upgrade, remove_server_guests_with,
        resume_guest_teardown_with, run, teardown_guest_with, GuestRemovalCause, GuestScope,
        GuestTeardownOutcome, GuestTeardownReport, Step, INLINE_GUEST_REMOVALS,
    };
    use crate::{
        Account, AuditLogAction, AuditLogEntry, AuditValue, Database, GuestInfo, GuestPurge,
        Member, MemberCompositeKey, Message, RemovalIntention, Server, Session, Snapshot,
        SnapshotContent, User, AUDIT_LOG_FETCH_MAX, GUEST_PURGE_LEASE, GUEST_REACTED_CAP,
    };

    const MODERATOR: &str = "01TEST00000000000000000M0D";
    const THUMB: &str = "\u{1F44D}";
    const PARTY: &str = "\u{1F389}";
    const SETTING: &str = "appearance";

    /// Records every eviction it is asked for
    #[derive(Default)]
    struct Evictions(Arc<Mutex<Vec<String>>>);

    impl Evictions {
        fn recorder(&self) -> impl Fn(String) -> Ready<Result<()>> + '_ {
            move |user_id| {
                self.0.lock().unwrap().push(user_id);
                ready(Ok(()))
            }
        }

        fn seen(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn no_calls(_user_id: String) -> Ready<Result<()>> {
        ready(Ok(()))
    }

    fn failing_eviction(_user_id: String) -> Ready<Result<()>> {
        ready(Err(create_error!(InternalError)))
    }

    /// A server with one text channel, an ordinary member, and a message of
    /// that member
    struct Scene {
        server: Server,
        channel: String,
        member: User,
        member_message: Message,
    }

    /// A guest with one of everything a guest can have
    struct Visitor {
        user: User,
        messages: Vec<String>,
    }

    async fn message_by(db: &Database, channel: &str, author: &str) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.to_string(),
            author: author.to_string(),
            content: Some("hello".to_string()),
            ..Default::default()
        };
        db.insert_message(&message).await.unwrap();
        message
    }

    async fn add_member(db: &Database, server_id: &str, user_id: &str) -> Member {
        let member = Member {
            id: MemberCompositeKey {
                server: server_id.to_string(),
                user: user_id.to_string(),
            },
            ..Default::default()
        };
        db.insert_or_merge_member(&member).await.unwrap();
        member
    }

    async fn add_session(db: &Database, user_id: &str, guest: bool) -> Session {
        let id = Ulid::new().to_string();
        let session = Session {
            token: format!("token-{id}"),
            id,
            user_id: user_id.to_string(),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        };
        db.save_session(&session).await.unwrap();
        session
    }

    async fn scene(db: &Database, tag: &str) -> Scene {
        let owner = User::create(db, format!("{tag} Owner"), None, None)
            .await
            .unwrap();
        let (server, channels) = Server::create(
            db,
            DataCreateServer {
                name: format!("{tag} Server"),
                description: None,
                nsfw: None,
                protected_mode: None,
            },
            &owner,
            true,
        )
        .await
        .unwrap();
        let channel = channels[0].id().to_string();

        let member = User::create(db, format!("{tag} Member"), None, None)
            .await
            .unwrap();
        add_member(db, &server.id, &member.id).await;
        // The stored row, so it compares equal to a later read
        let member = db.fetch_user(&member.id).await.unwrap();
        let member_message = message_by(db, &channel, &member.id).await;
        db.add_reaction(&member_message.id, THUMB, &member.id)
            .await
            .unwrap();

        Scene {
            server,
            channel,
            member,
            member_message,
        }
    }

    /// A fresh id dated an hour ago, so it sorts before every id made now
    fn older_id() -> String {
        let hour_ago = Ulid::new().timestamp_ms() - 60 * 60 * 1000;
        Ulid::from_parts(hour_ago, Ulid::new().random()).to_string()
    }

    /// A guest's users row and nothing else
    async fn bare_guest(db: &Database, server_id: &str) -> User {
        bare_guest_as(db, server_id, Ulid::new().to_string()).await
    }

    /// `bare_guest` under an id the caller chose
    async fn bare_guest_as(db: &Database, server_id: &str, id: String) -> User {
        let user = User {
            username: format!("guest_{}", id[14..].to_lowercase()),
            discriminator: "0001".to_string(),
            display_name: Some("Visitor".to_string()),
            guest: Some(GuestInfo {
                expires_at: Timestamp::now_utc() + Duration::hours(1),
                server: server_id.to_string(),
                upgrading: None,
            }),
            id,
            ..Default::default()
        };
        db.insert_user(&user).await.unwrap();
        user
    }

    /// The account row of a guest: no email, no password
    async fn guest_account(db: &Database, user_id: &str) -> Account {
        let account = Account {
            id: user_id.to_string(),
            ..Account::new_guest().unwrap()
        };
        db.save_account(&account).await.unwrap();
        account
    }

    /// A guest of the scene's server with an account, a membership, a
    /// session, three messages, two reactions on the member's message (one
    /// shared with the member, one alone), an unread row and a setting
    async fn visitor(db: &Database, scene: &Scene) -> Visitor {
        visitor_as(db, scene, Ulid::new().to_string()).await
    }

    /// `visitor` under an id the caller chose
    async fn visitor_as(db: &Database, scene: &Scene, id: String) -> Visitor {
        let user = bare_guest_as(db, &scene.server.id, id).await;
        guest_account(db, &user.id).await;
        add_member(db, &scene.server.id, &user.id).await;
        add_session(db, &user.id, true).await;

        let mut messages = vec![];
        for _ in 0..3 {
            messages.push(message_by(db, &scene.channel, &user.id).await.id);
        }

        assert!(db
            .record_guest_reaction(&user.id, &scene.member_message.id, GUEST_REACTED_CAP)
            .await
            .unwrap());
        for emoji in [THUMB, PARTY] {
            db.add_reaction(&scene.member_message.id, emoji, &user.id)
                .await
                .unwrap();
        }

        db.acknowledge_message(&scene.channel, &user.id, &messages[0])
            .await
            .unwrap();
        db.set_user_settings(
            &user.id,
            &HashMap::from([(SETTING.to_string(), (1_i64, "dark".to_string()))]),
        )
        .await
        .unwrap();

        // The stored row, with the reaction list on it
        let user = db.fetch_user(&user.id).await.unwrap();
        Visitor { user, messages }
    }

    fn missing<T>(read: Result<T>) -> bool {
        matches!(
            read.map(|_| ()).map_err(|error| error.error_type),
            Err(ErrorType::NotFound | ErrorType::UnknownUser)
        )
    }

    async fn has_settings(db: &Database, user_id: &str) -> bool {
        db.fetch_user_settings(user_id, &[SETTING.to_string()])
            .await
            .is_ok_and(|settings| !settings.is_empty())
    }

    /// Whether `user_id` still has a reaction on the scene's member message
    async fn reacts(db: &Database, scene: &Scene, user_id: &str) -> bool {
        db.fetch_message(&scene.member_message.id)
            .await
            .unwrap()
            .reactions
            .values()
            .any(|users| users.contains(user_id))
    }

    /// Everything `visitor` made is there
    async fn assert_intact(db: &Database, scene: &Scene, visitor: &Visitor, case: &str) {
        let id = &visitor.user.id;
        assert!(db.fetch_user(id).await.is_ok(), "{case}: user row");
        assert!(db.fetch_account(id).await.is_ok(), "{case}: account row");
        assert_eq!(db.fetch_sessions(id).await.unwrap().len(), 1, "{case}");
        assert!(
            db.fetch_member(&scene.server.id, id).await.is_ok(),
            "{case}: member row"
        );
        for message in &visitor.messages {
            assert!(db.fetch_message(message).await.is_ok(), "{case}: {message}");
        }
        assert!(reacts(db, scene, id).await, "{case}: reactions");
        assert_eq!(db.fetch_unreads(id).await.unwrap().len(), 1, "{case}");
        assert!(has_settings(db, id).await, "{case}: settings");
    }

    /// Nothing of `visitor` is left
    async fn assert_gone(db: &Database, scene: &Scene, visitor: &Visitor, case: &str) {
        let id = &visitor.user.id;
        assert!(missing(db.fetch_user(id).await), "{case}: user row");
        assert!(missing(db.fetch_account(id).await), "{case}: account row");
        assert!(
            db.fetch_sessions(id).await.unwrap().is_empty(),
            "{case}: sessions"
        );
        assert!(
            missing(db.fetch_member(&scene.server.id, id).await),
            "{case}: member row"
        );
        for message in &visitor.messages {
            assert!(
                missing(db.fetch_message(message).await),
                "{case}: message {message}"
            );
        }
        assert!(!reacts(db, scene, id).await, "{case}: reactions");
        assert!(
            db.fetch_unreads(id).await.unwrap().is_empty(),
            "{case}: unreads"
        );
        assert!(!has_settings(db, id).await, "{case}: settings");
    }

    /// The scene's ordinary member lost nothing
    async fn assert_member_untouched(db: &Database, scene: &Scene, case: &str) {
        assert_eq!(
            db.fetch_user(&scene.member.id).await.unwrap(),
            scene.member,
            "{case}: the member's user row"
        );
        assert!(
            db.fetch_member(&scene.server.id, &scene.member.id)
                .await
                .is_ok(),
            "{case}: the member's membership"
        );
        let message = db.fetch_message(&scene.member_message.id).await.unwrap();
        assert_eq!(message.content, scene.member_message.content, "{case}");
        assert!(
            message
                .reactions
                .get(THUMB)
                .is_some_and(|users| users.contains(&scene.member.id)),
            "{case}: the member's own reaction"
        );
    }

    /// The `guest_remove` entries of a server about one guest, newest first
    async fn removals(db: &Database, server_id: &str, guest_id: &str) -> Vec<AuditLogEntry> {
        db.fetch_audit_log(
            server_id,
            None,
            AUDIT_LOG_FETCH_MAX,
            Some(AuditLogAction::GuestRemove),
            None,
        )
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.target.as_deref() == Some(guest_id))
        .collect()
    }

    fn change<'a>(entry: &'a AuditLogEntry, key: &str) -> Option<&'a AuditValue> {
        entry
            .changes
            .iter()
            .find(|change| change.key == key)
            .and_then(|change| change.new.as_ref())
    }

    fn text(value: &str) -> AuditValue {
        AuditValue::String(value.to_string())
    }

    /// A claim stamp older than the lease
    fn before_the_lease() -> Timestamp {
        Timestamp::now_utc() - GUEST_PURGE_LEASE - std::time::Duration::from_secs(60)
    }

    /// The stored causes read back, and an unknown one reads as expired
    #[test]
    fn causes_round_trip() {
        let all = [
            (GuestRemovalCause::Left, "left", false),
            (GuestRemovalCause::Kicked, "kicked", true),
            (GuestRemovalCause::Banned, "banned", true),
            (GuestRemovalCause::Expired, "expired", false),
            (GuestRemovalCause::GuestsTurnedOff, "guests_turned_off", true),
            (GuestRemovalCause::ServerDeleted, "server_deleted", false),
        ];
        for (cause, stored, by_moderator) in all {
            assert_eq!(cause.as_str(), stored);
            assert_eq!(GuestRemovalCause::parse(stored), cause);
            assert_eq!(cause.by_moderator(), by_moderator, "{stored}");
        }

        for unknown in ["", "Left", "removed"] {
            assert_eq!(GuestRemovalCause::parse(unknown), GuestRemovalCause::Expired);
        }
    }

    /// The entry names the guest, the cause and the count, names a
    /// moderator only for a cause that has one, and carries nothing else
    #[test]
    fn the_audit_entry_carries_names_and_a_count_only() {
        let user = User {
            id: "01TEST000000000000000GUEST".to_string(),
            username: "guest_bcdfgh".to_string(),
            display_name: Some("Visitor".to_string()),
            ..Default::default()
        };

        let draft = audit_draft("server", &user, GuestRemovalCause::Banned, Some(MODERATOR), 7);
        assert_eq!(draft.server, "server");
        assert_eq!(draft.action, AuditLogAction::GuestRemove);
        assert_eq!(draft.actor.as_deref(), Some(MODERATOR));
        assert_eq!(draft.target.as_deref(), Some(user.id.as_str()));
        assert_eq!(draft.count, Some(7));
        assert_eq!(draft.channel, None);
        assert_eq!(draft.reason, None);
        let keys: Vec<&str> = draft
            .changes
            .iter()
            .map(|change| change.key.as_str())
            .collect();
        assert_eq!(keys, ["cause", "display_name", "username"]);
        assert!(draft.changes.iter().all(|change| change.old.is_none()));
        assert_eq!(draft.changes[0].new, Some(text("banned")));
        assert_eq!(draft.changes[1].new, Some(text("Visitor")));
        assert_eq!(draft.changes[2].new, Some(text("guest_bcdfgh")));

        // No moderator for a cause that has none, whatever was recorded
        for cause in [
            GuestRemovalCause::Left,
            GuestRemovalCause::Expired,
            GuestRemovalCause::ServerDeleted,
        ] {
            let draft = audit_draft("server", &user, cause, Some(MODERATOR), 0);
            assert_eq!(draft.actor, None, "{cause:?}");
        }

        // No display name: the username alone
        let plain = User {
            display_name: None,
            ..user
        };
        let draft = audit_draft("server", &plain, GuestRemovalCause::Left, None, 0);
        let keys: Vec<&str> = draft
            .changes
            .iter()
            .map(|change| change.key.as_str())
            .collect();
        assert_eq!(keys, ["cause", "username"]);
    }

    /// Whatever the cause, nothing of the guest is left afterwards, one
    /// audit entry says why, by whom and how many messages, the eviction ran
    /// once, and nobody else lost anything.
    ///
    /// A kick and a ban arrive with the membership already removed by the
    /// route; expiry arrives through the purge task's claim.
    #[tokio::test]
    async fn every_cause_removes_everything_and_writes_one_audit_entry() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDC").await;
            let here = GuestScope::Server(&scene.server.id);
            let bystander = visitor(&db, &scene).await;

            for (cause, actor) in [
                (GuestRemovalCause::Left, None),
                (GuestRemovalCause::Kicked, Some(MODERATOR)),
                (GuestRemovalCause::Banned, Some(MODERATOR)),
                (GuestRemovalCause::Expired, None),
                (GuestRemovalCause::GuestsTurnedOff, Some(MODERATOR)),
            ] {
                let case = cause.as_str();
                let guest = visitor(&db, &scene).await;
                assert_intact(&db, &scene, &guest, case).await;
                let evictions = Evictions::default();

                let outcome = match cause {
                    GuestRemovalCause::Kicked | GuestRemovalCause::Banned => {
                        let intention = if cause == GuestRemovalCause::Kicked {
                            RemovalIntention::Kick
                        } else {
                            RemovalIntention::Ban
                        };
                        db.fetch_member(&scene.server.id, &guest.user.id)
                            .await
                            .unwrap()
                            .remove(&db, &scene.server, intention, true)
                            .await
                            .unwrap();
                        teardown_guest_with(
                            &db,
                            &guest.user.id,
                            here,
                            cause,
                            actor,
                            evictions.recorder(),
                        )
                        .await
                    }
                    GuestRemovalCause::Expired => {
                        assert!(db
                            .expire_guest_in_server(
                                &guest.user.id,
                                &scene.server.id,
                                Timestamp::now_utc()
                            )
                            .await
                            .unwrap());
                        let mut claimed = db
                            .claim_expired_guests(Timestamp::now_utc(), 10, false)
                            .await
                            .unwrap();
                        assert_eq!(claimed.len(), 1, "only the expired guest is claimed");
                        resume_guest_teardown_with(
                            &db,
                            claimed.remove(0),
                            evictions.recorder(),
                        )
                        .await
                    }
                    _ => {
                        teardown_guest_with(
                            &db,
                            &guest.user.id,
                            here,
                            cause,
                            actor,
                            evictions.recorder(),
                        )
                        .await
                    }
                };

                assert_eq!(
                    outcome.unwrap(),
                    GuestTeardownOutcome::Done(GuestTeardownReport {
                        messages_deleted: 3,
                        reactions_removed: 2,
                    }),
                    "{case}"
                );
                assert_gone(&db, &scene, &guest, case).await;
                assert_eq!(evictions.seen(), vec![guest.user.id.clone()], "{case}");

                let entries = removals(&db, &scene.server.id, &guest.user.id).await;
                assert_eq!(entries.len(), 1, "{case}: {entries:?}");
                let entry = &entries[0];
                assert_eq!(entry.actor.as_deref(), actor, "{case}");
                assert_eq!(entry.count, Some(3), "{case}");
                assert_eq!(change(entry, "cause"), Some(&text(case)), "{case}");
                assert_eq!(
                    change(entry, "display_name"),
                    Some(&text("Visitor")),
                    "{case}"
                );
                assert_eq!(
                    change(entry, "username"),
                    Some(&text(&guest.user.username)),
                    "{case}"
                );

                // Nobody else lost anything
                assert_member_untouched(&db, &scene, case).await;
                assert_intact(&db, &scene, &bystander, case).await;

                // A second call finds no such user
                assert_eq!(
                    teardown_guest_with(&db, &guest.user.id, here, cause, actor, no_calls)
                        .await
                        .unwrap(),
                    GuestTeardownOutcome::NotAGuest,
                    "{case}"
                );
            }
        });
    }

    /// A report's copy of a guest's message, and of the guest, outlives the
    /// guest
    #[tokio::test]
    async fn a_reported_snapshot_survives() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDS").await;
            let here = GuestScope::Server(&scene.server.id);
            let guest = visitor(&db, &scene).await;
            let reported = db.fetch_message(&guest.messages[0]).await.unwrap();
            let report_id = Ulid::new().to_string();

            for content in [
                SnapshotContent::Message {
                    prior_context: vec![],
                    leading_context: vec![],
                    message: reported.clone(),
                },
                SnapshotContent::User(guest.user.clone()),
            ] {
                db.insert_snapshot(&Snapshot {
                    id: Ulid::new().to_string(),
                    report_id: report_id.clone(),
                    content,
                })
                .await
                .unwrap();
            }
            let before = db.fetch_snapshots_by_report(&report_id).await.unwrap();
            assert_eq!(before.len(), 2, "the control: both copies are stored");

            let outcome = teardown_guest_with(
                &db,
                &guest.user.id,
                here,
                GuestRemovalCause::Banned,
                Some(MODERATOR),
                no_calls,
            )
            .await
            .unwrap();
            assert!(matches!(outcome, GuestTeardownOutcome::Done(_)));
            assert_gone(&db, &scene, &guest, "reported").await;

            let after = db.fetch_snapshots_by_report(&report_id).await.unwrap();
            assert_eq!(after, before, "the report's copies changed");
            assert!(after.iter().any(|snapshot| matches!(
                &snapshot.content,
                SnapshotContent::Message { message, .. }
                    if message.id == reported.id && message.content == reported.content
            )));
        });
    }

    /// A removal stopped after any step, as a crash would stop it, is
    /// finished by a later run once the lease is over. That run keeps the
    /// cause, the moderator and the count the first one recorded, and the
    /// audit entry is written once unless the stop came after it.
    ///
    /// The stopped run is looked at too: everything up to its stop is done
    /// and nothing after it, which is what holds the steps in their order
    /// (the membership first, sessions before messages, the account row
    /// before the user row, the user row never).
    #[tokio::test]
    async fn a_removal_stopped_after_any_step_is_finished_by_the_next_run() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDR").await;

            let steps = [
                Step::Membership,
                Step::Voice,
                Step::Sessions,
                Step::Messages,
                Step::Reactions,
                Step::Residue,
                Step::Stragglers,
                Step::Audit,
                Step::Account,
            ];

            for (index, &step) in steps.iter().enumerate() {
                let case = format!("{step:?}");
                // Whether the stopped run got as far as `wanted`
                let done = |wanted: Step| {
                    steps
                        .iter()
                        .position(|step| *step == wanted)
                        .is_some_and(|at| at <= index)
                };
                let guest = visitor(&db, &scene).await;
                let evictions = Evictions::default();

                // A claim from before the lease, so the next run may take
                // the row over at once
                let claimed = db
                    .claim_guest_purge(
                        &guest.user.id,
                        None,
                        before_the_lease(),
                        "kicked",
                        Some(MODERATOR),
                    )
                    .await
                    .unwrap()
                    .expect("a live guest is claimable");

                let stopped = run(&db, claimed, evictions.recorder(), Some(step)).await;
                let by_the_stop = matches!(
                    &stopped,
                    Err(error) if matches!(error.error_type, ErrorType::InternalError)
                );
                assert!(by_the_stop, "{case}: {stopped:?}");
                let row = db.fetch_user(&guest.user.id).await.unwrap();
                assert!(
                    row.is_guest() && row.guest_purge.is_some(),
                    "{case}: a stopped run keeps the row and its claim"
                );

                // What the stopped run had done by then, and what it had not
                let id = &guest.user.id;
                assert!(
                    missing(db.fetch_member(&scene.server.id, id).await),
                    "{case}: the member row goes first"
                );
                assert_eq!(
                    evictions.seen().len(),
                    usize::from(done(Step::Voice)),
                    "{case}: evictions"
                );
                assert_eq!(
                    db.fetch_sessions(id).await.unwrap().is_empty(),
                    done(Step::Sessions),
                    "{case}: sessions"
                );
                for message in &guest.messages {
                    assert_eq!(
                        missing(db.fetch_message(message).await),
                        done(Step::Messages),
                        "{case}: message {message}"
                    );
                }
                assert_eq!(
                    row.guest_purge.as_ref().map(|purge| purge.deleted),
                    Some(if done(Step::Messages) { 3 } else { 0 }),
                    "{case}: the stored count"
                );
                assert_eq!(
                    !reacts(&db, &scene, id).await,
                    done(Step::Reactions),
                    "{case}: reactions"
                );
                assert_eq!(
                    db.fetch_unreads(id).await.unwrap().is_empty(),
                    done(Step::Residue),
                    "{case}: unreads"
                );
                assert_eq!(
                    !has_settings(&db, id).await,
                    done(Step::Residue),
                    "{case}: settings"
                );
                assert_eq!(
                    removals(&db, &scene.server.id, id).await.len(),
                    usize::from(done(Step::Audit)),
                    "{case}: audit entries"
                );
                assert_eq!(
                    missing(db.fetch_account(id).await),
                    done(Step::Account),
                    "{case}: account row"
                );

                // The next run asks with another cause; the first one stays
                let outcome = teardown_guest_with(
                    &db,
                    &guest.user.id,
                    GuestScope::Own,
                    GuestRemovalCause::Expired,
                    None,
                    evictions.recorder(),
                )
                .await
                .unwrap();
                let GuestTeardownOutcome::Done(report) = outcome else {
                    panic!("{case}: {outcome:?}");
                };
                assert_eq!(report.messages_deleted, 3, "{case}");
                assert_gone(&db, &scene, &guest, &case).await;
                assert_member_untouched(&db, &scene, &case).await;

                let entries = removals(&db, &scene.server.id, &guest.user.id).await;
                let expected = if matches!(step, Step::Audit | Step::Account) {
                    2
                } else {
                    1
                };
                assert_eq!(entries.len(), expected, "{case}: {entries:?}");
                for entry in &entries {
                    assert_eq!(entry.count, Some(3), "{case}");
                    assert_eq!(entry.actor.as_deref(), Some(MODERATOR), "{case}");
                    assert_eq!(change(entry, "cause"), Some(&text("kicked")), "{case}");
                }
            }
        });
    }

    /// A guest under somebody else's fresh claim, and a guest being turned
    /// into a full account, are left exactly as they are
    #[tokio::test]
    async fn a_guest_held_elsewhere_is_busy_and_untouched() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDB").await;
            let here = GuestScope::Server(&scene.server.id);
            let evictions = Evictions::default();

            let held = visitor(&db, &scene).await;
            let claim = db
                .claim_guest_purge(&held.user.id, None, Timestamp::now_utc(), "left", None)
                .await
                .unwrap()
                .expect("a live guest is claimable");
            let held_row = db.fetch_user(&held.user.id).await.unwrap();

            let upgrading = visitor(&db, &scene).await;
            assert!(db
                .claim_guest_upgrade(&upgrading.user.id, Timestamp::now_utc())
                .await
                .unwrap());
            let upgrading_row = db.fetch_user(&upgrading.user.id).await.unwrap();

            for (guest, row, case) in [
                (&held, &held_row, "claimed elsewhere"),
                (&upgrading, &upgrading_row, "being upgraded"),
            ] {
                assert_eq!(
                    teardown_guest_with(
                        &db,
                        &guest.user.id,
                        here,
                        GuestRemovalCause::Kicked,
                        Some(MODERATOR),
                        evictions.recorder(),
                    )
                    .await
                    .unwrap(),
                    GuestTeardownOutcome::Busy,
                    "{case}"
                );
                assert_intact(&db, &scene, guest, case).await;
                assert_eq!(&db.fetch_user(&guest.user.id).await.unwrap(), row, "{case}");
                assert!(
                    removals(&db, &scene.server.id, &guest.user.id)
                        .await
                        .is_empty(),
                    "{case}"
                );
            }

            // A copy of the row under a claim that is not the stored one
            let stale = User {
                guest_purge: Some(GuestPurge {
                    claimed_at: before_the_lease(),
                    ..claim.guest_purge.clone().unwrap()
                }),
                ..claim
            };
            assert_eq!(
                resume_guest_teardown_with(&db, stale, evictions.recorder())
                    .await
                    .unwrap(),
                GuestTeardownOutcome::Busy
            );
            assert_intact(&db, &scene, &held, "a stale copy").await;
            assert!(evictions.seen().is_empty(), "nobody was evicted");
        });
    }

    /// An ordinary account is never touched: not by id, not through a copy
    /// of its row dressed up as a claimed guest, and not when its account
    /// looks like a guest's (a passkey sign-up with no email and no
    /// password). An id nobody has is not a guest either.
    #[tokio::test]
    async fn an_ordinary_account_is_not_a_guest_and_is_not_touched() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDN").await;
            let here = GuestScope::Server(&scene.server.id);
            let evictions = Evictions::default();
            let member = &scene.member;

            let account = Account {
                id: member.id.clone(),
                ..Account::new_passkey_signup(None).unwrap()
            };
            assert!(account.email_absent && account.password_absent);
            db.save_account(&account).await.unwrap();
            let account = db.fetch_account(&member.id).await.unwrap();
            add_session(&db, &member.id, false).await;
            db.acknowledge_message(&scene.channel, &member.id, &scene.member_message.id)
                .await
                .unwrap();

            assert_eq!(
                teardown_guest_with(
                    &db,
                    &member.id,
                    here,
                    GuestRemovalCause::Kicked,
                    Some(MODERATOR),
                    evictions.recorder(),
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::NotAGuest
            );
            assert_eq!(
                teardown_guest_with(
                    &db,
                    &Ulid::new().to_string(),
                    GuestScope::Own,
                    GuestRemovalCause::Left,
                    None,
                    evictions.recorder(),
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::NotAGuest
            );

            // The stored row as it is: no guest details, so not a guest
            assert_eq!(
                resume_guest_teardown_with(&db, member.clone(), evictions.recorder())
                    .await
                    .unwrap(),
                GuestTeardownOutcome::NotAGuest
            );

            // A copy that claims to be a guest under a claim: the stored
            // row decides
            let forged = User {
                guest: Some(GuestInfo {
                    expires_at: Timestamp::now_utc(),
                    server: scene.server.id.clone(),
                    upgrading: None,
                }),
                guest_purge: Some(GuestPurge {
                    claimed_at: Timestamp::now_utc(),
                    cause: "kicked".to_string(),
                    actor: None,
                    deleted: 0,
                }),
                ..member.clone()
            };
            assert_eq!(
                resume_guest_teardown_with(&db, forged, evictions.recorder())
                    .await
                    .unwrap(),
                GuestTeardownOutcome::Busy
            );

            assert_member_untouched(&db, &scene, "ordinary").await;
            assert_eq!(db.fetch_account(&member.id).await.unwrap(), account);
            assert_eq!(db.fetch_sessions(&member.id).await.unwrap().len(), 1);
            assert_eq!(db.fetch_unreads(&member.id).await.unwrap().len(), 1);
            assert!(evictions.seen().is_empty(), "nobody was evicted");
            assert!(db
                .fetch_audit_log(
                    &scene.server.id,
                    None,
                    AUDIT_LOG_FETCH_MAX,
                    Some(AuditLogAction::GuestRemove),
                    None
                )
                .await
                .unwrap()
                .is_empty());
        });
    }

    /// A guest whose account already has a password is made the full
    /// account it is, and nothing of it is deleted
    #[tokio::test]
    async fn a_guest_with_a_password_is_upgraded_not_deleted() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDU").await;
            let evictions = Evictions::default();
            let guest = visitor(&db, &scene).await;
            let id = &guest.user.id;

            assert!(db
                .upgrade_guest_account(id, "kept@example.test", "kept@example.test", "hash")
                .await
                .unwrap());

            assert_eq!(
                teardown_guest_with(
                    &db,
                    id,
                    GuestScope::Own,
                    GuestRemovalCause::Expired,
                    None,
                    evictions.recorder(),
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::Upgraded
            );

            let user = db.fetch_user(id).await.unwrap();
            assert!(!user.is_guest(), "the user is an ordinary account now");
            assert_eq!(user.guest_purge, None, "the claim is gone with the guest");
            assert!(user.upgraded_at.is_some());

            let account = db.fetch_account(id).await.unwrap();
            assert!(!account.password_absent && !account.email_absent);
            let sessions = db.fetch_sessions(id).await.unwrap();
            assert_eq!(sessions.len(), 1);
            assert!(!sessions[0].guest, "the session kept its guest mark");
            assert!(db.fetch_member(&scene.server.id, id).await.is_ok());
            for message in &guest.messages {
                assert!(db.fetch_message(message).await.is_ok(), "{message}");
            }
            assert!(reacts(&db, &scene, id).await);
            assert_eq!(db.fetch_unreads(id).await.unwrap().len(), 1);
            assert!(has_settings(&db, id).await);
            assert!(evictions.seen().is_empty(), "nobody was evicted");
            assert!(removals(&db, &scene.server.id, id).await.is_empty());

            // It is an ordinary account from here on
            assert_eq!(
                teardown_guest_with(
                    &db,
                    id,
                    GuestScope::Own,
                    GuestRemovalCause::Expired,
                    None,
                    no_calls,
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::NotAGuest
            );
        });
    }

    /// An account row that is neither a guest's nor an upgraded one stops
    /// the removal before anything is deleted, and the route helper still
    /// answers; a failed eviction does not keep the rows alive
    #[tokio::test]
    async fn the_route_helper_never_fails() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDF").await;
            let here = GuestScope::Server(&scene.server.id);

            // An email and no password: nothing is removed on that. The
            // fallible entry says so, the helper only reports it.
            let mut odd = vec![];
            for address in ["odd-one@example.test", "odd-two@example.test"] {
                let guest = visitor(&db, &scene).await;
                assert!(db
                    .set_account_email_if_absent(&guest.user.id, address, address)
                    .await
                    .unwrap());
                odd.push(guest);
            }

            assert!(teardown_guest_with(
                &db,
                &odd[0].user.id,
                GuestScope::Own,
                GuestRemovalCause::Left,
                None,
                no_calls
            )
            .await
            .is_err());
            finish_guest_removal_with(
                &db,
                &odd[1].user.id,
                GuestScope::Own,
                GuestRemovalCause::Left,
                None,
                no_calls,
            )
            .await;

            for guest in &odd {
                assert_intact(&db, &scene, guest, "odd account").await;
                assert!(
                    db.fetch_user(&guest.user.id)
                        .await
                        .unwrap()
                        .guest_purge
                        .is_some(),
                    "the claim stays for the purge task"
                );

                // Under that fresh claim nobody else starts on it
                assert_eq!(
                    teardown_guest_with(
                        &db,
                        &guest.user.id,
                        GuestScope::Own,
                        GuestRemovalCause::Left,
                        None,
                        no_calls
                    )
                    .await
                    .unwrap(),
                    GuestTeardownOutcome::Busy
                );
            }

            // A failed eviction: the helper answers and everything is gone
            let guest = visitor(&db, &scene).await;
            finish_guest_removal_with(
                &db,
                &guest.user.id,
                here,
                GuestRemovalCause::Kicked,
                Some(MODERATOR),
                failing_eviction,
            )
            .await;
            assert_gone(&db, &scene, &guest, "failed eviction").await;
            assert_eq!(
                removals(&db, &scene.server.id, &guest.user.id).await.len(),
                1
            );

            // The same failure through the fallible entry is handed back,
            // after the rows are gone
            let guest = visitor(&db, &scene).await;
            assert!(teardown_guest_with(
                &db,
                &guest.user.id,
                GuestScope::Own,
                GuestRemovalCause::Left,
                None,
                failing_eviction
            )
            .await
            .is_err());
            assert_gone(&db, &scene, &guest, "failed eviction, fallible").await;

            // An id nobody has
            finish_guest_removal_with(
                &db,
                &Ulid::new().to_string(),
                GuestScope::Own,
                GuestRemovalCause::Left,
                None,
                no_calls,
            )
            .await;
            assert_member_untouched(&db, &scene, "route helper").await;
        });
    }

    /// With the server gone the rows are removed all the same, with no
    /// audit entry, and a guest of another server is not touched
    #[tokio::test]
    async fn a_guest_of_a_deleted_server_is_removed_without_an_audit_entry() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDD").await;
            let here = GuestScope::Server(&scene.server.id);
            let elsewhere = self::scene(&db, "TDE").await;
            let guest = visitor(&db, &scene).await;
            let other = visitor(&db, &elsewhere).await;
            let evictions = Evictions::default();

            db.delete_server(&scene.server.id).await.unwrap();

            assert_eq!(
                teardown_guest_with(
                    &db,
                    &guest.user.id,
                    here,
                    GuestRemovalCause::ServerDeleted,
                    None,
                    evictions.recorder(),
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::Done(GuestTeardownReport::default())
            );

            let id = &guest.user.id;
            assert!(missing(db.fetch_user(id).await));
            assert!(missing(db.fetch_account(id).await));
            assert!(db.fetch_sessions(id).await.unwrap().is_empty());
            assert!(missing(db.fetch_member(&scene.server.id, id).await));
            for message in &guest.messages {
                assert!(missing(db.fetch_message(message).await), "{message}");
            }
            assert!(db.fetch_unreads(id).await.unwrap().is_empty());
            assert!(!has_settings(&db, id).await);
            assert_eq!(evictions.seen(), vec![id.clone()]);
            assert!(removals(&db, &scene.server.id, id).await.is_empty());

            assert_intact(&db, &elsewhere, &other, "another server").await;
            assert_member_untouched(&db, &elsewhere, "another server").await;
        });
    }

    /// A guest in timeout leaves no member row behind, visible or hidden,
    /// on either driver
    #[tokio::test]
    async fn a_timed_out_guest_leaves_no_member_row() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDT").await;
            let here = GuestScope::Server(&scene.server.id);

            let timed_out = |user_id: &str| Member {
                id: MemberCompositeKey {
                    server: scene.server.id.clone(),
                    user: user_id.to_string(),
                },
                timeout: Some(Timestamp::now_utc() + Duration::minutes(10)),
                ..Default::default()
            };

            // Still a member when the removal starts
            let mut guests = vec![bare_guest(&db, &scene.server.id).await];
            db.insert_or_merge_member(&timed_out(&guests[0].id))
                .await
                .unwrap();
            assert!(db
                .fetch_member(&scene.server.id, &guests[0].id)
                .await
                .unwrap()
                .in_timeout());

            // Kicked first, which keeps a hidden row. Only MongoDB can
            // keep one.
            if !matches!(&db, Database::Reference(_)) {
                let kicked = bare_guest(&db, &scene.server.id).await;
                db.insert_or_merge_member(&timed_out(&kicked.id))
                    .await
                    .unwrap();
                db.fetch_member(&scene.server.id, &kicked.id)
                    .await
                    .unwrap()
                    .remove(&db, &scene.server, RemovalIntention::Kick, true)
                    .await
                    .unwrap();
                assert!(
                    db.insert_or_merge_member(&timed_out(&kicked.id))
                        .await
                        .unwrap()
                        .is_some(),
                    "the control: the kick kept a hidden row"
                );
                db.fetch_member(&scene.server.id, &kicked.id)
                    .await
                    .unwrap()
                    .remove(&db, &scene.server, RemovalIntention::Kick, true)
                    .await
                    .unwrap();
                guests.push(kicked);
            }

            for guest in &guests {
                let outcome = teardown_guest_with(
                    &db,
                    &guest.id,
                    here,
                    GuestRemovalCause::Kicked,
                    Some(MODERATOR),
                    no_calls,
                )
                .await
                .unwrap();
                assert!(matches!(outcome, GuestTeardownOutcome::Done(_)));
                assert!(missing(db.fetch_member(&scene.server.id, &guest.id).await));
                assert!(missing(db.fetch_user(&guest.id).await));

                // A hidden row would be merged and handed back here
                let fresh = Member {
                    id: MemberCompositeKey {
                        server: scene.server.id.clone(),
                        user: guest.id.clone(),
                    },
                    ..Default::default()
                };
                assert!(
                    db.insert_or_merge_member(&fresh).await.unwrap().is_none(),
                    "a hidden member row was left behind"
                );
            }
        });
    }

    /// Turning guests off expires every guest of that server at once,
    /// removes the first `INLINE_GUEST_REMOVALS` of them, leaves the rest
    /// expired for the purge task, and touches no other server's guests
    #[tokio::test]
    async fn turning_guests_off_expires_every_guest_of_that_server_only() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDO").await;
            let elsewhere = self::scene(&db, "TDP").await;
            let evictions = Evictions::default();

            // Dated an hour ago, so it is always among the first to go
            let with_rows = visitor_as(&db, &scene, older_id()).await;
            let mut guests = vec![with_rows.user.id.clone()];
            for _ in 0..INLINE_GUEST_REMOVALS + 1 {
                guests.push(bare_guest(&db, &scene.server.id).await.id);
            }
            guests.sort();
            let other = visitor(&db, &elsewhere).await;

            remove_server_guests_with(&db, &scene.server, MODERATOR, evictions.recorder())
                .await
                .expect("the expiry write went through");

            // Lowest ids first, as many as one call takes
            let (removed, left) = guests.split_at(INLINE_GUEST_REMOVALS);
            for id in removed {
                assert!(missing(db.fetch_user(id).await), "{id} is still there");
            }
            assert_eq!(left.len(), 2);
            for id in left {
                let row = db.fetch_user(id).await.unwrap();
                assert!(row.guest_expired(), "{id} is still accepted");
                assert_eq!(row.guest_purge, None, "{id} is left for the purge task");
            }
            let mut evicted = evictions.seen();
            evicted.sort();
            assert_eq!(evicted, removed.to_vec());

            assert_eq!(
                removed.first(),
                Some(&with_rows.user.id),
                "the control: the guest with rows is the first one removed"
            );
            assert_gone(&db, &scene, &with_rows, "opt-out").await;
            let entries = removals(&db, &scene.server.id, &with_rows.user.id).await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].actor.as_deref(), Some(MODERATOR));
            assert_eq!(
                change(&entries[0], "cause"),
                Some(&text("guests_turned_off"))
            );
            assert_eq!(entries[0].count, Some(3));

            // Another server's guest is neither expired nor removed
            let untouched = db.fetch_user(&other.user.id).await.unwrap();
            assert_eq!(untouched, other.user);
            assert!(!untouched.guest_expired());
            assert_intact(&db, &elsewhere, &other, "another server").await;
            assert_member_untouched(&db, &scene, "opt-out").await;

            // Again: the two that were left go, and nothing else changes
            remove_server_guests_with(&db, &scene.server, MODERATOR, evictions.recorder())
                .await
                .unwrap();
            for id in left {
                assert!(missing(db.fetch_user(id).await), "{id} is still there");
            }
            assert_eq!(db.fetch_user(&other.user.id).await.unwrap(), other.user);
        });
    }

    /// The account gets its credentials while the removal is under way:
    /// after the removal looked at the account, before it deletes it. The
    /// eviction runs between the two, so here it stands in for the upgrade.
    ///
    /// Fails if: the user row of an account that has a password is deleted,
    /// the answer is not `Upgraded`, the account loses its credentials, the
    /// user is still a guest or still claimed afterwards, or (second half)
    /// an account that gained an address only is deleted, or its user row
    /// is.
    #[tokio::test]
    async fn credentials_written_mid_removal_keep_the_user_row() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDM").await;
            let store = &db;

            let guest = visitor(&db, &scene).await;
            let id = &guest.user.id;
            let claimed = db
                .claim_guest_purge(id, None, Timestamp::now_utc(), "expired", None)
                .await
                .unwrap()
                .expect("a live guest is claimable");
            let stamp = claimed.guest_purge.as_ref().unwrap().claimed_at;

            let outcome =
                resume_guest_teardown_with(&db, claimed, move |user_id: String| async move {
                    // Also the control: the account was a bare guest
                    // account until here, so the removal did start
                    let written = store
                        .upgrade_guest_account(
                            &user_id,
                            "late@example.test",
                            "late@example.test",
                            "hash",
                        )
                        .await
                        .unwrap();
                    assert!(written, "the account was not a bare guest account");
                    let evicted: Result<()> = Ok(());
                    evicted
                })
                .await;
            assert_eq!(outcome.unwrap(), GuestTeardownOutcome::Upgraded);

            let user = db
                .fetch_user(id)
                .await
                .expect("the user row of an account with a password was deleted");
            assert!(!user.is_guest(), "the user is an ordinary account now");
            assert_eq!(user.guest_purge, None, "the claim is gone with the guest");
            assert!(user.upgraded_at.is_some());

            let account = db
                .fetch_account(id)
                .await
                .expect("an account with a password was deleted");
            assert!(!account.password_absent && !account.email_absent);
            assert_eq!(account.password, "hash");
            assert_eq!(account.email, "late@example.test");

            assert!(
                !db.delete_guest_user(id, stamp).await.unwrap(),
                "the claim's delete removed an upgraded user"
            );
            assert!(db.fetch_user(id).await.is_ok());

            // What the removal had taken by then stays taken, and the
            // server's moderators were told
            assert!(missing(db.fetch_member(&scene.server.id, id).await));
            for message in &guest.messages {
                assert!(missing(db.fetch_message(message).await), "{message}");
            }
            assert_eq!(removals(&db, &scene.server.id, id).await.len(), 1);

            // It is an ordinary account from here on
            assert_eq!(
                teardown_guest_with(
                    &db,
                    id,
                    GuestScope::Own,
                    GuestRemovalCause::Expired,
                    None,
                    no_calls,
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::NotAGuest
            );
            assert!(db.fetch_user(id).await.is_ok());

            // An address and no password appear instead: nothing a guest
            // flow writes, so neither row is deleted on it
            let odd = visitor(&db, &scene).await;
            let stopped = teardown_guest_with(
                &db,
                &odd.user.id,
                GuestScope::Own,
                GuestRemovalCause::Left,
                None,
                move |user_id: String| async move {
                    let written = store
                        .set_account_email_if_absent(
                            &user_id,
                            "odd-late@example.test",
                            "odd-late@example.test",
                        )
                        .await
                        .unwrap();
                    assert!(written, "the account already had an address");
                    let evicted: Result<()> = Ok(());
                    evicted
                },
            )
            .await;
            assert!(stopped.is_err(), "{stopped:?}");

            let row = db
                .fetch_user(&odd.user.id)
                .await
                .expect("the user row was deleted");
            assert!(
                row.is_guest() && row.guest_purge.is_some(),
                "the row and its claim stay for the next run"
            );
            let account = db
                .fetch_account(&odd.user.id)
                .await
                .expect("an account row that is not a guest's was deleted");
            assert!(!account.email_absent && account.password_absent);
        });
    }

    /// The upgrade's last step, run from under the claim, stopped after its
    /// user write: the user is a full account and its session still carries
    /// the guest mark.
    ///
    /// Fails if: running the step again fails or leaves the mark on, or a
    /// run that still holds the claimed copy touches the account.
    #[tokio::test]
    async fn an_upgrade_stopped_after_its_user_write_is_finished_when_run_again() {
        database_test!(|db| async move {
            let scene = scene(&db, "TDH").await;
            let evictions = Evictions::default();
            let guest = visitor(&db, &scene).await;
            let id = &guest.user.id;

            assert!(db
                .upgrade_guest_account(id, "held@example.test", "held@example.test", "hash")
                .await
                .unwrap());
            let claimed = db
                .claim_guest_purge(id, None, Timestamp::now_utc(), "expired", None)
                .await
                .unwrap()
                .expect("a live guest is claimable");
            let stamp = claimed.guest_purge.as_ref().unwrap().claimed_at;

            // The user write alone
            assert!(db
                .finish_guest_upgrade_claimed(id, stamp, Timestamp::now_utc())
                .await
                .unwrap());
            let sessions = db.fetch_sessions(id).await.unwrap();
            assert!(
                sessions.len() == 1 && sessions[0].guest,
                "the control: the user write alone leaves the session marked"
            );

            // A run that still holds the claimed copy: not its row any more
            assert_eq!(
                resume_guest_teardown_with(&db, claimed, evictions.recorder())
                    .await
                    .unwrap(),
                GuestTeardownOutcome::Busy
            );
            assert_intact(&db, &scene, &guest, "after the user write").await;
            assert!(evictions.seen().is_empty(), "nobody was evicted");

            assert_eq!(
                finish_upgrade(&db, id, stamp).await.unwrap(),
                GuestTeardownOutcome::Upgraded
            );
            let sessions = db.fetch_sessions(id).await.unwrap();
            assert!(
                sessions.len() == 1 && !sessions[0].guest,
                "the session kept its guest mark"
            );
            let user = db.fetch_user(id).await.unwrap();
            assert!(!user.is_guest() && user.upgraded_at.is_some());
            assert_intact(&db, &scene, &guest, "finished").await;
            assert!(removals(&db, &scene.server.id, id).await.is_empty());
        });
    }

    /// The causes a server brings need the server named; the guest's own do
    /// not
    #[test]
    fn a_servers_causes_need_the_server() {
        for (cause, needs_server) in [
            (GuestRemovalCause::Left, false),
            (GuestRemovalCause::Kicked, true),
            (GuestRemovalCause::Banned, true),
            (GuestRemovalCause::Expired, false),
            (GuestRemovalCause::GuestsTurnedOff, true),
            (GuestRemovalCause::ServerDeleted, true),
        ] {
            assert_eq!(cause.needs_server(), needs_server, "{cause:?}");
        }

        assert_eq!(GuestScope::Server("server").server(), Some("server"));
        assert_eq!(GuestScope::Own.server(), None);
    }

    /// A removal a server asks for takes a guest of that server only. For a
    /// guest of another server, unclaimed or under a stale claim, whatever
    /// the cause, the answer is `NotAGuest` and nothing is written: no
    /// claim, no ended time, no audit entry in either server, and nobody is
    /// evicted. The guest's own server still removes it, and so does the
    /// guest itself.
    ///
    /// Fails if: the claim is made by the user id alone, which let a
    /// moderator of any server delete any guest by banning its id.
    #[tokio::test]
    async fn a_server_removes_only_its_own_guests() {
        database_test!(|db| async move {
            let home = scene(&db, "TSH").await;
            let other = scene(&db, "TSO").await;
            let evictions = Evictions::default();
            let elsewhere = GuestScope::Server(&other.server.id);

            let unclaimed = visitor(&db, &home).await;
            // Under a claim old enough to be taken over
            let stale = visitor(&db, &home).await;
            db.claim_guest_purge(&stale.user.id, None, before_the_lease(), "left", None)
                .await
                .unwrap()
                .expect("a live guest is claimable");

            for guest in [&unclaimed, &stale] {
                let id = &guest.user.id;
                let row = db.fetch_user(id).await.unwrap();

                for cause in [
                    GuestRemovalCause::Kicked,
                    GuestRemovalCause::Banned,
                    GuestRemovalCause::GuestsTurnedOff,
                    GuestRemovalCause::ServerDeleted,
                    GuestRemovalCause::Left,
                    GuestRemovalCause::Expired,
                ] {
                    let case = cause.as_str();

                    // Another server, no id at all, and an id that is no
                    // server
                    for scope in [
                        elsewhere,
                        GuestScope::Server(""),
                        GuestScope::Server(MODERATOR),
                    ] {
                        assert_eq!(
                            teardown_guest_with(
                                &db,
                                id,
                                scope,
                                cause,
                                Some(MODERATOR),
                                evictions.recorder(),
                            )
                            .await
                            .unwrap(),
                            GuestTeardownOutcome::NotAGuest,
                            "{case}: {scope:?}"
                        );
                        finish_guest_removal_with(
                            &db,
                            id,
                            scope,
                            cause,
                            Some(MODERATOR),
                            evictions.recorder(),
                        )
                        .await;
                    }

                    assert_intact(&db, &home, guest, case).await;
                    assert_eq!(db.fetch_user(id).await.unwrap(), row, "{case}");
                    for server in [&home.server, &other.server] {
                        assert!(removals(&db, &server.id, id).await.is_empty(), "{case}");
                    }
                }
            }
            assert!(evictions.seen().is_empty(), "nobody was evicted");
            assert_member_untouched(&db, &home, "another server asked").await;

            // Its own server removes it, in the moderator's name
            assert_eq!(
                teardown_guest_with(
                    &db,
                    &unclaimed.user.id,
                    GuestScope::Server(&home.server.id),
                    GuestRemovalCause::Banned,
                    Some(MODERATOR),
                    evictions.recorder(),
                )
                .await
                .unwrap(),
                GuestTeardownOutcome::Done(GuestTeardownReport {
                    messages_deleted: 3,
                    reactions_removed: 2,
                })
            );
            assert_gone(&db, &home, &unclaimed, "its own server").await;
            let entries = removals(&db, &home.server.id, &unclaimed.user.id).await;
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].actor.as_deref(), Some(MODERATOR));
            assert_eq!(change(&entries[0], "cause"), Some(&text("banned")));

            // The guest itself: its logout takes the stale claim over
            let outcome = teardown_guest_with(
                &db,
                &stale.user.id,
                GuestScope::Own,
                GuestRemovalCause::Left,
                None,
                evictions.recorder(),
            )
            .await
            .unwrap();
            assert!(matches!(outcome, GuestTeardownOutcome::Done(_)), "{outcome:?}");
            assert_gone(&db, &home, &stale, "the guest itself").await;

            assert_eq!(evictions.seen(), vec![unclaimed.user.id.clone(), stale.user.id.clone()]);
            for guest in [&unclaimed, &stale] {
                assert!(removals(&db, &other.server.id, &guest.user.id)
                    .await
                    .is_empty());
            }
            assert_member_untouched(&db, &home, "after the removals").await;
            assert_member_untouched(&db, &other, "the server that asked first").await;
        });
    }

    /// A cause only a server brings, with no server named, is a mistake of
    /// the caller: it is refused before anything is claimed, and the route
    /// helper only reports it. The guest's own causes need no server.
    ///
    /// Fails if: such a call claims the guest by its id alone.
    #[tokio::test]
    async fn a_servers_cause_with_no_server_named_removes_nothing() {
        database_test!(|db| async move {
            let scene = scene(&db, "TSN").await;
            let evictions = Evictions::default();
            let guest = visitor(&db, &scene).await;
            let id = &guest.user.id;
            let row = db.fetch_user(id).await.unwrap();

            for cause in [
                GuestRemovalCause::Kicked,
                GuestRemovalCause::Banned,
                GuestRemovalCause::GuestsTurnedOff,
                GuestRemovalCause::ServerDeleted,
            ] {
                let case = cause.as_str();
                let refused = teardown_guest_with(
                    &db,
                    id,
                    GuestScope::Own,
                    cause,
                    Some(MODERATOR),
                    evictions.recorder(),
                )
                .await;
                assert!(
                    matches!(
                        &refused,
                        Err(error) if matches!(error.error_type, ErrorType::InternalError)
                    ),
                    "{case}: {refused:?}"
                );
                finish_guest_removal_with(
                    &db,
                    id,
                    GuestScope::Own,
                    cause,
                    Some(MODERATOR),
                    evictions.recorder(),
                )
                .await;

                assert_intact(&db, &scene, &guest, case).await;
                assert_eq!(db.fetch_user(id).await.unwrap(), row, "{case}");
                assert!(removals(&db, &scene.server.id, id).await.is_empty(), "{case}");
            }
            assert!(evictions.seen().is_empty(), "nobody was evicted");

            // Logging out and running out of time name no server
            for cause in [GuestRemovalCause::Left, GuestRemovalCause::Expired] {
                let case = cause.as_str();
                let own = visitor(&db, &scene).await;
                let outcome = teardown_guest_with(
                    &db,
                    &own.user.id,
                    GuestScope::Own,
                    cause,
                    None,
                    no_calls,
                )
                .await
                .unwrap();
                assert!(matches!(outcome, GuestTeardownOutcome::Done(_)), "{case}: {outcome:?}");
                assert_gone(&db, &scene, &own, case).await;
            }
            assert_intact(&db, &scene, &guest, "after the others").await;
        });
    }
}
