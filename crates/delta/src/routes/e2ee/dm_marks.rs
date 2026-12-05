use revolt_config::E2EEFeatures;
use revolt_database::{
    util::e2ee_only::{self, SIDE_DM, SIDE_RECIPIENT, SIDE_SENDER},
    Channel, Database, E2EEIdentity, Session, User, ValidatedTicket,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::{serde::json::Json, State};
use rocket_empty::EmptyResponse;

/// The mark routes answer only while `[features.e2ee] dm_mark` is on,
/// whatever `features.e2ee_enabled` says
fn require_dm_mark(cfg: &E2EEFeatures) -> Result<()> {
    if !cfg.dm_mark {
        return Err(create_error!(FeatureDisabled {
            feature: "e2ee_dm_mark".to_string()
        }));
    }

    Ok(())
}

/// # Fetch Encrypted Direct Message Marks
///
/// The direct messages the current user is in that carry the encrypted
/// mark. Any session may ask, one with no device included. Answers
/// `FeatureDisabled` (`e2ee_dm_mark`) while the mark is switched off on this
/// node, so an app can ask here before it asks for an MFA ticket to clear a
/// mark. Works while E2EE is switched off node-wide, so the way out stays
/// open. Bots are refused.
///
/// The mark is an input to the server's plain-write check only. An app
/// never takes its own encrypted state for a conversation from this list,
/// and a direct message missing from it never means plain text is allowed
/// there.
#[openapi(tag = "E2EE")]
#[get("/dm_marks")]
pub async fn fetch_dm_marks(
    db: &State<Database>,
    user: User,
) -> Result<Json<v0::ResponseE2EEDmMarks>> {
    require_dm_mark(&revolt_config::config().await.features.e2ee)?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let channels = db.fetch_e2ee_dm_marks_for_user(&user.id).await?;
    Ok(Json(v0::ResponseE2EEDmMarks { channels }))
}

/// # Clear Encrypted Direct Message Mark
///
/// Take the encrypted mark off a direct message the current user is in, so
/// plain messages can be written there again. Answers 204 whether or not the
/// direct message had a mark. Warning the person first is the app's job.
///
/// Needs a validated MFA ticket, which the guard consumes before the route
/// runs, so check the node (`GET /e2ee/dm_marks` answers `FeatureDisabled`
/// the same way, without a ticket) and the session before asking for one.
/// Works while E2EE is switched off node-wide, so the way out stays open.
///
/// - A channel that is not a direct message of the current user (a missing
///   one included) is `NotFound`.
/// - Refused while either account is Encrypted-only and that setting is
///   enforced on this node: `EncryptionRequired` with side `sender` (the
///   current user) or `recipient` (the other account).
/// - Allowed from a session bound to one of the current user's published
///   devices, or from any session once the account has no device left (read
///   from the device list, not from the stored account flag, which this
///   route brings up to date).
/// - Otherwise `EncryptionRequired` with side `dm`: clear it from the app,
///   or, with no device left on the account, from any session here.
///
/// The mark is an input to the server's plain-write check only: clearing it
/// changes what the server accepts, not an app's own encrypted state for
/// the conversation, which never comes from the mark list. A missing mark
/// never means plain text is allowed.
///
/// Bots are refused.
#[openapi(tag = "E2EE")]
#[delete("/dm_marks/<channel_id>")]
pub async fn clear_dm_mark(
    db: &State<Database>,
    user: User,
    session: Session,
    ticket: ValidatedTicket,
    channel_id: String,
) -> Result<EmptyResponse> {
    let cfg = revolt_config::config().await.features.e2ee;
    require_dm_mark(&cfg)?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    // The guard already binds the ticket to the session's account
    if ticket.account_id != user.id {
        return Err(create_error!(InvalidToken));
    }

    // Only a direct message the caller is in; anything else reads as
    // missing, so the answer tells nothing about other channels
    let channel = match db.fetch_channel(&channel_id).await {
        Ok(channel) => channel,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(create_error!(NotFound))
        }
        Err(error) => return Err(error),
    };
    let peer_id = match &channel {
        Channel::DirectMessage { recipients, .. } if recipients.contains(&user.id) => {
            recipients.iter().find(|id| *id != &user.id).cloned()
        }
        _ => return Err(create_error!(NotFound)),
    };

    if e2ee_only::enforced(&cfg) {
        if user.e2ee_only {
            return Err(e2ee_only::refused(SIDE_SENDER));
        }

        if let Some(peer_id) = &peer_id {
            if peer_is_encrypted_only(db, peer_id).await? {
                return Err(e2ee_only::refused(SIDE_RECIPIENT));
            }
        }
    }

    if !e2ee_only::session_is_device_bound(db, &user.id, Some(&session)).await? {
        // Not a device's session: allowed only when the account has no
        // device at all, read live (the stored flag can be stale)
        if !db.fetch_e2ee_identities(&user.id).await?.is_empty() {
            return Err(e2ee_only::refused(SIDE_DM));
        }

        // Bring a stale stored flag down before clearing. Best effort: a
        // failed write never refuses the clear
        if let Err(error) = E2EEIdentity::sync_has_devices(db, &user.id).await {
            revolt_config::capture_error(&error);
        }
    }

    db.clear_e2ee_dm_mark(channel.id()).await?;

    Ok(EmptyResponse)
}

/// Whether the other account of the direct message is Encrypted-only. An
/// account that no longer exists is not; any other read error is returned
async fn peer_is_encrypted_only(db: &Database, peer_id: &str) -> Result<bool> {
    match db.fetch_user(peer_id).await {
        Ok(peer) => Ok(peer.e2ee_only),
        Err(Error {
            error_type: ErrorType::NotFound,
            ..
        }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Route tests for the mark routes and for the device flag a first
/// publication sets. A case that changes a config switch is its own
/// `#[test]`: `overwrite_config` runs once per process (nextest). Every case
/// sets the switches it depends on, so none relies on the test config.
#[cfg(test)]
mod tests {
    use std::future::Future;

    use iso8601_timestamp::Timestamp;
    use revolt_database::{util::e2ee_only, Bot, Channel, E2EEDmMark, PartialUser, Session, User};
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};
    use serde_json::{json, Value};

    use super::super::tests::{mfa_ticket, publish_device};
    use crate::util::test::{rt, TestHarness};

    /// Run `case` with E2EE on and `[features.e2ee] dm_mark` and
    /// `only_enforced` as given
    fn with_switches(dm_mark: bool, only_enforced: bool, case: impl Future<Output = ()>) {
        with_e2ee_and_switches(true, dm_mark, only_enforced, case)
    }

    /// [`with_switches`] with the node-wide `features.e2ee_enabled` as given
    fn with_e2ee_and_switches(
        e2ee_enabled: bool,
        dm_mark: bool,
        only_enforced: bool,
        case: impl Future<Output = ()>,
    ) {
        rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = e2ee_enabled;
                settings.features.e2ee.dm_mark = dm_mark;
                settings.features.e2ee.only_enforced = only_enforced;
            })
            .await;
            Box::pin(case).await
        })
    }

    /// A direct message between `first` and `second`, stored as such; its id
    async fn new_dm(harness: &TestHarness, first: &User, second: &User) -> String {
        let id = ulid::Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: id.clone(),
                active: true,
                recipients: vec![first.id.clone(), second.id.clone()],
                last_message_id: None,
            })
            .await
            .expect("the direct message");
        id
    }

    /// Mark `channel_id` (the direct message of `recipients`) directly
    async fn set_mark(
        harness: &TestHarness,
        channel_id: &str,
        recipients: [&User; 2],
    ) -> E2EEDmMark {
        let mark = E2EEDmMark {
            id: channel_id.to_string(),
            recipients: recipients.iter().map(|user| user.id.clone()).collect(),
            marked_at: Timestamp::from_unix_timestamp_ms(
                Timestamp::now_utc().to_unix_timestamp_ms(),
            ),
        };
        assert!(
            harness.db.set_e2ee_dm_mark(&mark).await.expect("the mark"),
            "a fresh mark"
        );
        mark
    }

    async fn stored_mark(harness: &TestHarness, channel_id: &str) -> Option<E2EEDmMark> {
        harness
            .db
            .fetch_e2ee_dm_mark(channel_id)
            .await
            .expect("the mark read")
    }

    async fn stored_has_devices(harness: &TestHarness, user_id: &str) -> bool {
        harness
            .db
            .fetch_user(user_id)
            .await
            .expect("`User`")
            .has_devices
    }

    async fn set_user(harness: &TestHarness, user_id: &str, partial: PartialUser) {
        harness
            .db
            .update_user(user_id, &partial, vec![])
            .await
            .expect("the account update");
    }

    /// Status and JSON body (`Null` when there is none)
    async fn read_answer(
        response: rocket::local::asynchronous::LocalResponse<'_>,
    ) -> (Status, Value) {
        let status = response.status();
        let body = response
            .into_string()
            .await
            .and_then(|body| serde_json::from_str(&body).ok())
            .unwrap_or(Value::Null);
        (status, body)
    }

    /// `GET /e2ee/dm_marks` as `session`
    async fn list(harness: &TestHarness, session: &Session) -> (Status, Value) {
        read_answer(
            harness
                .client
                .get("/e2ee/dm_marks")
                .header(Header::new("x-session-token", session.token.clone()))
                .dispatch()
                .await,
        )
        .await
    }

    /// `DELETE /e2ee/dm_marks/<channel_id>` as `session`, with `ticket`
    async fn clear_with(
        harness: &TestHarness,
        session: &Session,
        ticket: String,
        channel_id: &str,
    ) -> (Status, Value) {
        read_answer(
            harness
                .client
                .delete(format!("/e2ee/dm_marks/{channel_id}"))
                .header(Header::new("x-session-token", session.token.clone()))
                .header(Header::new("X-MFA-Ticket", ticket))
                .dispatch()
                .await,
        )
        .await
    }

    /// [`clear_with`] with a fresh validated ticket of the session's account
    async fn clear(harness: &TestHarness, session: &Session, channel_id: &str) -> (Status, Value) {
        let ticket = mfa_ticket(harness, &session.user_id).await;
        clear_with(harness, session, ticket, channel_id).await
    }

    #[track_caller]
    fn assert_refused(answer: &(Status, Value), status: Status, error: &str, case: &str) {
        assert_eq!(answer.0, status, "{}: {}", case, answer.1);
        assert_eq!(answer.1["type"], error, "{}: {}", case, answer.1);
    }

    #[track_caller]
    fn assert_side(answer: &(Status, Value), side: &str, case: &str) {
        assert_refused(answer, Status::Forbidden, "EncryptionRequired", case);
        assert_eq!(answer.1["side"], side, "{}: {}", case, answer.1);
    }

    #[test]
    fn the_list_holds_only_the_callers_marked_dms() {
        with_switches(
            true,
            true,
            the_list_holds_only_the_callers_marked_dms_case(),
        )
    }

    /// Each caller sees the marked direct messages it is in and no other,
    /// from a session with no device; an unmarked direct message is not
    /// listed.
    ///
    /// Control: a list that ignores the caller (every stored mark) fails A
    /// and C; one that drops the mark filter (every DM of the caller) lists
    /// A-C for A.
    async fn the_list_holds_only_the_callers_marked_dms_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_user().await;
        let bob = harness.new_user().await;
        let carol = harness.new_user().await;

        let a_b = new_dm(&harness, &alice.2, &bob.2).await;
        let b_c = new_dm(&harness, &bob.2, &carol.2).await;
        new_dm(&harness, &alice.2, &carol.2).await;
        set_mark(&harness, &a_b, [&alice.2, &bob.2]).await;
        set_mark(&harness, &b_c, [&bob.2, &carol.2]).await;

        let mut both = vec![a_b.clone(), b_c.clone()];
        both.sort();
        for (session, expected, case) in [
            (&alice.1, vec![a_b.clone()], "alice"),
            (&bob.1, both, "bob"),
            (&carol.1, vec![b_c.clone()], "carol"),
        ] {
            let answer = list(&harness, session).await;
            assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
            assert_eq!(answer.1, json!({ "channels": expected }), "{}", case);
        }

        let (_, nobody_session, _) = harness.new_user().await;
        let answer = list(&harness, &nobody_session).await;
        assert_eq!(answer.1, json!({ "channels": [] }), "in no marked DM");
    }

    #[test]
    fn the_list_refuses_bots() {
        with_switches(true, true, the_list_refuses_bots_case())
    }

    /// A bot gets `IsBot`, not a list.
    ///
    /// Control: dropping the bot check answers 200.
    async fn the_list_refuses_bots_case() {
        let harness = TestHarness::new().await;
        let owner = harness.new_user().await;
        let bot = Bot::create(&harness.db, TestHarness::rand_string(), &owner.2, None)
            .await
            .expect("`Bot`")
            .0;

        let answer = read_answer(
            harness
                .client
                .get("/e2ee/dm_marks")
                .header(Header::new("x-bot-token", bot.token.clone()))
                .dispatch()
                .await,
        )
        .await;
        assert_refused(&answer, Status::BadRequest, "IsBot", "bot");
    }

    #[test]
    fn mark_routes_are_disabled_while_the_switch_is_off() {
        with_switches(
            false,
            true,
            mark_routes_are_disabled_while_the_switch_is_off_case(),
        )
    }

    /// With `dm_mark` off, both routes answer `FeatureDisabled`
    /// (`e2ee_dm_mark`), from a device's own session too, and a stored mark
    /// stays. Run with E2EE on and with it off node-wide: the answer names
    /// the mark switch either way.
    ///
    /// Controls: dropping `require_dm_mark` from either route answers 200 or
    /// 204 (and the clear removes the mark); putting `require_e2ee_enabled`
    /// back in either route answers `FeatureDisabled` (`e2ee`) in the E2EE
    /// off run.
    async fn mark_routes_are_disabled_while_the_switch_is_off_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_user().await;
        let a_b = new_dm(&harness, &alice.user, &bob.2).await;
        let stored = set_mark(&harness, &a_b, [&alice.user, &bob.2]).await;

        let answer = list(&harness, &alice.session).await;
        assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "list");
        assert_eq!(answer.1["feature"], "e2ee_dm_mark", "{}", answer.1);

        let answer = clear(&harness, &alice.session, &a_b).await;
        assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "clear");
        assert_eq!(answer.1["feature"], "e2ee_dm_mark", "{}", answer.1);
        assert_eq!(stored_mark(&harness, &a_b).await, Some(stored));
    }

    #[test]
    fn mark_routes_are_disabled_while_both_switches_are_off() {
        with_e2ee_and_switches(
            false,
            false,
            true,
            mark_routes_are_disabled_while_the_switch_is_off_case(),
        )
    }

    #[test]
    fn the_way_out_stays_open_while_e2ee_is_off() {
        with_e2ee_and_switches(
            false,
            true,
            true,
            the_way_out_stays_open_while_e2ee_is_off_case(),
        )
    }

    /// With E2EE switched off node-wide and `dm_mark` on, the plain-write
    /// check still refuses an account with no device in a marked direct
    /// message (side `dm`: the other account holds a device). Both routes
    /// the refusal points to still answer: the list holds the direct
    /// message, the clear from the account's plain session is 204 and takes
    /// the mark off, and the plain write is allowed after it.
    ///
    /// Control: putting `require_e2ee_enabled` back in either route answers
    /// `FeatureDisabled` (`e2ee`) there, and the mark stays.
    async fn the_way_out_stays_open_while_e2ee_is_off_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_user().await;
        let bob = harness.new_encrypted_user(false).await;
        let a_b = new_dm(&harness, &alice.2, &bob.user).await;
        set_mark(&harness, &a_b, [&alice.2, &bob.user]).await;

        let cfg = revolt_config::config().await.features.e2ee;
        let channel = harness.db.fetch_channel(&a_b).await.expect("`Channel`");
        let before = e2ee_only::plain_write_allowed(
            &harness.db,
            &cfg,
            &alice.2,
            &channel,
            None,
            Some(&alice.1),
        )
        .await;
        let error = before.expect_err("a marked DM refuses a plain write");
        assert!(
            matches!(&error.error_type, ErrorType::EncryptionRequired { side } if side == "dm"),
            "{error:?}"
        );

        let answer = list(&harness, &alice.1).await;
        assert_eq!(answer.0, Status::Ok, "list: {}", answer.1);
        assert_eq!(answer.1, json!({ "channels": [a_b.clone()] }), "list");

        let answer = clear(&harness, &alice.1, &a_b).await;
        assert_eq!(answer.0, Status::NoContent, "clear: {}", answer.1);
        assert_eq!(stored_mark(&harness, &a_b).await, None);

        e2ee_only::plain_write_allowed(&harness.db, &cfg, &alice.2, &channel, None, Some(&alice.1))
            .await
            .expect("the plain write after the clear");

        let answer = list(&harness, &alice.1).await;
        assert_eq!(answer.1, json!({ "channels": [] }), "list after the clear");
    }

    #[test]
    fn a_device_session_clears_the_mark() {
        with_switches(true, true, a_device_session_clears_the_mark_case())
    }

    /// From the session a device is bound to: 204, the mark is gone, and a
    /// second clear of the now unmarked DM is 204 as well. Another DM's mark
    /// stays.
    ///
    /// Control: dropping the `clear_e2ee_dm_mark` call keeps the mark.
    async fn a_device_session_clears_the_mark_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_user().await;
        let carol = harness.new_user().await;
        let a_b = new_dm(&harness, &alice.user, &bob.2).await;
        let b_c = new_dm(&harness, &bob.2, &carol.2).await;
        set_mark(&harness, &a_b, [&alice.user, &bob.2]).await;
        let other = set_mark(&harness, &b_c, [&bob.2, &carol.2]).await;

        let answer = clear(&harness, &alice.session, &a_b).await;
        assert_eq!(answer.0, Status::NoContent, "{}", answer.1);
        assert_eq!(stored_mark(&harness, &a_b).await, None);

        let answer = clear(&harness, &alice.session, &a_b).await;
        assert_eq!(answer.0, Status::NoContent, "no mark: {}", answer.1);
        assert_eq!(stored_mark(&harness, &b_c).await, Some(other));
    }

    #[test]
    fn an_account_with_no_device_clears_and_heals_its_flag() {
        with_switches(
            true,
            true,
            an_account_with_no_device_clears_and_heals_its_flag_case(),
        )
    }

    /// An account with no device left clears from any session, even with a
    /// stale stored `has_devices = true`, which the clear brings down to
    /// false.
    ///
    /// Controls: deciding from the stored flag (refuse while it says true)
    /// answers `dm`; dropping the `sync_has_devices` call leaves it true.
    async fn an_account_with_no_device_clears_and_heals_its_flag_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_user().await;
        let bob = harness.new_user().await;
        let a_b = new_dm(&harness, &alice.2, &bob.2).await;
        set_mark(&harness, &a_b, [&alice.2, &bob.2]).await;

        set_user(
            &harness,
            &alice.2.id,
            PartialUser {
                has_devices: Some(true),
                ..Default::default()
            },
        )
        .await;
        assert!(stored_has_devices(&harness, &alice.2.id).await, "stale");

        let answer = clear(&harness, &alice.1, &a_b).await;
        assert_eq!(answer.0, Status::NoContent, "{}", answer.1);
        assert_eq!(stored_mark(&harness, &a_b).await, None);
        assert!(
            !stored_has_devices(&harness, &alice.2.id).await,
            "the stale flag was not brought down"
        );
    }

    #[test]
    fn an_unbound_session_of_a_device_holder_is_refused() {
        with_switches(
            true,
            true,
            an_unbound_session_of_a_device_holder_is_refused_case(),
        )
    }

    /// An account that holds a device cannot clear from a session no device
    /// is bound to: `EncryptionRequired` side `dm`, and the mark stays. The
    /// fixture leaves the stored flag false, so only the live device read
    /// can refuse it.
    ///
    /// Controls: deciding from the stored flag, or dropping the live read,
    /// answers 204.
    async fn an_unbound_session_of_a_device_holder_is_refused_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        assert!(!alice.user.has_devices, "the fixture stores no flag");
        let browser = alice
            .account
            .create_session(&harness.db, String::new())
            .await
            .expect("a second `Session`");
        let bob = harness.new_user().await;
        let a_b = new_dm(&harness, &alice.user, &bob.2).await;
        let stored = set_mark(&harness, &a_b, [&alice.user, &bob.2]).await;

        let answer = clear(&harness, &browser, &a_b).await;
        assert_side(&answer, "dm", "an unbound session");
        assert_eq!(stored_mark(&harness, &a_b).await, Some(stored));
    }

    #[test]
    fn an_encrypted_only_member_keeps_the_mark() {
        with_switches(true, true, an_encrypted_only_member_keeps_the_mark_case())
    }

    /// While Encrypted-only is enforced, the clear is refused from the
    /// device's own session: side `sender` when the caller is
    /// Encrypted-only, `recipient` when the other account is. The mark stays.
    ///
    /// Control: dropping either check answers 204.
    async fn an_encrypted_only_member_keeps_the_mark_case() {
        let harness = TestHarness::new().await;

        let flagged = harness.new_encrypted_user(true).await;
        let bob = harness.new_user().await;
        let f_b = new_dm(&harness, &flagged.user, &bob.2).await;
        let stored = set_mark(&harness, &f_b, [&flagged.user, &bob.2]).await;
        let answer = clear(&harness, &flagged.session, &f_b).await;
        assert_side(&answer, "sender", "the caller");
        assert_eq!(stored_mark(&harness, &f_b).await, Some(stored));

        let alice = harness.new_encrypted_user(false).await;
        let peer = harness.new_encrypted_user(true).await;
        let a_p = new_dm(&harness, &alice.user, &peer.user).await;
        let stored = set_mark(&harness, &a_p, [&alice.user, &peer.user]).await;
        let answer = clear(&harness, &alice.session, &a_p).await;
        assert_side(&answer, "recipient", "the other account");
        assert_eq!(stored_mark(&harness, &a_p).await, Some(stored));
    }

    #[test]
    fn an_encrypted_only_member_does_not_refuse_while_not_enforced() {
        with_switches(
            true,
            false,
            an_encrypted_only_member_does_not_refuse_while_not_enforced_case(),
        )
    }

    /// With `only_enforced` off, an Encrypted-only member refuses nothing
    /// here: the device's own session clears.
    ///
    /// Control: checking `e2ee_only` without `e2ee_only::enforced` answers
    /// `sender`.
    async fn an_encrypted_only_member_does_not_refuse_while_not_enforced_case() {
        let harness = TestHarness::new().await;
        let flagged = harness.new_encrypted_user(true).await;
        let bob = harness.new_user().await;
        let f_b = new_dm(&harness, &flagged.user, &bob.2).await;
        set_mark(&harness, &f_b, [&flagged.user, &bob.2]).await;

        let answer = clear(&harness, &flagged.session, &f_b).await;
        assert_eq!(answer.0, Status::NoContent, "{}", answer.1);
        assert_eq!(stored_mark(&harness, &f_b).await, None);
    }

    #[test]
    fn a_channel_that_is_not_the_callers_dm_is_not_found() {
        with_switches(
            true,
            true,
            a_channel_that_is_not_the_callers_dm_is_not_found_case(),
        )
    }

    /// Another pair's marked direct message, a channel that does not exist
    /// and a group the caller is in all answer `NotFound`, from a device's
    /// own session; the other pair's mark stays.
    ///
    /// Controls: dropping the membership check clears B-C; accepting any
    /// channel kind answers 204 for the group.
    async fn a_channel_that_is_not_the_callers_dm_is_not_found_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_user().await;
        let carol = harness.new_user().await;
        let b_c = new_dm(&harness, &bob.2, &carol.2).await;
        let stored = set_mark(&harness, &b_c, [&bob.2, &carol.2]).await;

        let group = Channel::create_group(
            &harness.db,
            revolt_models::v0::DataCreateGroup {
                name: "g".to_string(),
                description: None,
                icon: None,
                users: std::iter::once(bob.2.id.clone()).collect(),
                nsfw: None,
                spoiler: None,
            },
            alice.user.id.clone(),
        )
        .await
        .expect("the group")
        .id()
        .to_string();

        for (channel_id, case) in [
            (b_c.clone(), "another pair's DM"),
            (ulid::Ulid::new().to_string(), "missing"),
            (group, "a group"),
        ] {
            let answer = clear(&harness, &alice.session, &channel_id).await;
            assert_refused(&answer, Status::NotFound, "NotFound", case);
        }
        assert_eq!(stored_mark(&harness, &b_c).await, Some(stored));
    }

    #[test]
    fn another_accounts_ticket_is_refused() {
        with_switches(true, true, another_accounts_ticket_is_refused_case())
    }

    /// A ticket of another account is refused (403, `InvalidToken` from the
    /// ticket guard, which answers before the route runs) and survives; the
    /// mark stays. The route's own account check sits behind the guard and
    /// is not reachable from here.
    ///
    /// Control: dropping the `ticket` guard answers 204.
    async fn another_accounts_ticket_is_refused_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_encrypted_user(false).await;
        let bob = harness.new_encrypted_user(false).await;
        let a_b = new_dm(&harness, &alice.user, &bob.user).await;
        let stored = set_mark(&harness, &a_b, [&alice.user, &bob.user]).await;

        let foreign = mfa_ticket(&harness, &bob.account.id).await;
        let answer = clear_with(&harness, &alice.session, foreign.clone(), &a_b).await;
        assert_eq!(answer.0, Status::Forbidden, "{}", answer.1);
        assert!(
            harness.db.fetch_ticket_by_token(&foreign).await.is_ok(),
            "the foreign ticket was consumed"
        );
        assert_eq!(stored_mark(&harness, &a_b).await, Some(stored));

        // No ticket at all
        let answer = read_answer(
            harness
                .client
                .delete(format!("/e2ee/dm_marks/{a_b}"))
                .header(Header::new("x-session-token", alice.session.token.clone()))
                .dispatch()
                .await,
        )
        .await;
        assert_eq!(answer.0, Status::Unauthorized, "no ticket: {}", answer.1);
        assert!(stored_mark(&harness, &a_b).await.is_some());
    }

    #[test]
    fn the_clear_refuses_bots() {
        with_switches(true, true, the_clear_refuses_bots_case())
    }

    /// A bot cannot clear: with its own token (no session for a ticket to
    /// bind to), or with its token next to its owner's session and ticket
    /// (the ticket guard refuses a bot token and keeps the ticket). The
    /// refusal comes from the ticket guard, so it is not the route's
    /// `IsBot`. The mark of the owner's DM stays.
    ///
    /// Control: a ticket guard that ignored the bot token would let the
    /// second request reach the route (`IsBot`, ticket consumed).
    async fn the_clear_refuses_bots_case() {
        let harness = TestHarness::new().await;
        let owner = harness.new_encrypted_user(false).await;
        let bob = harness.new_user().await;
        let bot = Bot::create(&harness.db, TestHarness::rand_string(), &owner.user, None)
            .await
            .expect("`Bot`")
            .0;
        let o_b = new_dm(&harness, &owner.user, &bob.2).await;
        let stored = set_mark(&harness, &o_b, [&owner.user, &bob.2]).await;

        let bot_ticket = mfa_ticket(&harness, &bot.id).await;
        let status = harness
            .client
            .delete(format!("/e2ee/dm_marks/{o_b}"))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(Header::new("X-MFA-Ticket", bot_ticket))
            .dispatch()
            .await
            .status();
        assert!(
            (400..500).contains(&status.code),
            "the bot alone: {}",
            status
        );

        let owner_ticket = mfa_ticket(&harness, &owner.account.id).await;
        let status = harness
            .client
            .delete(format!("/e2ee/dm_marks/{o_b}"))
            .header(Header::new("x-bot-token", bot.token.clone()))
            .header(Header::new("x-session-token", owner.session.token.clone()))
            .header(Header::new("X-MFA-Ticket", owner_ticket.clone()))
            .dispatch()
            .await
            .status();
        assert_eq!(
            status,
            Status::Forbidden,
            "the bot with its owner's session"
        );
        assert!(
            harness
                .db
                .fetch_ticket_by_token(&owner_ticket)
                .await
                .is_ok(),
            "the owner's ticket was consumed by a refused request"
        );
        assert_eq!(stored_mark(&harness, &o_b).await, Some(stored));
    }

    #[test]
    fn a_first_publication_sets_the_device_flag() {
        with_switches(true, true, a_first_publication_sets_the_device_flag_case())
    }

    /// `PUT /e2ee/keys` for a new device stores `has_devices = true` on the
    /// account; an account that never published keeps it false.
    ///
    /// Control: dropping the `sync_has_devices` call from `publish_keys.rs`
    /// leaves it false.
    async fn a_first_publication_sets_the_device_flag_case() {
        let harness = TestHarness::new().await;
        let alice = harness.new_user().await;
        let bob = harness.new_user().await;
        assert!(!stored_has_devices(&harness, &alice.2.id).await);

        publish_device(&harness, &alice.0.id, &alice.1.token, 1).await;
        assert!(stored_has_devices(&harness, &alice.2.id).await, "published");
        assert!(
            !stored_has_devices(&harness, &bob.2.id).await,
            "never published"
        );
    }
}
