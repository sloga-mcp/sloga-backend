// use revolt_database::util::reference::Reference;
use revolt_database::{
    util::{name_filter::contains_blocked_slur, noemail_guard},
    Database, RelationshipStatus, User, AMQP,
};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;
use validator::Validate;

/// # Send Friend Request
///
/// Send a friend request to another user.
#[openapi(tag = "Relationships")]
#[post("/friend", data = "<data>")]
pub async fn send_friend_request(
    db: &State<Database>,
    amqp: &State<AMQP>,
    mut user: User,
    data: Json<v0::DataSendFriendRequest>,
) -> Result<Json<v0::User>> {
    let mut data = data.into_inner();

    // Normalize the note BEFORE validation so an empty, whitespace-only or
    // absent note all behave identically (absent), and the length cap
    // applies to what would actually be stored. Control characters would
    // let a note break the request row layout.
    data.note = data
        .note
        .as_deref()
        .map(|note| {
            note.chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|note| !note.is_empty());

    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    // Notes are read by strangers before they ever accepted anything, so
    // they get the same slur filter as display names.
    let note = data.note.take();

    if let Some(note) = &note {
        if contains_blocked_slur(note) {
            return Err(create_error!(DisallowedName));
        }
    }

    if let Some((username, discriminator)) = data.username.split_once('#') {
        let mut target = db.fetch_user_by_username(username, discriminator).await?;

        if user.bot.is_some() || target.bot.is_some() {
            return Err(create_error!(IsBot));
        }

        // A guest has no friends, as either side
        if user.is_guest() || target.is_guest() {
            return Err(create_error!(GuestNotAllowed));
        }

        // A note is text a stranger reads. A new account without a confirmed
        // email may only attach one for someone it shares a server or group
        // with; the request itself still goes without it. Only a new request
        // (no relationship yet) stores the note: accepting an incoming one
        // drops it, and every other state is refused by `add_friend`, so
        // those are not checked. The in-memory tests come first, then the
        // age test, so an older account costs no reads
        if note.is_some()
            && matches!(user.relationship_with(&target.id), RelationshipStatus::None)
            && noemail_guard::is_guarded_new_account(
                db,
                &user,
                chrono::Utc::now().timestamp_millis(),
            )
            .await?
            && !user.has_mutual_connection(db, &target.id).await?
        {
            return Err(create_error!(EmailRequired {
                action: "friend_request_note".to_string()
            }));
        }

        user.add_friend(db, amqp, &mut target, note).await?;
        Ok(Json(target.into(db, &user).await))
    } else {
        Err(create_error!(InvalidProperty))
    }
}

#[cfg(test)]
mod tests {
    use crate::routes::onboard::complete::welcome_fixtures::assert_email_required;
    use crate::util::test::TestHarness;
    use revolt_database::{
        util::noemail_guard, Account, Relationship, RelationshipStatus, Session, User,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Status};

    #[test]
    fn note_rides_the_request_and_dies_on_accept() {
        crate::util::test::rt().block_on(note_rides_the_request_and_dies_on_accept_case())
    }

    async fn note_rides_the_request_and_dies_on_accept_case() {
        let harness = TestHarness::new().await;
        let (_, session_a, user_a) = harness.new_user().await;
        let (_, session_b, user_b) = harness.new_user().await;

        // A sends B a request with a note wrapped in whitespace and a stray
        // control character; the server must store the cleaned-up version.
        let response = TestHarness::with_session(
            session_a,
            harness
                .client
                .post("/users/friend")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "username": format!("{}#{}", user_b.username, user_b.discriminator),
                        "note": "  raid group from wednesday?\u{7}  "
                    })
                    .to_string(),
                ),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        // Persisted on B's side of the relationship — through whichever
        // driver TEST_DB selected; run under MONGODB to cover the hand-built
        // aggregation literal in set_relationship.
        let stored = harness.db.fetch_user(&user_b.id).await.expect("user b");
        let relation = stored
            .relations
            .as_ref()
            .and_then(|relations| relations.iter().find(|relation| relation.id == user_a.id))
            .expect("incoming relation");
        assert_eq!(relation.note.as_deref(), Some("raid group from wednesday?"));

        // B sees the note on A's user object.
        let response = TestHarness::with_session(
            session_b.clone(),
            harness.client.get(format!("/users/{}", user_a.id)),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);
        let seen = response.into_json::<v0::User>().await.expect("`User`");
        assert_eq!(
            seen.relationship_note.as_deref(),
            Some("raid group from wednesday?")
        );

        // Accepting rewrites the entry; the note does not outlive the
        // pending state.
        let response = TestHarness::with_session(
            session_b,
            harness.client.put(format!("/users/{}/friend", user_a.id)),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        let stored = harness.db.fetch_user(&user_b.id).await.expect("user b");
        let relation = stored
            .relations
            .as_ref()
            .and_then(|relations| relations.iter().find(|relation| relation.id == user_a.id))
            .expect("friend relation");
        assert!(relation.note.is_none());
    }

    #[test]
    fn whitespace_only_note_is_treated_as_absent() {
        crate::util::test::rt().block_on(whitespace_only_note_is_treated_as_absent_case())
    }

    async fn whitespace_only_note_is_treated_as_absent_case() {
        let harness = TestHarness::new().await;
        let (_, session_a, user_a) = harness.new_user().await;
        let (_, _, user_b) = harness.new_user().await;

        // A blank note field must not fail the request — it is simply no note.
        let response = TestHarness::with_session(
            session_a,
            harness
                .client
                .post("/users/friend")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "username": format!("{}#{}", user_b.username, user_b.discriminator),
                        "note": "   "
                    })
                    .to_string(),
                ),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        let stored = harness.db.fetch_user(&user_b.id).await.expect("user b");
        let relation = stored
            .relations
            .as_ref()
            .and_then(|relations| relations.iter().find(|relation| relation.id == user_a.id))
            .expect("incoming relation");
        assert!(relation.note.is_none());
    }

    #[test]
    fn slur_in_note_is_rejected() {
        crate::util::test::rt().block_on(slur_in_note_is_rejected_case())
    }

    async fn slur_in_note_is_rejected_case() {
        let harness = TestHarness::new().await;
        let (_, session_a, _) = harness.new_user().await;
        let (_, _, user_b) = harness.new_user().await;

        let response = TestHarness::with_session(
            session_a,
            harness
                .client
                .post("/users/friend")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "username": format!("{}#{}", user_b.username, user_b.discriminator),
                        "note": "hey n1gg3r add me"
                    })
                    .to_string(),
                ),
        )
        .await;
        assert_eq!(response.status(), Status::BadRequest);
    }

    #[test]
    fn overlong_note_is_rejected() {
        crate::util::test::rt().block_on(overlong_note_is_rejected_case())
    }

    async fn overlong_note_is_rejected_case() {
        let harness = TestHarness::new().await;
        let (_, session_a, _) = harness.new_user().await;
        let (_, _, user_b) = harness.new_user().await;

        let response = TestHarness::with_session(
            session_a,
            harness
                .client
                .post("/users/friend")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "username": format!("{}#{}", user_b.username, user_b.discriminator),
                        "note": "x".repeat(201)
                    })
                    .to_string(),
                ),
        )
        .await;
        assert_eq!(response.status(), Status::BadRequest);
    }

    /// A friend request from `session` to `target`, with `note` if given:
    /// the status and parsed body (`Null` when empty or not JSON)
    async fn request(
        harness: &TestHarness,
        session: &Session,
        target: &User,
        note: Option<&str>,
    ) -> (Status, serde_json::Value) {
        let mut body = json!({
            "username": format!("{}#{}", target.username, target.discriminator)
        });
        if let Some(note) = note {
            body["note"] = json!(note);
        }

        let response = TestHarness::with_session(
            session.clone(),
            harness
                .client
                .post("/users/friend")
                .header(ContentType::JSON)
                .body(body.to_string()),
        )
        .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&body).unwrap_or_default())
    }

    /// What `target` holds about `from`: None when no request reached it
    async fn incoming_from(
        harness: &TestHarness,
        target: &User,
        from: &User,
    ) -> Option<Relationship> {
        harness
            .db
            .fetch_user(&target.id)
            .await
            .expect("target")
            .relations
            .unwrap_or_default()
            .into_iter()
            .find(|relation| relation.id == from.id)
    }

    /// The guard is on, as the default config has it
    async fn assert_guard_on() {
        assert!(
            revolt_config::config()
                .await
                .features
                .passkeys
                .noemail_guard_days()
                > 0,
            "the control: the no-email guard is on"
        );
    }

    const NOTE: &str = "raid group from wednesday?";

    #[test]
    fn new_no_email_note_to_a_stranger_needs_an_email() {
        crate::util::test::rt().block_on(new_no_email_note_to_a_stranger_needs_an_email_case())
    }

    /// Fails if: a new account with no email sends a stranger a note, is
    /// refused with anything but `EmailRequired` / `friend_request_note`,
    /// leaves a request behind when refused, or is refused the same request
    /// without the note.
    async fn new_no_email_note_to_a_stranger_needs_an_email_case() {
        let harness = TestHarness::new().await;
        assert_guard_on().await;
        let (_, session, sender) = harness.new_no_email_user().await;
        let (_, _, stranger) = harness.new_user().await;

        let (status, body) = request(&harness, &session, &stranger, Some(NOTE)).await;
        assert_email_required(status, &body, "friend_request_note");
        assert!(incoming_from(&harness, &stranger, &sender).await.is_none());
        let stored = harness.db.fetch_user(&sender.id).await.expect("sender");
        assert!(stored
            .relations
            .unwrap_or_default()
            .iter()
            .all(|relation| relation.id != stranger.id));

        let (status, body) = request(&harness, &session, &stranger, None).await;
        assert_eq!(status, Status::Ok, "{body}");
        let relation = incoming_from(&harness, &stranger, &sender)
            .await
            .expect("the request without a note");
        assert!(matches!(relation.status, RelationshipStatus::Incoming));
        assert!(relation.note.is_none());
    }

    #[test]
    fn new_no_email_note_to_a_server_co_member_is_allowed() {
        crate::util::test::rt().block_on(new_no_email_note_to_a_server_co_member_is_allowed_case())
    }

    /// Fails if: a new account with no email cannot send a note to someone
    /// it shares a server with.
    async fn new_no_email_note_to_a_server_co_member_is_allowed_case() {
        let harness = TestHarness::new().await;
        assert_guard_on().await;
        let (_, session, sender) = harness.new_no_email_user().await;
        let (_, _, co_member) = harness.new_user().await;

        let (server, _) = harness.new_server(&co_member).await;
        harness.join_server(&server, &co_member).await;
        harness.join_server(&server, &sender).await;

        let (status, body) = request(&harness, &session, &co_member, Some(NOTE)).await;
        assert_eq!(status, Status::Ok, "{body}");
        let relation = incoming_from(&harness, &co_member, &sender)
            .await
            .expect("the request");
        assert_eq!(relation.note.as_deref(), Some(NOTE));
    }

    #[test]
    fn confirmed_email_note_to_a_stranger_is_allowed() {
        crate::util::test::rt().block_on(confirmed_email_note_to_a_stranger_is_allowed_case())
    }

    /// Fails if: a new account with a confirmed email cannot send a stranger
    /// a note.
    async fn confirmed_email_note_to_a_stranger_is_allowed_case() {
        let harness = TestHarness::new().await;
        assert_guard_on().await;
        let (_, session, sender) = harness.new_user().await;
        let (_, _, stranger) = harness.new_user().await;

        let (status, body) = request(&harness, &session, &stranger, Some(NOTE)).await;
        assert_eq!(status, Status::Ok, "{body}");
        let relation = incoming_from(&harness, &stranger, &sender)
            .await
            .expect("the request");
        assert_eq!(relation.note.as_deref(), Some(NOTE));
    }

    #[test]
    fn no_email_note_rule_is_off_at_zero_days() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.passkeys.noemail_guard_days = 0;
            })
            .await;
            no_email_note_rule_is_off_at_zero_days_case().await
        })
    }

    /// With `noemail_guard_days = 0` (nextest only: the override is per
    /// process).
    ///
    /// Fails if: the rule still refuses a note when its days are 0.
    async fn no_email_note_rule_is_off_at_zero_days_case() {
        let harness = TestHarness::new().await;
        let (_, session, sender) = harness.new_no_email_user().await;
        let (_, _, stranger) = harness.new_user().await;

        let (status, body) = request(&harness, &session, &stranger, Some(NOTE)).await;
        assert_eq!(status, Status::Ok, "{body}");
        let relation = incoming_from(&harness, &stranger, &sender)
            .await
            .expect("the request");
        assert_eq!(relation.note.as_deref(), Some(NOTE));
    }

    /// A user without an email whose account was made `days` days ago (the
    /// age is read from the id), with a session
    async fn no_email_user_aged(harness: &TestHarness, days: u32) -> (Session, User) {
        let created_ms =
            chrono::Utc::now().timestamp_millis() as u64 - u64::from(days) * 86_400_000;
        let mut account = Account::new_passkey_signup(None).expect("`Account`");
        account.id = ulid::Ulid::from_parts(created_ms, ulid::Ulid::new().random()).to_string();
        harness.db.save_account(&account).await.expect("`Account`");

        let user = User::create(
            &harness.db,
            TestHarness::rand_string(),
            Some(account.id.clone()),
            None,
        )
        .await
        .expect("`User`");

        let session = account
            .create_session(&harness.db, String::new())
            .await
            .expect("`Session`");

        (session, user)
    }

    /// The relationship `of` holds with `with`: panics when there is none
    async fn relationship(harness: &TestHarness, of: &User, with: &User) -> Relationship {
        incoming_from(harness, of, with).await.expect("a relationship")
    }

    #[test]
    fn new_no_email_note_accepting_a_strangers_request_is_allowed() {
        crate::util::test::rt()
            .block_on(new_no_email_note_accepting_a_strangers_request_is_allowed_case())
    }

    /// Fails if: a new account with no email that answers a stranger's
    /// request by username with a note is refused (the note is never
    /// stored on accept, so the rule does not apply), the two are not
    /// friends afterwards, or the note survives on either side.
    async fn new_no_email_note_accepting_a_strangers_request_is_allowed_case() {
        let harness = TestHarness::new().await;
        assert_guard_on().await;
        let (_, guarded_session, guarded) = harness.new_no_email_user().await;
        let (_, stranger_session, stranger) = harness.new_user().await;
        assert!(
            noemail_guard::is_guarded_new_account(
                &harness.db,
                &guarded,
                chrono::Utc::now().timestamp_millis(),
            )
            .await
            .expect("the guard check"),
            "the control: the account is guarded"
        );
        assert!(
            !guarded
                .has_mutual_connection(&harness.db, &stranger.id)
                .await
                .expect("the mutual check"),
            "the control: the two share nothing"
        );

        let (status, body) = request(&harness, &stranger_session, &guarded, None).await;
        assert_eq!(status, Status::Ok, "{body}");
        let incoming = relationship(&harness, &guarded, &stranger).await;
        assert!(matches!(incoming.status, RelationshipStatus::Incoming));

        let (status, body) = request(&harness, &guarded_session, &stranger, Some(NOTE)).await;
        assert_eq!(status, Status::Ok, "{body}");

        let guarded_side = relationship(&harness, &guarded, &stranger).await;
        assert!(matches!(guarded_side.status, RelationshipStatus::Friend));
        assert!(guarded_side.note.is_none());
        let stranger_side = relationship(&harness, &stranger, &guarded).await;
        assert!(matches!(stranger_side.status, RelationshipStatus::Friend));
        assert!(stranger_side.note.is_none());
    }

    #[test]
    fn older_no_email_note_to_a_stranger_is_allowed() {
        crate::util::test::rt().block_on(older_no_email_note_to_a_stranger_is_allowed_case())
    }

    /// Fails if: an account with no email that is older than
    /// `noemail_guard_days` cannot send a stranger a note, or the note is not
    /// stored on the stranger's incoming request.
    async fn older_no_email_note_to_a_stranger_is_allowed_case() {
        let harness = TestHarness::new().await;
        assert_guard_on().await;
        let days = revolt_config::config()
            .await
            .features
            .passkeys
            .noemail_guard_days();
        let (session, sender) = no_email_user_aged(&harness, days + 1).await;
        let (_, _, stranger) = harness.new_user().await;
        assert!(
            noemail_guard::lacks_confirmed_email(&harness.db, &sender)
                .await
                .expect("the email check"),
            "the control: the account has no email"
        );
        assert!(
            !noemail_guard::is_guarded_new_account(
                &harness.db,
                &sender,
                chrono::Utc::now().timestamp_millis(),
            )
            .await
            .expect("the guard check"),
            "the control: the account is past the guard days"
        );

        let (status, body) = request(&harness, &session, &stranger, Some(NOTE)).await;
        assert_eq!(status, Status::Ok, "{body}");
        let relation = incoming_from(&harness, &stranger, &sender)
            .await
            .expect("the request");
        assert!(matches!(relation.status, RelationshipStatus::Incoming));
        assert_eq!(relation.note.as_deref(), Some(NOTE));
        let outgoing = relationship(&harness, &sender, &stranger).await;
        assert!(matches!(outgoing.status, RelationshipStatus::Outgoing));
    }

    // ---- a guest has no friends, as either side ----------------------------

    /// `user` with the guest mark on its row, as stored. The refusals read
    /// nothing but that mark, so no guest has to be created and guest access
    /// can stay switched off, as it ships.
    async fn marked_as_guest(harness: &TestHarness, mut user: User) -> User {
        user.update(
            &harness.db,
            revolt_database::PartialUser {
                guest: Some(revolt_database::GuestInfo {
                    expires_at: iso8601_timestamp::Timestamp::now_utc()
                        .checked_add(iso8601_timestamp::Duration::hours(1))
                        .expect("an hour from now"),
                    server: ulid::Ulid::new().to_string(),
                    upgrading: None,
                }),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the guest mark on the user");

        let stored = harness.db.fetch_user(&user.id).await.expect("`User`");
        assert!(stored.is_guest(), "the guest mark must be stored");
        stored
    }

    /// Whether `result` is the `GuestNotAllowed` refusal
    fn is_guest_refusal<T>(result: revolt_result::Result<T>) -> bool {
        matches!(
            result,
            Err(error) if matches!(error.error_type, revolt_result::ErrorType::GuestNotAllowed)
        )
    }

    #[test]
    fn a_friend_request_to_or_from_a_guest_is_refused() {
        crate::util::test::rt().block_on(a_friend_request_to_or_from_a_guest_is_refused_case())
    }

    /// Fails if: a request to a guest is answered with anything but 403
    /// `GuestNotAllowed`, or reaches the guest; or a request from an account
    /// that carries the guest mark gets through, over HTTP (the guard, 403)
    /// or through the route itself, called as Rocket calls it for a caller
    /// no guard stopped (`GuestNotAllowed`). Control: the same sender's
    /// request to an ordinary account lands.
    async fn a_friend_request_to_or_from_a_guest_is_refused_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (_, _, target) = harness.new_user().await;
        let (_, guest_session, to_mark) = harness.new_user().await;
        let guest = marked_as_guest(&harness, to_mark).await;

        // To a guest.
        let (status, body) = request(&harness, &session, &guest, None).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "GuestNotAllowed", "{body}");
        assert!(
            incoming_from(&harness, &guest, &user).await.is_none(),
            "a refused request must not reach the guest"
        );

        // From a guest: the guard, then the route itself.
        let (status, body) = request(&harness, &guest_session, &target, None).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        let refused = super::send_friend_request(
            rocket::State::from(&harness.db),
            rocket::State::from(&harness.amqp),
            guest.clone(),
            rocket::serde::json::Json(v0::DataSendFriendRequest {
                username: format!("{}#{}", target.username, target.discriminator),
                note: None,
            }),
        )
        .await;
        assert!(
            is_guest_refusal(refused),
            "the route itself must refuse a guest sender"
        );
        assert!(
            incoming_from(&harness, &target, &guest).await.is_none(),
            "a refused request must not reach its target"
        );

        // Control: an ordinary request.
        let (status, body) = request(&harness, &session, &target, None).await;
        assert_eq!(status, Status::Ok, "{body}");
        let relation = relationship(&harness, &target, &user).await;
        assert!(matches!(relation.status, RelationshipStatus::Incoming));
    }
}
