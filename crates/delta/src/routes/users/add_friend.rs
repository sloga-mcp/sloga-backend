use revolt_database::util::reference::Reference;
use revolt_database::{Database, User, AMQP};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;

/// # Accept Friend Request
///
/// Accept another user's friend request.
#[openapi(tag = "Relationships")]
#[put("/<target>/friend")]
pub async fn add(
    db: &State<Database>,
    amqp: &State<AMQP>,
    mut user: User,
    target: Reference<'_>,
) -> Result<Json<v0::User>> {
    let mut target = target.as_user(db).await?;

    if user.bot.is_some() || target.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    // A guest has no friends, as either side
    if user.is_guest() || target.is_guest() {
        return Err(create_error!(GuestNotAllowed));
    }

    user.add_friend(db, amqp, &mut target, None).await?;
    Ok(Json(target.into(db, &user).await))
}

#[cfg(test)]
mod tests {
    use crate::util::test::TestHarness;
    use revolt_database::{util::reference::Reference, RelationshipStatus, Session, User};
    use rocket::http::Status;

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

    /// `from` has asked `to` to be friends, stored on both rows as the
    /// request route stores it
    #[allow(clippy::disallowed_methods)]
    async fn pending_request(harness: &TestHarness, from: &mut User, to: &mut User) {
        from.apply_relationship(
            &harness.db,
            to,
            RelationshipStatus::Outgoing,
            RelationshipStatus::Incoming,
            None,
        )
        .await
        .expect("the pending request");
    }

    /// `session` accepts the request of `target`: the status and parsed body
    /// (`Null` when empty or not JSON)
    async fn accept(
        harness: &TestHarness,
        session: &Session,
        target: &User,
    ) -> (Status, serde_json::Value) {
        let response = TestHarness::with_session(
            session.clone(),
            harness.client.put(format!("/users/{}/friend", target.id)),
        )
        .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&body).unwrap_or_default())
    }

    async fn stored_user(harness: &TestHarness, id: &str) -> User {
        harness.db.fetch_user(id).await.expect("`User`")
    }

    #[test]
    fn a_guest_never_becomes_a_friend() {
        crate::util::test::rt().block_on(a_guest_never_becomes_a_friend_case())
    }

    /// Two requests stand from before the account was marked: the guest
    /// asked `user`, and `other` asked the guest.
    ///
    /// Fails if: `user` accepts the guest's request (anything but 403
    /// `GuestNotAllowed`); or the guest accepts `other`'s, over HTTP (the
    /// guard, 403) or through the route itself, called as Rocket calls it
    /// for a caller no guard stopped; or `User::add_friend`, called
    /// directly, lets a guest through as the caller or as the target; or
    /// any of it changes a stored relationship. Control: the same account
    /// accepts an ordinary request.
    async fn a_guest_never_becomes_a_friend_case() {
        let harness = TestHarness::new().await;
        let (_, session, mut user) = harness.new_user().await;
        let (_, _, mut other) = harness.new_user().await;
        let (_, _, mut asker) = harness.new_user().await;
        let (_, guest_session, mut to_mark) = harness.new_user().await;

        pending_request(&harness, &mut to_mark, &mut user).await;
        pending_request(&harness, &mut other, &mut to_mark).await;
        pending_request(&harness, &mut asker, &mut user).await;
        let mut guest = marked_as_guest(&harness, to_mark).await;
        assert!(
            matches!(
                guest.relationship_with(&user.id),
                RelationshipStatus::Outgoing
            ),
            "precondition: the guest asked `user`"
        );
        assert!(
            matches!(
                guest.relationship_with(&other.id),
                RelationshipStatus::Incoming
            ),
            "precondition: `other` asked the guest"
        );

        // Accepting a guest's request.
        let (status, body) = accept(&harness, &session, &guest).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "GuestNotAllowed", "{body}");

        // A guest accepting: the guard, then the route itself.
        let (status, body) = accept(&harness, &guest_session, &other).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        let refused = super::add(
            rocket::State::from(&harness.db),
            rocket::State::from(&harness.amqp),
            guest.clone(),
            Reference::from_unchecked(&other.id),
        )
        .await;
        assert!(
            is_guest_refusal(refused),
            "the route itself must refuse a guest caller"
        );

        // The model, whoever calls it: a guest as the caller, then as the
        // target, each with a request it could otherwise accept.
        let mut stored_other = stored_user(&harness, &other.id).await;
        let mut caller = guest.clone();
        let refused = caller
            .add_friend(&harness.db, &harness.amqp, &mut stored_other, None)
            .await;
        assert!(
            is_guest_refusal(refused),
            "`User::add_friend` must refuse a guest caller"
        );
        let mut stored = stored_user(&harness, &user.id).await;
        let refused = stored
            .add_friend(&harness.db, &harness.amqp, &mut guest, None)
            .await;
        assert!(
            is_guest_refusal(refused),
            "`User::add_friend` must refuse a guest target"
        );

        // Nothing moved.
        let guest = stored_user(&harness, &guest.id).await;
        assert!(matches!(
            guest.relationship_with(&user.id),
            RelationshipStatus::Outgoing
        ));
        assert!(matches!(
            guest.relationship_with(&other.id),
            RelationshipStatus::Incoming
        ));
        let stored = stored_user(&harness, &user.id).await;
        assert!(matches!(
            stored.relationship_with(&guest.id),
            RelationshipStatus::Incoming
        ));

        // Control: an ordinary request is accepted.
        let (status, body) = accept(&harness, &session, &asker).await;
        assert_eq!(status, Status::Ok, "{body}");
        let stored = stored_user(&harness, &user.id).await;
        assert!(matches!(
            stored.relationship_with(&asker.id),
            RelationshipStatus::Friend
        ));
    }
}
