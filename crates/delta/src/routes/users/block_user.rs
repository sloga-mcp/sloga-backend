use revolt_database::util::reference::Reference;
use revolt_database::{Database, User};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;

/// # Block User
///
/// Block another user by their id.
#[openapi(tag = "Relationships")]
#[put("/<target>/block")]
pub async fn block(
    db: &State<Database>,
    mut user: User,
    target: Reference<'_>,
) -> Result<Json<v0::User>> {
    let mut target = target.as_user(db).await?;

    // A guest blocks nobody and is blocked by nobody
    if user.is_guest() || target.is_guest() {
        return Err(create_error!(GuestNotAllowed));
    }

    user.block_user(db, &mut target).await?;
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

    /// `session` blocks `target`: the status and parsed body (`Null` when
    /// empty or not JSON)
    async fn block(
        harness: &TestHarness,
        session: &Session,
        target: &User,
    ) -> (Status, serde_json::Value) {
        let response = TestHarness::with_session(
            session.clone(),
            harness.client.put(format!("/users/{}/block", target.id)),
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
    fn a_guest_blocks_nobody_and_is_blocked_by_nobody() {
        crate::util::test::rt().block_on(a_guest_blocks_nobody_and_is_blocked_by_nobody_case())
    }

    /// Fails if: `user` blocks a guest (anything but 403 `GuestNotAllowed`);
    /// or a guest blocks `other`, over HTTP (the guard, 403) or through the
    /// route itself, called as Rocket calls it for a caller no guard
    /// stopped; or `User::block_user`, called directly, lets a guest through
    /// as the caller or as the target; or any of it stores a relationship.
    /// Control: the same account blocks an ordinary one.
    async fn a_guest_blocks_nobody_and_is_blocked_by_nobody_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (_, _, mut other) = harness.new_user().await;
        let (_, guest_session, to_mark) = harness.new_user().await;
        let mut guest = marked_as_guest(&harness, to_mark).await;

        // Blocking a guest.
        let (status, body) = block(&harness, &session, &guest).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "GuestNotAllowed", "{body}");

        // A guest blocking: the guard, then the route itself.
        let (status, body) = block(&harness, &guest_session, &other).await;
        assert_eq!(status, Status::Forbidden, "{body}");
        let refused = super::block(
            rocket::State::from(&harness.db),
            guest.clone(),
            Reference::from_unchecked(&other.id),
        )
        .await;
        assert!(
            is_guest_refusal(refused),
            "the route itself must refuse a guest caller"
        );

        // The model, whoever calls it: a guest as the caller, then as the
        // target.
        let mut caller = guest.clone();
        let refused = caller.block_user(&harness.db, &mut other).await;
        assert!(
            is_guest_refusal(refused),
            "`User::block_user` must refuse a guest caller"
        );
        let mut stored = stored_user(&harness, &user.id).await;
        let refused = stored.block_user(&harness.db, &mut guest).await;
        assert!(
            is_guest_refusal(refused),
            "`User::block_user` must refuse a guest target"
        );

        // Nothing was stored.
        let guest = stored_user(&harness, &guest.id).await;
        for peer in [&user, &other] {
            assert!(matches!(
                guest.relationship_with(&peer.id),
                RelationshipStatus::None
            ));
            assert!(matches!(
                stored_user(&harness, &peer.id)
                    .await
                    .relationship_with(&guest.id),
                RelationshipStatus::None
            ));
        }

        // Control: an ordinary account is blocked as before.
        let (status, body) = block(&harness, &session, &other).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert!(matches!(
            stored_user(&harness, &user.id)
                .await
                .relationship_with(&other.id),
            RelationshipStatus::Blocked
        ));
        assert!(matches!(
            stored_user(&harness, &other.id)
                .await
                .relationship_with(&user.id),
            RelationshipStatus::BlockedOther
        ));
    }
}
