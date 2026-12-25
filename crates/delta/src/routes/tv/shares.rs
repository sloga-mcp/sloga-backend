use std::convert::TryFrom;

use revolt_config::config;
use revolt_database::{
    now_ms, util::antispam::dm_pause_enforced, Database, RelationshipStatus, TvServer,
    TvServerState, TvShare, TvShareKey, TvShareState, User,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use revolt_tv::limits::limits_for;
use revolt_tv::standing::{standing, TvStanding};
use rocket::serde::json::Json;
use rocket::State;
use rocket_empty::EmptyResponse;
use ulid::Ulid;

use crate::util::tv::{self, TvBody};

/// Most people one server can be shared with, invites that wait included
///
/// The answer to a check-in lists all of them, and a home server reads at most
/// 8 MiB. Even if everyone has as many libraries as a share can hold, this many
/// people fit. Beyond that it could read nothing any more, removals included.
const MAX_PEOPLE: i64 = 1000;

/// # Fetch Shares
///
/// The people a home server is shared with, those who have not answered yet, and
/// those the server still has to sign out. Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[get("/servers/<id>/shares")]
pub async fn fetch_shares(
    db: &State<Database>,
    user: User,
    id: String,
) -> Result<Json<Vec<v0::TvShareView>>> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;

    let mut views = vec![];
    for share in db.fetch_tv_shares_by_server(&server.id).await? {
        views.push(v0::TvShareView {
            paused: share.state == TvShareState::Accepted
                && standing(db, &share.id.user).await? != TvStanding::Ok,
            removal_waiting: share.state == TvShareState::Removed,
            state: match share.state {
                TvShareState::Pending => v0::TvShareState::Pending,
                TvShareState::Accepted => v0::TvShareState::Accepted,
                TvShareState::Removed => v0::TvShareState::Removed,
            },
            user_id: share.id.user,
            libraries: share.libraries,
            created_at: share.created_at,
        });
    }
    Ok(Json(views))
}

/// # Share Home Server
///
/// Invite a friend to a home server, or change the libraries of someone who was
/// invited already. Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[put("/servers/<id>/shares/<target>", data = "<data>")]
pub async fn put_share(
    db: &State<Database>,
    user: User,
    id: String,
    target: String,
    data: TvBody<v0::DataTvShare>,
) -> Result<EmptyResponse> {
    tv::gate(&user).await?;
    let TvBody(data) = data;
    tv::checked(&data)?;
    let server = tv::own_server(db, &id, &user).await?;

    if !db
        .set_tv_share_libraries(&server.id, &target, &data.libraries)
        .await?
    {
        invite(db, &user, &server, &target, data.libraries).await?;
    }

    share_changed(&server, &target).await;
    Ok(EmptyResponse)
}

/// Invite `target`, who has no pending or accepted share of this server
async fn invite(
    db: &Database,
    user: &User,
    server: &TvServer,
    target: &str,
    libraries: Vec<String>,
) -> Result<()> {
    let target = db.fetch_user(target).await?;
    if target.id == user.id {
        return Err(create_error!(InvalidOperation));
    }
    if is_gone(&target) {
        return Err(create_error!(NotFound));
    }
    if target.bot.is_some() {
        return Err(create_error!(IsBot));
    }
    if target.is_guest() {
        return Err(create_error!(GuestNotAllowed));
    }

    // Both rows are asked, so half of a block or of an unfriending is enough
    match (
        user.relationship_with(&target.id),
        target.relationship_with(&user.id),
    ) {
        (RelationshipStatus::Blocked, _) | (_, RelationshipStatus::BlockedOther) => {
            return Err(create_error!(Blocked))
        }
        (RelationshipStatus::BlockedOther, _) | (_, RelationshipStatus::Blocked) => {
            return Err(create_error!(BlockedByOther))
        }
        (RelationshipStatus::Friend, RelationshipStatus::Friend) => {}
        _ => return Err(create_error!(NotFriends)),
    }

    // An account that may not write to people it does not know may not reach
    // anyone with an invite either
    if dm_pause_enforced(&config().await.features.antispam, user) {
        return Err(create_error!(DirectMessagesPaused));
    }

    let max = limits_for(user)
        .people
        .map_or(MAX_PEOPLE, |max| max.min(MAX_PEOPLE));
    room_for_one(max, &db.fetch_tv_shares_by_server(&server.id).await?)?;

    let invited = db
        .invite_tv_share(&TvShare {
            id: TvShareKey {
                server: server.id.clone(),
                user: target.id,
            },
            grant_id: Ulid::new().to_string(),
            state: TvShareState::Pending,
            libraries,
            created_at: now_ms(),
            owes_removal: false,
            removed_in: None,
        })
        .await?;
    if !invited {
        return Err(create_error!(TvShareExists));
    }
    Ok(())
}

/// Whether one more person fits under `max`. Unanswered invites count, people who
/// were removed do not.
fn room_for_one(max: i64, shares: &[TvShare]) -> Result<()> {
    let max = usize::try_from(max).unwrap_or(0);
    let held = shares
        .iter()
        .filter(|share| share.state != TvShareState::Removed)
        .count();
    if held >= max {
        return Err(create_error!(TvLimitReached { max }));
    }
    Ok(())
}

/// # End Share
///
/// The owner takes back an invite or removes someone; anyone else declines or
/// leaves.
#[openapi(tag = "Sloga TV")]
#[delete("/servers/<id>/shares/<target>")]
pub async fn delete_share(
    db: &State<Database>,
    user: User,
    id: String,
    target: String,
) -> Result<EmptyResponse> {
    tv::gate(&user).await?;

    let server = db.fetch_tv_server(&id).await?;
    if server.state == TvServerState::Deleting
        || (user.id != server.owner_id && user.id != target)
        || !db.end_tv_share(&server.id, &target).await?
    {
        return Err(create_error!(NotFound));
    }

    share_changed(&server, &target).await;
    Ok(EmptyResponse)
}

/// # Accept Invite
///
/// Accept an invite to a friend's home server.
#[openapi(tag = "Sloga TV")]
#[post("/servers/<id>/accept")]
pub async fn accept_share(db: &State<Database>, user: User, id: String) -> Result<EmptyResponse> {
    tv::gate(&user).await?;

    let Some((server, _)) = open_invite(db, &id, &user).await? else {
        return Err(create_error!(NotFound));
    };
    if db.accept_tv_share(&server.id, &user.id).await?.is_none() {
        return Err(create_error!(NotFound));
    }

    share_changed(&server, &user.id).await;
    Ok(EmptyResponse)
}

/// The server and owner behind an invite to `user`, if the invite still stands: the
/// server is not being unlinked, its owner has an account and neither of the two
/// has blocked the other. A block found here ends the share, so that it does not
/// come back once the block is lifted. Does not look at the share otherwise.
pub(super) async fn open_invite(
    db: &Database,
    server_id: &str,
    user: &User,
) -> Result<Option<(TvServer, User)>> {
    let Some(server) = found(db.fetch_tv_server(server_id).await)? else {
        return Ok(None);
    };
    if server.state == TvServerState::Deleting {
        return Ok(None);
    }
    let Some(owner) = found(db.fetch_user(&server.owner_id).await)? else {
        return Ok(None);
    };
    if is_gone(&owner) {
        return Ok(None);
    }
    if blocks(user, &owner.id) || blocks(&owner, &user.id) {
        db.end_tv_share(&server.id, &user.id).await?;
        return Ok(None);
    }
    Ok(Some((server, owner)))
}

/// `None` for a row that does not exist; any other error stays one
fn found<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(row) => Ok(Some(row)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether only the empty shell of a deleted account is left
fn is_gone(user: &User) -> bool {
    user.flags.unwrap_or_default() & v0::UserFlags::Deleted as i32 != 0
}

/// Whether either of the two has blocked the other, as far as this row says
fn blocks(user: &User, other: &str) -> bool {
    matches!(
        user.relationship_with(other),
        RelationshipStatus::Blocked | RelationshipStatus::BlockedOther
    )
}

/// Tell the owner and the person it is about
async fn share_changed(server: &TvServer, user_id: &str) {
    for person in [server.owner_id.as_str(), user_id] {
        tv::notify_user(person, v0::TvUpdateKind::Shares, Some(&server.id)).await;
    }
}

#[cfg(test)]
mod tests {
    use revolt_database::{
        iso8601_timestamp::Timestamp, Bot, DmGuard, RelationshipStatus, TvShare, TvShareKey,
        TvShareState,
    };
    use revolt_models::v0::TvUpdateKind;
    use revolt_result::ErrorType;
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::super::fixtures::*;
    use super::room_for_one;
    use crate::util::test::{guests_on_with, new_guest, rt, TestHarness};

    const NO_BODY: Option<Value> = None;

    fn libraries(ids: &[&str]) -> Option<Value> {
        Some(json!({ "libraries": ids }))
    }

    #[test]
    fn a_friend_is_invited_and_accepts() {
        rt().block_on(a_friend_is_invited_and_accepts_case())
    }

    /// Fails if: an invite is not stored as one, the friend is not told, it
    /// can be accepted by anyone else or twice, changing the libraries of a
    /// share makes a new one, or unfriending ends it.
    async fn a_friend_is_invited_and_accepts_case() {
        let mut h = harness().await;
        let owner = Person::new(&h).await;
        let friend = Person::new(&h).await;
        let stranger = Person::new(&h).await;
        owner.befriends(&h, &friend).await;
        let server = new_server(&h.db, owner.id()).await;
        let share_path = format!("/tv/servers/{}/shares/{}", server.id, friend.id());
        let accept = format!("/tv/servers/{}/accept", server.id);
        let topic = format!("{}!", friend.id());

        for body in [
            libraries(&[]),
            libraries(&["no spaces please"]),
            Some(json!({ "libraries": vec!["a"; 101] })),
        ] {
            let answer = call(&h, &owner.session, Method::Put, &share_path, body).await;
            answer.refused(Status::BadRequest, "FailedValidation");
            assert_eq!(answer.body["error"], json!("libraries"));
        }

        call(
            &h,
            &owner.session,
            Method::Put,
            &share_path,
            libraries(&["films"]),
        )
        .await
        .done();
        h.wait_for_event(&topic, update_of(TvUpdateKind::Shares, &server.id))
            .await;
        let share = |db: &revolt_database::Database| {
            let (db, server, user) = (db.clone(), server.id.clone(), friend.id().to_string());
            async move { db.fetch_tv_share(&server, &user).await.unwrap() }
        };
        let invite = share(&h.db).await.expect("the invite");
        assert_eq!(invite.state, TvShareState::Pending);
        assert_eq!(invite.libraries, ["films"]);
        assert!(!invite.owes_removal);

        let session = &owner.session;
        call(&h, session, Method::Put, &share_path, libraries(&["shows"]))
            .await
            .done();
        let mut expected = invite.clone();
        expected.libraries = vec!["shows".to_string()];
        assert_eq!(share(&h.db).await, Some(expected.clone()));

        for person in [&owner, &stranger] {
            call(&h, &person.session, Method::Post, &accept, NO_BODY)
                .await
                .not_found();
        }
        call(&h, &friend.session, Method::Post, &accept, NO_BODY)
            .await
            .done();
        expected.state = TvShareState::Accepted;
        assert_eq!(share(&h.db).await, Some(expected.clone()));
        let topic = format!("{}!", owner.id());
        h.wait_for_event(&topic, update_of(TvUpdateKind::Shares, &server.id))
            .await;
        call(&h, &friend.session, Method::Post, &accept, NO_BODY)
            .await
            .not_found();

        // No longer friends
        let none = RelationshipStatus::None;
        relate(&h, &owner, &friend, none.clone(), none).await;
        let path = format!("/tv/servers/{}", server.id);
        let view = call(&h, &friend.session, Method::Get, &path, NO_BODY)
            .await
            .ok();
        assert_eq!(view["libraries"], json!(["shows"]));
        let session = &owner.session;
        call(
            &h,
            session,
            Method::Put,
            &share_path,
            libraries(&["films", "shows"]),
        )
        .await
        .done();
        expected.libraries = vec!["films".to_string(), "shows".to_string()];
        assert_eq!(share(&h.db).await, Some(expected));
    }

    #[test]
    fn only_friends_can_be_invited() {
        rt().block_on(only_friends_can_be_invited_case())
    }

    /// Fails if: anyone but a friend can be invited, an account whose messages
    /// are paused can invite, or a refused invite is stored.
    async fn only_friends_can_be_invited_case() {
        guests_on_with(|settings| {
            switch_on(settings, &["*"]);
            settings.features.antispam.dm_dupe_enabled = true;
        })
        .await;
        let h = TestHarness::new().await;
        let owner = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let invite = |target: &str| {
            let path = format!("/tv/servers/{}/shares/{target}", server.id);
            let (h, owner) = (&h, &owner);
            async move {
                let session = owner.signs_in(h, "").await;
                call(h, &session, Method::Put, &path, libraries(&["films"])).await
            }
        };

        invite(owner.id())
            .await
            .refused(Status::BadRequest, "InvalidOperation");
        invite("01NOBODY000000000000000000").await.not_found();

        let (bot, _) = Bot::create(&h.db, TestHarness::rand_string(), &owner.user, None)
            .await
            .expect("`Bot`");
        invite(&bot.id).await.refused(Status::BadRequest, "IsBot");

        let (community, _) = h.new_server(&owner.user).await;
        let (guest, _) = new_guest(&h.db, &community).await;
        invite(&guest.id)
            .await
            .refused(Status::Forbidden, "GuestNotAllowed");

        // What the owner's row says, what the other row says, the answer. One
        // row that knows of a block is enough
        use RelationshipStatus::{
            Blocked, BlockedOther, Friend, Incoming, None as Nothing, Outgoing,
        };
        for (on_owner, on_other, status, kind) in [
            (Nothing, Nothing, Status::Forbidden, "NotFriends"),
            (Outgoing, Incoming, Status::Forbidden, "NotFriends"),
            (Incoming, Outgoing, Status::Forbidden, "NotFriends"),
            (Friend, Nothing, Status::Forbidden, "NotFriends"),
            (Nothing, Friend, Status::Forbidden, "NotFriends"),
            (Blocked, BlockedOther, Status::Conflict, "Blocked"),
            (Blocked, Friend, Status::Conflict, "Blocked"),
            (Friend, BlockedOther, Status::Conflict, "Blocked"),
            (BlockedOther, Blocked, Status::Forbidden, "BlockedByOther"),
            (BlockedOther, Friend, Status::Forbidden, "BlockedByOther"),
            (Friend, Blocked, Status::Forbidden, "BlockedByOther"),
        ] {
            let other = Person::new(&h).await;
            relate(&h, &owner, &other, on_owner.clone(), on_other.clone()).await;
            let answer = invite(other.id()).await;
            assert_eq!(answer.body["type"], kind, "{on_owner:?} {on_other:?}");
            answer.refused(status, kind);
        }

        let friend = Person::new(&h).await;
        owner.befriends(&h, &friend).await;
        let mut gone = friend.user.clone();
        gone.mark_deleted(&h.db).await.expect("a deleted user");
        invite(friend.id()).await.not_found();

        let friend = Person::new(&h).await;
        owner.befriends(&h, &friend).await;
        let now = Timestamp::now_utc();
        let guard = DmGuard {
            report_id: Ulid::new().to_string(),
            flagged_at: now,
            paused: true,
            cleared_at: None,
            recipients: 3,
            fingerprint: "test".to_string(),
        };
        assert!(h.db.claim_dm_guard(owner.id(), &guard, now).await.unwrap());
        invite(friend.id())
            .await
            .refused(Status::Forbidden, "DirectMessagesPaused");

        let stored = h.db.fetch_tv_shares_by_server(&server.id).await.unwrap();
        assert!(stored.is_empty(), "{:?}", stored);
    }

    #[test]
    fn a_server_takes_a_thousand_people() {
        rt().block_on(a_server_takes_a_thousand_people_case())
    }

    /// Fails if: more than a thousand people are invited, someone who was
    /// removed takes up room or someone who has not answered does not, the
    /// limit is told before what else is wrong, or it keeps the owner from
    /// changing a share.
    async fn a_server_takes_a_thousand_people_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let first = Person::new(&h).await;
        let second = Person::new(&h).await;
        let stranger = Person::new(&h).await;
        owner.befriends(&h, &first).await;
        owner.befriends(&h, &second).await;
        let server = new_server(&h.db, owner.id()).await;

        // 999 people, one of them accepted, and one who was removed
        new_share(&h.db, &server, "removed", TvShareState::Removed).await;
        new_share(&h.db, &server, "accepted", TvShareState::Accepted).await;
        for n in 0..998 {
            let invite = TvShare {
                id: TvShareKey {
                    server: server.id.clone(),
                    user: format!("invited-{n}"),
                },
                grant_id: Ulid::new().to_string(),
                state: TvShareState::Pending,
                libraries: vec!["films".to_string()],
                created_at: 1,
                owes_removal: false,
                removed_in: None,
            };
            assert!(h.db.invite_tv_share(&invite).await.unwrap());
        }

        let ask = |method: Method, target: &str| {
            let path = format!("/tv/servers/{}/shares/{target}", server.id);
            let body = (method == Method::Put).then(|| json!({ "libraries": ["shows"] }));
            let (h, owner) = (&h, &owner);
            async move {
                let session = owner.signs_in(h, "").await;
                call(h, &session, method, &path, body).await
            }
        };
        let share = |user: &str| {
            let (db, server, user) = (&h.db, &server.id, user.to_string());
            async move { db.fetch_tv_share(server, &user).await.unwrap() }
        };

        ask(Method::Put, first.id()).await.done();
        let answer = ask(Method::Put, second.id()).await;
        answer.refused(Status::Forbidden, "TvLimitReached");
        assert_eq!(answer.body["max"], json!(1000));
        assert_eq!(share(second.id()).await, None);

        // What was wrong before is still what is said
        ask(Method::Put, stranger.id())
            .await
            .refused(Status::Forbidden, "NotFriends");
        ask(Method::Put, "01NOBODY000000000000000000")
            .await
            .not_found();
        let path = format!("/tv/servers/{}/shares/{}", server.id, second.id());
        call(
            &h,
            &first.session,
            Method::Put,
            &path,
            libraries(&["films"]),
        )
        .await
        .not_found();

        for user in ["accepted", "invited-0", first.id()] {
            ask(Method::Put, user).await.done();
            assert_eq!(share(user).await.unwrap().libraries, ["shows"], "{user}");
        }

        ask(Method::Delete, "accepted").await.done();
        let removed = share("accepted").await.expect("the server has to know");
        assert_eq!(removed.state, TvShareState::Removed);
        ask(Method::Put, second.id()).await.done();
        assert!(share(second.id()).await.is_some());
    }

    #[test]
    fn a_block_closes_an_open_invite() {
        rt().block_on(a_block_closes_an_open_invite_case())
    }

    /// Fails if: an invite can be accepted although one of the two rows says
    /// one has blocked the other, or after the owner's account was deleted; or
    /// an invite that outlived a block can be accepted once the block is
    /// lifted.
    async fn a_block_closes_an_open_invite_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let friend = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let accept = format!("/tv/servers/{}/accept", server.id);
        let stored = || async { h.db.fetch_tv_share(&server.id, friend.id()).await.unwrap() };

        use RelationshipStatus::{Blocked, BlockedOther, Friend};
        for (on_owner, on_friend) in [
            (Blocked, Friend),
            (BlockedOther, Friend),
            (Friend, Blocked),
            (Friend, BlockedOther),
        ] {
            new_share(&h.db, &server, friend.id(), TvShareState::Pending).await;
            relate(&h, &owner, &friend, on_owner.clone(), on_friend.clone()).await;
            for blocked in [true, false] {
                if !blocked {
                    relate(&h, &owner, &friend, Friend, Friend).await;
                }
                let answer = call(&h, &friend.session, Method::Post, &accept, NO_BODY).await;
                assert_eq!(
                    answer.status,
                    Status::NotFound,
                    "{on_owner:?} {on_friend:?} {blocked}"
                );
                answer.not_found();
                assert_eq!(stored().await, None, "{on_owner:?} {on_friend:?}");
            }
        }

        // Invited again before the server had signed them out: the removal is
        // still owed, so the row stays, as a removed one
        new_share(&h.db, &server, friend.id(), TvShareState::Removed).await;
        new_share(&h.db, &server, friend.id(), TvShareState::Pending).await;
        relate(&h, &owner, &friend, Blocked, BlockedOther).await;
        let app = friend.signs_in(&h, "").await;
        call(&h, &app, Method::Post, &accept, NO_BODY)
            .await
            .not_found();
        relate(&h, &owner, &friend, Friend, Friend).await;
        call(&h, &app, Method::Post, &accept, NO_BODY)
            .await
            .not_found();
        let left = stored().await.expect("a row until the server is done");
        assert_eq!(left.state, TvShareState::Removed);
        assert!(left.owes_removal);

        let share = new_share(&h.db, &server, friend.id(), TvShareState::Pending).await;
        let mut gone = owner.user.clone();
        gone.mark_deleted(&h.db).await.expect("a deleted user");
        call(&h, &app, Method::Post, &accept, NO_BODY)
            .await
            .not_found();
        assert_eq!(stored().await, Some(share));
    }

    #[test]
    fn a_share_ends_from_either_side() {
        rt().block_on(a_share_ends_from_either_side_case())
    }

    /// Fails if: an unanswered invite leaves anything behind, an accepted
    /// share is forgotten before its server signed the person out, a third
    /// person can end it, ending it twice succeeds, or somebody invited again
    /// keeps their old grant or gets back in without accepting.
    async fn a_share_ends_from_either_side_case() {
        let mut h = harness().await;
        let owner = Person::new(&h).await;
        let friend = Person::new(&h).await;
        let other = Person::new(&h).await;
        owner.befriends(&h, &friend).await;
        let server = new_server(&h.db, owner.id()).await;
        let other_share = new_share(&h.db, &server, other.id(), TvShareState::Accepted).await;
        let server_path = format!("/tv/servers/{}", server.id);
        let path = format!("{server_path}/shares/{}", friend.id());

        for (who, person) in [("owner", &owner), ("friend", &friend)] {
            let stored = || async { h.db.fetch_tv_share(&server.id, friend.id()).await.unwrap() };
            let app = person.signs_in(&h, who).await;

            // Taken back, or declined
            new_share(&h.db, &server, friend.id(), TvShareState::Pending).await;
            call(&h, &other.session, Method::Delete, &path, NO_BODY)
                .await
                .not_found();
            call(&h, &app, Method::Delete, &path, NO_BODY).await.done();
            assert_eq!(stored().await, None, "{who}");
            call(&h, &app, Method::Delete, &path, NO_BODY)
                .await
                .not_found();

            // Removed, or left
            let share = new_share(&h.db, &server, friend.id(), TvShareState::Accepted).await;
            call(&h, &other.session, Method::Delete, &path, NO_BODY)
                .await
                .not_found();
            assert_eq!(stored().await, Some(share.clone()), "{who}");
            call(&h, &app, Method::Delete, &path, NO_BODY).await.done();
            let removed = stored().await.expect("kept until the server is done");
            assert_eq!(removed.state, TvShareState::Removed, "{who}");
            assert!(removed.owes_removal, "{}", who);
            call(&h, &app, Method::Delete, &path, NO_BODY)
                .await
                .not_found();
            call(&h, &friend.session, Method::Get, &server_path, NO_BODY)
                .await
                .not_found();

            // Invited again
            let invited = libraries(&["shows"]);
            call(&h, &owner.session, Method::Put, &path, invited)
                .await
                .done();
            let again = stored().await.expect("a new invite");
            assert_eq!(again.state, TvShareState::Pending, "{who}");
            assert_ne!(again.grant_id, share.grant_id, "{who}");
            assert_eq!(again.libraries, ["shows"], "{who}");
            assert!(again.owes_removal, "{}", who);
            call(&h, &friend.session, Method::Get, &server_path, NO_BODY)
                .await
                .not_found();

            // As if the server had confirmed the first one by now
            call(&h, &app, Method::Delete, &path, NO_BODY).await.done();
            let removed = stored().await.expect("kept until the server is done");
            assert_eq!(removed.state, TvShareState::Removed, "{who}");
            let gone = [(friend.id().to_string(), removed.grant_id)];
            h.db.stamp_tv_removed(&server.id, &gone, 1).await.unwrap();
            assert_eq!(h.db.confirm_tv_removed(&server.id, 1).await.unwrap(), 1);
        }

        assert_eq!(
            h.db.fetch_tv_share(&server.id, other.id()).await.unwrap(),
            Some(other_share)
        );
        for person in [&owner, &friend] {
            let topic = format!("{}!", person.id());
            h.wait_for_event(&topic, update_of(TvUpdateKind::Shares, &server.id))
                .await;
        }
    }

    #[test]
    fn the_owner_sees_every_share() {
        rt().block_on(the_owner_sees_every_share_case())
    }

    /// Fails if: a share is missing or in another state than stored, a removal
    /// the server still owes is not marked, or a person whose account is
    /// switched off is not shown as paused.
    async fn the_owner_sees_every_share_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let mut expected = vec![];
        for (state, name, disabled) in [
            (TvShareState::Pending, "pending", false),
            (TvShareState::Accepted, "accepted", false),
            (TvShareState::Accepted, "accepted", true),
            (TvShareState::Removed, "removed", false),
        ] {
            let mut person = Person::new(&h).await;
            if disabled {
                person.account.disabled = true;
                h.db.save_account(&person.account).await.unwrap();
            }
            let share = new_share(&h.db, &server, person.id(), state).await;
            expected.push(json!({
                "user_id": person.id(),
                "state": name,
                "libraries": ["films"],
                "created_at": share.created_at,
                "paused": disabled,
                "removal_waiting": name == "removed",
            }));
        }

        let path = format!("/tv/servers/{}/shares", server.id);
        let shares = call(&h, &owner.session, Method::Get, &path, NO_BODY)
            .await
            .ok();
        let mut shares = shares.as_array().unwrap().clone();
        for list in [&mut shares, &mut expected] {
            list.sort_by_key(|share| share["user_id"].to_string());
        }
        assert_eq!(shares, expected);
    }

    /// Fails if: more people fit than the limit says, removed people take up
    /// room, or invited people do not.
    #[test]
    fn a_limit_counts_everyone_who_has_or_was_offered_access() {
        use TvShareState::{Accepted, Pending, Removed};
        let shares: Vec<TvShare> = [Pending, Accepted, Removed]
            .iter()
            .map(|&state| TvShare {
                id: TvShareKey {
                    server: "server".to_string(),
                    user: format!("{state:?}"),
                },
                grant_id: String::new(),
                state,
                libraries: vec![],
                created_at: 0,
                owes_removal: false,
                removed_in: None,
            })
            .collect();

        assert!(room_for_one(3, &shares).is_ok());
        for max in [2, 0, -1] {
            let error = room_for_one(max, &shares).expect_err("full");
            assert!(
                matches!(error.error_type, ErrorType::TvLimitReached { max: said } if said as i64 == max.max(0)),
                "{:?}",
                error
            );
        }
    }
}
