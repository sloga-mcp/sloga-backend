//! Who may watch on a home server, worked out anew at every check-in
//!
//! The answer is a complete list, not a queue of changes: the server removes
//! everyone who is not on it, however long it was away. A version number goes
//! up whenever the list changes, and a removed share is kept until the server
//! reports a version made without it.

use std::collections::{HashMap, HashSet};

use revolt_config::FeaturesTv;
use revolt_database::{
    Database, RelationshipStatus, TvDevice, TvDeviceKind, TvServer, TvServerState, TvShare,
    TvShareState, User,
};
use revolt_models::v0::{TvHomeState, TvHomeViewer, TvViewerRole};
use revolt_result::{create_error, ErrorType, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::standing::{is_gone, standing_of, TvStanding};

/// How often to start over when the server's row changed underneath
const ATTEMPTS: usize = 5;

/// What a home server should be doing now
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    /// The server's row; its `desired_version` is the version of this answer.
    /// Read whether it may serve from `state`, not from here
    pub server: TvServer,
    /// Everyone who may have an account there, the owner first
    pub viewers: Vec<TvHomeViewer>,
    pub state: TvHomeState,
    /// Whether it may serve anyone
    pub serve: bool,
}

/// The part of [`Desired`] a version stands for
#[derive(Serialize)]
struct Content {
    state: TvHomeState,
    serve: bool,
    viewers: Vec<TvHomeViewer>,
}

impl Content {
    fn digest(&self) -> Result<String> {
        let json = serde_json::to_vec(self).map_err(|_| create_error!(InternalError))?;
        Ok(format!("{:x}", Sha256::digest(json)))
    }
}

/// Work out what a home server should be doing, and record it
///
/// Moves the server to a new version if the answer changed, and marks removed
/// shares with the first version that is without them. A database error is
/// returned; it never turns into an answer.
pub async fn desired_state(db: &Database, cfg: &FeaturesTv, server_id: &str) -> Result<Desired> {
    for _ in 0..ATTEMPTS {
        // The server first: whoever moves it to a new version from this row
        // is then sure to have read the shares after the version before it
        let server = db.fetch_tv_server(server_id).await?;
        let shares = db.fetch_tv_shares_by_server(server_id).await?;

        let content = content(db, cfg, &server, &shares).await?;
        if let Some(server) = settle(db, server, &shares, &content).await? {
            return Ok(Desired {
                server,
                viewers: content.viewers,
                state: content.state,
                serve: content.serve,
            });
        }
    }

    Err(create_error!(InternalError))
}

/// The answer for this row and these shares
async fn content(
    db: &Database,
    cfg: &FeaturesTv,
    server: &TvServer,
    shares: &[TvShare],
) -> Result<Content> {
    if server.state == TvServerState::Deleting {
        return Ok(Content {
            state: TvHomeState::Deleting,
            serve: false,
            viewers: vec![],
        });
    }

    let mut accepted: Vec<&TvShare> = shares
        .iter()
        .filter(|share| share.state == TvShareState::Accepted)
        .collect();
    accepted.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));

    let ids = std::iter::once(server.owner_id.clone())
        .chain(accepted.iter().map(|share| share.id.user.clone()))
        .collect();
    let users = fetch_people(db, ids).await?;

    let owner = users.get(&server.owner_id);
    let owner_standing = match owner {
        Some(owner) => standing_of(db, owner).await?,
        None => TvStanding::Leaving,
    };
    let serve = server.state != TvServerState::Suspended
        && cfg.active()
        && cfg.allows(&server.owner_id)
        && owner_standing == TvStanding::Ok;

    let mut viewers = Vec::with_capacity(accepted.len() + 1);
    if let Some(owner) = owner {
        viewers.push(TvHomeViewer {
            grant_id: server.id.clone(),
            user_id: owner.id.clone(),
            name: owner.username.clone(),
            role: TvViewerRole::Owner,
            paused: !serve,
            all_libraries: true,
            libraries: vec![],
        });
    }

    for share in accepted {
        let Some(user) = users.get(&share.id.user) else {
            continue;
        };
        if blocks(user, &server.owner_id) || owner.is_some_and(|owner| blocks(owner, &user.id)) {
            continue;
        }

        let mut libraries = share.libraries.clone();
        libraries.sort();
        libraries.dedup();

        viewers.push(TvHomeViewer {
            grant_id: share.grant_id.clone(),
            user_id: user.id.clone(),
            name: user.username.clone(),
            role: TvViewerRole::Viewer,
            paused: standing_of(db, user).await? != TvStanding::Ok || !serve,
            all_libraries: false,
            libraries,
        });
    }

    Ok(Content {
        state: if serve {
            TvHomeState::Active
        } else {
            TvHomeState::Paused
        },
        serve,
        viewers,
    })
}

/// Record this answer; `None` if the server's row changed in the meantime
///
/// A removal always gets a version of its own, also when the list reads the
/// same as before it. Moving to that version makes every other writer that
/// still holds the older row start over, so from there on no version can list
/// the removed viewer again.
async fn settle(
    db: &Database,
    server: TvServer,
    shares: &[TvShare],
    content: &Content,
) -> Result<Option<TvServer>> {
    let removed: Vec<(String, String)> = shares
        .iter()
        .filter(|share| share.state == TvShareState::Removed && share.removed_in.is_none())
        .map(|share| (share.id.user.clone(), share.grant_id.clone()))
        .collect();

    let digest = content.digest()?;
    if removed.is_empty() && digest == server.desired_digest {
        return Ok(Some(server));
    }

    let Some(server) = db
        .advance_tv_desired(&server.id, server.desired_version, &digest)
        .await?
    else {
        return Ok(None);
    };

    if !removed.is_empty() {
        db.stamp_tv_removed(&server.id, &removed, server.desired_version)
            .await?;
    }

    Ok(Some(server))
}

/// The people with these ids by id, leaving out those who do not exist or
/// were deleted
async fn fetch_people(db: &Database, ids: Vec<String>) -> Result<HashMap<String, User>> {
    let mut users: HashMap<String, User> = db
        .fetch_users(&ids)
        .await?
        .into_iter()
        .map(|user| (user.id.clone(), user))
        .collect();

    // The bulk read may leave out a row it could not read. Someone not listed
    // loses their account on the server, so ask for each of them by itself
    for id in ids {
        if users.contains_key(&id) {
            continue;
        }
        match db.fetch_user(&id).await {
            Ok(user) => {
                users.insert(id, user);
            }
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
            Err(error) => return Err(error),
        }
    }

    users.retain(|_, user| !is_gone(user));
    Ok(users)
}

/// Whether either of the two has blocked the other, as far as this row says
fn blocks(user: &User, other: &str) -> bool {
    matches!(
        user.relationship_with(other),
        RelationshipStatus::Blocked | RelationshipStatus::BlockedOther
    )
}

/// Which of the devices a home server holds sign-ins for are signed out
///
/// A device is still good only if it exists, belongs to the owner or to
/// someone with an accepted share, and, for an app, its session still exists.
/// `shares` are all shares of `server`.
pub async fn signed_out_devices(
    db: &Database,
    server: &TvServer,
    shares: &[TvShare],
    reported: &[String],
) -> Result<Vec<String>> {
    if reported.is_empty() {
        return Ok(vec![]);
    }

    let people: HashSet<&str> = std::iter::once(server.owner_id.as_str())
        .chain(
            shares
                .iter()
                .filter(|share| share.state == TvShareState::Accepted)
                .map(|share| share.id.user.as_str()),
        )
        .collect();

    let mut good = HashSet::new();
    for device in db.fetch_tv_devices(reported).await? {
        if people.contains(device.user_id.as_str()) && has_session(db, &device).await? {
            good.insert(device.id);
        }
    }

    let mut seen = HashSet::new();
    Ok(reported
        .iter()
        .filter(|id| !good.contains(*id) && seen.insert(id.as_str()))
        .cloned()
        .collect())
}

/// Whether the session an app belongs to still exists. A TV has none.
async fn has_session(db: &Database, device: &TvDevice) -> Result<bool> {
    if device.kind == TvDeviceKind::Tv {
        return Ok(true);
    }
    let Some(session_id) = &device.session_id else {
        return Ok(false);
    };

    match db.fetch_session(session_id).await {
        Ok(session) => Ok(session.user_id == device.user_id),
        Err(error) if matches!(error.error_type, ErrorType::UnknownUser) => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::Timestamp;
    use revolt_database::{DeletionInfo, Session};
    use revolt_models::v0::UserFlags;

    use super::*;
    use crate::testing::{config, server, test_db, TestDb, FRIEND, OTHER, OWNER, SERVER};

    /// A server of `OWNER`, shared with `FRIEND` (grant `g1`)
    async fn shared() -> TestDb {
        let db = test_db().await;
        db.person(OWNER).await;
        db.person(FRIEND).await;
        assert!(db.insert_tv_server(&server(SERVER, OWNER)).await.unwrap());
        db.share(FRIEND, "g1", TvShareState::Accepted).await;
        db
    }

    async fn state(db: &TestDb) -> Desired {
        desired_state(db, &config(), SERVER).await.unwrap()
    }

    /// Grant and pause mark of every viewer
    fn listed(desired: &Desired) -> Vec<(&str, bool)> {
        desired
            .viewers
            .iter()
            .map(|viewer| (viewer.grant_id.as_str(), viewer.paused))
            .collect()
    }

    /// Set what one user's row says about another
    async fn relate(db: &TestDb, id: &str, other: &str, status: RelationshipStatus) {
        db.set_relationship(id, other, &status, None).await.unwrap();
    }

    /// Fails if: the owner or an accepted viewer is missing, wrongly
    /// described, or someone who has not accepted is listed.
    #[tokio::test]
    async fn owner_and_accepted_viewers_are_listed() {
        let db = shared().await;
        db.person(OTHER).await;
        db.share(OTHER, "g2", TvShareState::Pending).await;

        let desired = state(&db).await;
        assert_eq!(desired.state, TvHomeState::Active);
        assert!(desired.serve);
        assert_eq!(
            desired.viewers,
            vec![
                TvHomeViewer {
                    grant_id: SERVER.to_string(),
                    user_id: OWNER.to_string(),
                    name: format!("name-{OWNER}"),
                    role: TvViewerRole::Owner,
                    paused: false,
                    all_libraries: true,
                    libraries: vec![],
                },
                TvHomeViewer {
                    grant_id: "g1".to_string(),
                    user_id: FRIEND.to_string(),
                    name: format!("name-{FRIEND}"),
                    role: TvViewerRole::Viewer,
                    paused: false,
                    all_libraries: false,
                    libraries: vec!["films".to_string()],
                },
            ]
        );
    }

    /// Fails if: the version moves without a change, or a change to who may
    /// watch, what, or whether it serves does not move it.
    #[tokio::test]
    async fn the_version_moves_with_the_answer() {
        let db = shared().await;
        let first = state(&db).await;
        assert_eq!(first.server.desired_version, 1);
        assert_eq!(state(&db).await, first, "nothing changed");

        // The same libraries in another order are no change
        db.set_tv_share_libraries(SERVER, FRIEND, &["b".to_string(), "a".to_string()])
            .await
            .unwrap();
        assert_eq!(state(&db).await.server.desired_version, 2);
        db.set_tv_share_libraries(
            SERVER,
            FRIEND,
            &["a".to_string(), "b".to_string(), "a".to_string()],
        )
        .await
        .unwrap();
        let same = state(&db).await;
        assert_eq!(same.server.desired_version, 2);
        assert_eq!(same.viewers[1].libraries, ["a", "b"]);

        // Paused with the same people: `state` and `serve` count too
        db.set_tv_server_state(SERVER, &[TvServerState::Active], TvServerState::Suspended)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state(&db).await.server.desired_version, 3);

        // The stored row is the one that was answered
        let stored = db.fetch_tv_server(SERVER).await.unwrap();
        assert_eq!(stored.desired_version, 3);
    }

    /// Fails if: two answers that differ in one part share a digest.
    #[test]
    fn the_digest_covers_every_part() {
        let viewer = TvHomeViewer {
            grant_id: "g".to_string(),
            user_id: "u".to_string(),
            name: "n".to_string(),
            role: TvViewerRole::Viewer,
            paused: false,
            all_libraries: false,
            libraries: vec!["a".to_string()],
        };
        let digest = |state: TvHomeState, serve: bool, viewers: &[TvHomeViewer]| {
            Content {
                state,
                serve,
                viewers: viewers.to_vec(),
            }
            .digest()
            .unwrap()
        };
        let change = |edit: fn(&mut TvHomeViewer)| {
            let mut viewer = viewer.clone();
            edit(&mut viewer);
            digest(TvHomeState::Active, true, &[viewer])
        };

        let digests = [
            digest(TvHomeState::Active, true, &[viewer.clone()]),
            digest(TvHomeState::Paused, true, &[viewer.clone()]),
            digest(TvHomeState::Active, false, &[viewer.clone()]),
            digest(TvHomeState::Active, true, &[]),
            change(|v| v.grant_id = "h".to_string()),
            change(|v| v.user_id = "v".to_string()),
            change(|v| v.name = "m".to_string()),
            change(|v| v.role = TvViewerRole::Owner),
            change(|v| v.paused = true),
            change(|v| v.all_libraries = true),
            change(|v| v.libraries = vec![]),
        ];
        assert_eq!(digests.iter().collect::<HashSet<_>>().len(), digests.len());
    }

    /// Fails if: a block in either direction leaves the viewer listed, or
    /// only one of the two rows is looked at.
    #[tokio::test]
    async fn a_block_either_way_ends_the_listing() {
        for (from, to) in [(OWNER, FRIEND), (FRIEND, OWNER)] {
            for status in [
                RelationshipStatus::Blocked,
                RelationshipStatus::BlockedOther,
            ] {
                let db = shared().await;
                relate(&db, from, to, RelationshipStatus::Friend).await;
                assert_eq!(listed(&state(&db).await).len(), 2, "the control");

                relate(&db, from, to, status.clone()).await;
                assert_eq!(
                    listed(&state(&db).await),
                    [(SERVER, false)],
                    "{from} {status:?}"
                );
            }
        }
    }

    /// Fails if: a viewer who is gone is still listed, or one who may come
    /// back is dropped instead of paused.
    #[tokio::test]
    async fn a_viewer_is_paused_or_dropped_by_their_account() {
        let scheduled = DeletionInfo::Scheduled {
            after: Timestamp::now_utc(),
        };
        for (what, flags, disabled, deletion, expected) in [
            ("in use", None, false, None, Some(false)),
            (
                "suspended",
                Some(UserFlags::SuspendedUntil as i32),
                true,
                None,
                Some(true),
            ),
            (
                "deletion asked for",
                None,
                true,
                Some(scheduled),
                Some(true),
            ),
            (
                "purged",
                Some(UserFlags::Deleted as i32),
                true,
                Some(DeletionInfo::Deleted),
                None,
            ),
        ] {
            let db = shared().await;
            db.forget(FRIEND).await;
            db.person_with(FRIEND, |user| user.flags = flags, disabled, deletion)
                .await;

            let desired = state(&db).await;
            assert!(desired.serve, "{what}: the server goes on");
            let mut wanted = vec![(SERVER, false)];
            wanted.extend(expected.map(|paused| ("g1", paused)));
            assert_eq!(listed(&desired), wanted, "{what}");
        }

        let db = shared().await;
        db.forget(FRIEND).await;
        assert_eq!(listed(&state(&db).await), [(SERVER, false)], "no such user");
    }

    /// Fails if: any reason to pause a server leaves it serving, leaves a
    /// viewer unpaused, or drops one.
    #[tokio::test]
    async fn a_paused_server_keeps_everyone_paused() {
        let paused = |what: &str, desired: Desired| {
            assert_eq!(desired.state, TvHomeState::Paused, "{what}");
            assert!(!desired.serve, "{what}");
            assert_eq!(listed(&desired), [(SERVER, true), ("g1", true)], "{what}");
        };

        let db = shared().await;
        for (what, cfg) in [
            (
                "switched off",
                FeaturesTv {
                    enabled: false,
                    ..config()
                },
            ),
            (
                "no key",
                FeaturesTv {
                    code_key: String::new(),
                    ..config()
                },
            ),
            (
                "owner not allowed",
                FeaturesTv {
                    allowed_users: vec![FRIEND.to_string()],
                    ..config()
                },
            ),
        ] {
            paused(what, desired_state(&db, &cfg, SERVER).await.unwrap());
        }

        // And everything is back once the reason is gone
        assert!(state(&db).await.serve);

        db.set_tv_server_state(SERVER, &[TvServerState::Active], TvServerState::Suspended)
            .await
            .unwrap()
            .unwrap();
        paused("suspended by staff", state(&db).await);

        for (what, flags, deletion) in [
            (
                "owner suspended",
                Some(UserFlags::SuspendedUntil as i32),
                None,
            ),
            (
                "owner leaving",
                None,
                Some(DeletionInfo::Scheduled {
                    after: Timestamp::now_utc(),
                }),
            ),
        ] {
            let db = shared().await;
            db.forget(OWNER).await;
            db.person_with(OWNER, |user| user.flags = flags, true, deletion)
                .await;
            paused(what, state(&db).await);
        }
    }

    /// Fails if: anyone, the owner included, is listed on a server that is
    /// being unlinked.
    #[tokio::test]
    async fn a_server_being_unlinked_lists_nobody() {
        let db = shared().await;
        assert_eq!(state(&db).await.viewers.len(), 2, "the control");

        db.set_tv_server_state(SERVER, &[TvServerState::Active], TvServerState::Deleting)
            .await
            .unwrap()
            .unwrap();
        let desired = state(&db).await;
        assert_eq!(desired.state, TvHomeState::Deleting);
        assert!(!desired.serve);
        assert!(desired.viewers.is_empty());
        assert_eq!(desired.server.desired_version, 2);
    }

    /// Fails if: a removed share is not marked with the version that is first
    /// without it, a share that still stands is marked, or the mark moves.
    #[tokio::test]
    async fn a_removal_is_marked_with_its_version() {
        let db = shared().await;
        db.person(OTHER).await;
        db.share(OTHER, "g2", TvShareState::Accepted).await;
        assert_eq!(state(&db).await.server.desired_version, 1);

        assert!(db.end_tv_share(SERVER, FRIEND).await.unwrap());
        let desired = state(&db).await;
        assert_eq!(desired.server.desired_version, 2);
        assert_eq!(listed(&desired), [(SERVER, false), ("g2", false)]);

        let mark = || async {
            let shares = db.fetch_tv_shares_by_server(SERVER).await.unwrap();
            let of = |user: &str| {
                shares
                    .iter()
                    .find(|share| share.id.user == user)
                    .unwrap()
                    .removed_in
            };
            (of(FRIEND), of(OTHER))
        };
        assert_eq!(mark().await, (Some(2), None));

        // A later version does not move the mark
        db.set_tv_share_libraries(SERVER, OTHER, &["new".to_string()])
            .await
            .unwrap();
        assert_eq!(state(&db).await.server.desired_version, 3);
        assert_eq!(mark().await, (Some(2), None));
    }

    /// Fails if: someone accepted and removed between two check-ins is marked
    /// with a version that was written before the removal.
    #[tokio::test]
    async fn a_removal_the_list_never_showed_gets_a_new_version() {
        let db = shared().await;
        db.person(OTHER).await;
        let before = state(&db).await;

        db.share(OTHER, "g2", TvShareState::Removed).await;
        let after = state(&db).await;
        assert_eq!(after.viewers, before.viewers, "the list reads the same");
        assert_eq!(
            after.server.desired_version,
            before.server.desired_version + 1
        );
        let share = db.fetch_tv_share(SERVER, OTHER).await.unwrap().unwrap();
        assert_eq!(share.removed_in, Some(after.server.desired_version));
        assert_eq!(state(&db).await, after, "and only one");
    }

    /// Fails if: an answer made from an older row of the server is recorded,
    /// or marks a removal.
    #[tokio::test]
    async fn an_answer_from_an_older_row_is_not_recorded() {
        let db = shared().await;
        let cfg = config();
        let old_row = db.fetch_tv_server(SERVER).await.unwrap();
        let old_shares = db.fetch_tv_shares_by_server(SERVER).await.unwrap();
        let old_answer = content(&db, &cfg, &old_row, &old_shares).await.unwrap();

        // Meanwhile the friend is removed and another check-in records it
        assert!(db.end_tv_share(SERVER, FRIEND).await.unwrap());
        let current = state(&db).await;
        assert_eq!(listed(&current), [(SERVER, false)]);

        assert_eq!(old_answer.viewers.len(), 2, "it still lists the friend");
        assert_eq!(
            settle(&db, old_row.clone(), &old_shares, &old_answer)
                .await
                .unwrap(),
            None
        );

        // Nor does it mark a removal it happens to have read
        db.person(OTHER).await;
        db.share(OTHER, "g2", TvShareState::Removed).await;
        let shares = db.fetch_tv_shares_by_server(SERVER).await.unwrap();
        assert_eq!(
            settle(&db, old_row, &shares, &old_answer).await.unwrap(),
            None
        );
        let share = db.fetch_tv_share(SERVER, OTHER).await.unwrap().unwrap();
        assert_eq!(share.removed_in, None);

        assert_eq!(
            db.fetch_tv_server(SERVER).await.unwrap(),
            current.server,
            "the row is untouched"
        );
    }

    /// Fails if: check-ins at the same moment break, or leave the server at
    /// more than one new version.
    /// Only MongoDB runs them side by side; the other driver never waits.
    #[tokio::test]
    async fn simultaneous_answers_agree() {
        let db = shared().await;
        let cfg = config();
        let ask = || desired_state(&db, &cfg, SERVER);
        let (a, b, c) = tokio::join!(ask(), ask(), ask());
        let a = a.unwrap();
        assert_eq!(a, b.unwrap());
        assert_eq!(a, c.unwrap());
        assert_eq!(a.server.desired_version, 1);
    }

    /// Fails if: a server that does not exist has an answer.
    #[tokio::test]
    async fn an_unknown_server_is_an_error() {
        let db = test_db().await;
        let error = desired_state(&db, &config(), SERVER).await.unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotFound));
    }

    async fn device(db: &TestDb, id: &str, user: &str, session: Option<&str>) {
        assert!(db
            .insert_tv_device(&TvDevice {
                id: id.to_string(),
                user_id: user.to_string(),
                kind: match session {
                    Some(_) => TvDeviceKind::App,
                    None => TvDeviceKind::Tv,
                },
                credential_hash: session.is_none().then(|| format!("hash-{id}")),
                session_id: session.map(str::to_string),
                name: "device".to_string(),
                created_at: 1,
                last_seen: 1,
            })
            .await
            .unwrap());
    }

    async fn session(db: &TestDb, id: &str, user: &str) {
        db.save_session(&Session {
            id: id.to_string(),
            user_id: user.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        })
        .await
        .unwrap();
    }

    /// Fails if: a device that should be signed out is not named, or a good
    /// one is.
    #[tokio::test]
    async fn only_good_devices_stay_signed_in() {
        let db = shared().await;
        db.person(OTHER).await;
        db.share(OTHER, "g2", TvShareState::Pending).await;

        session(&db, "s-owner", OWNER).await;
        session(&db, "s-friend", FRIEND).await;
        device(&db, "owner-tv", OWNER, None).await;
        device(&db, "owner-app", OWNER, Some("s-owner")).await;
        device(&db, "friend-tv", FRIEND, None).await;
        device(&db, "friend-app", FRIEND, Some("s-friend")).await;
        device(&db, "old-app", FRIEND, Some("s-gone")).await;
        device(&db, "invited-tv", OTHER, None).await;
        device(&db, "unreported-app", FRIEND, Some("s-gone-2")).await;

        let reported: Vec<String> = [
            "gone",
            "owner-tv",
            "owner-app",
            "friend-tv",
            "friend-app",
            "old-app",
            "invited-tv",
            "gone",
        ]
        .map(str::to_string)
        .to_vec();
        let ask = || async {
            let server = db.fetch_tv_server(SERVER).await.unwrap();
            let shares = db.fetch_tv_shares_by_server(SERVER).await.unwrap();
            signed_out_devices(&db, &server, &shares, &reported)
                .await
                .unwrap()
        };
        assert_eq!(ask().await, ["gone", "old-app", "invited-tv"]);

        // The app's session ends
        db.delete_session("s-friend").await.unwrap();
        assert_eq!(ask().await, ["gone", "friend-app", "old-app", "invited-tv"]);

        // The share ends
        assert!(db.end_tv_share(SERVER, FRIEND).await.unwrap());
        assert_eq!(
            ask().await,
            ["gone", "friend-tv", "friend-app", "old-app", "invited-tv"]
        );

        let server = db.fetch_tv_server(SERVER).await.unwrap();
        assert!(signed_out_devices(&db, &server, &[], &[])
            .await
            .unwrap()
            .is_empty());
    }
}
