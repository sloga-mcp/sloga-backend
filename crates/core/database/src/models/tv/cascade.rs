use std::future::Future;

use revolt_models::v0::TvUpdateKind;
use revolt_result::{Error, Result};

use crate::{events::client::EventV1, now_ms, Database, TvNotice, TvNoticeKind, TvShareState};

// What an account action means for Sloga TV. Each of these does all of its
// steps, also when one of them fails, and then returns the first error. All of
// them are safe to repeat, and run whether or not the feature is on: for a user
// who has nothing here that is a few operations that match no row.

/// Run one of the functions below as part of an account action.
///
/// An error is logged, without saying whose account it was. It is returned
/// too, for the actions that can be repeated.
pub async fn tv_cascade(action: &str, cascade: impl Future<Output = Result<()>>) -> Result<()> {
    let result = cascade.await;
    if let Err(error) = &result {
        log::error!("tv: clean-up after {action} failed: {:?}", error.error_type);
    }
    result
}

/// End every share between two users, whichever of them owns the server
pub async fn tv_on_block(db: &Database, a: &str, b: &str) -> Result<()> {
    let mut steps = Steps::default();
    for (owner, viewer) in [(a, b), (b, a)] {
        let servers = steps.take(db.fetch_tv_server_ids_by_owner(owner).await);
        for server in servers.unwrap_or_default() {
            if steps.take(db.end_tv_share(&server, viewer).await) == Some(true) {
                notify(owner, TvUpdateKind::Shares, Some(&server)).await;
                notify(viewer, TvUpdateKind::Shares, Some(&server)).await;
            }
        }
    }
    steps.finish()
}

/// Sign out every TV and app of a user. Their servers stay linked, each with
/// a notice.
pub async fn tv_on_sign_out_everywhere(db: &Database, user_id: &str) -> Result<()> {
    let mut steps = Steps::default();
    // Pairings first: an approved one can still turn into a device
    steps.take(db.delete_tv_pairings_for_user(user_id).await);
    if steps.take(db.delete_tv_devices_by_user(user_id).await) > Some(0) {
        notify(user_id, TvUpdateKind::Devices, None).await;
    }
    steps.take(db.delete_tv_requests_for_user(user_id).await);
    put_notices(db, user_id, TvNoticeKind::SignedOutEverywhere, &mut steps).await;
    steps.finish()
}

/// Leave a notice on every server of a user. Nothing is signed out.
pub async fn tv_on_password_changed(db: &Database, user_id: &str) -> Result<()> {
    let mut steps = Steps::default();
    put_notices(db, user_id, TvNoticeKind::PasswordChanged, &mut steps).await;
    steps.finish()
}

/// Unlink every server of a user, end their shares and delete the rest
pub async fn tv_on_user_deleted(db: &Database, user_id: &str) -> Result<()> {
    let mut steps = Steps::default();
    // Pairings first: an approved one can still turn into a server or device
    steps.take(db.delete_tv_pairings_for_user(user_id).await);

    let servers = steps.take(db.fetch_tv_server_ids_by_owner(user_id).await);
    for server in servers.unwrap_or_default() {
        if steps.take(tv_unlink_server(db, &server).await) == Some(true) {
            // Only the notification needs the whole rows, so it is left out
            // when they cannot be read
            for share in db
                .fetch_tv_shares_by_server(&server)
                .await
                .unwrap_or_default()
            {
                let kind = match share.state {
                    TvShareState::Accepted => TvUpdateKind::Servers,
                    TvShareState::Pending => TvUpdateKind::Shares,
                    TvShareState::Removed => continue,
                };
                notify(&share.id.user, kind, Some(&server)).await;
            }
        }
    }

    let shares = steps.take(db.fetch_tv_share_keys_by_user(user_id).await);
    for share in shares.unwrap_or_default() {
        if steps.take(db.end_tv_share(&share.server, &share.user).await) == Some(true) {
            if let Ok(server) = db.fetch_tv_server(&share.server).await {
                notify(&server.owner_id, TvUpdateKind::Shares, Some(&server.id)).await;
            }
        }
    }

    steps.take(db.delete_tv_devices_by_user(user_id).await);
    steps.take(db.delete_tv_requests_for_user(user_id).await);
    steps.finish()
}

/// Unlink a server. False when it already was, or does not exist.
///
/// Its row, shares and requests stay until the server has cleaned up. Telling
/// people about it is up to the caller.
pub async fn tv_unlink_server(db: &Database, server_id: &str) -> Result<bool> {
    db.unlink_tv_server(server_id).await
}

/// Keeps the first error of several steps
#[derive(Default)]
struct Steps {
    failed: Option<Error>,
}

impl Steps {
    /// The value of a step that worked
    fn take<T>(&mut self, step: Result<T>) -> Option<T> {
        match step {
            Ok(value) => Some(value),
            Err(error) => {
                self.failed.get_or_insert(error);
                None
            }
        }
    }

    fn finish(self) -> Result<()> {
        self.failed.map_or(Ok(()), Err)
    }
}

async fn put_notices(db: &Database, user_id: &str, kind: TvNoticeKind, steps: &mut Steps) {
    let servers = steps.take(db.fetch_tv_server_ids_by_owner(user_id).await);
    for server in servers.unwrap_or_default() {
        let notice = TvNotice { kind, at: now_ms() };
        if steps
            .take(db.put_tv_notice(&server, &notice).await)
            .is_some()
        {
            notify(user_id, TvUpdateKind::Servers, Some(&server)).await;
        }
    }
}

/// Tell a user to fetch something again
async fn notify(user_id: &str, kind: TvUpdateKind, server_id: Option<&str>) {
    #[cfg(test)]
    tests::record(user_id, &kind, server_id);

    EventV1::TvUpdate {
        kind,
        server_id: server_id.map(str::to_string),
    }
    .private(user_id.to_string())
    .await;
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, future::Future};

    use super::{
        tv_on_block, tv_on_password_changed, tv_on_sign_out_everywhere, tv_on_user_deleted,
        tv_unlink_server, TvUpdateKind,
    };
    use crate::{
        now_ms, Database, RelationshipStatus, TvDevice, TvDeviceKind, TvNotice, TvNoticeKind,
        TvPairing, TvPairingKind, TvPairingState, TvProbe, TvRequest, TvRequestKind, TvServer,
        TvServerState, TvShare, TvShareKey, TvShareState, User,
    };

    // What `notify` sent inside `capture`. Task-local, so tests running at the
    // same time never see each other's events.
    tokio::task_local! {
        static SENT: RefCell<Vec<String>>;
    }

    pub(super) fn record(user_id: &str, kind: &TvUpdateKind, server_id: Option<&str>) {
        let _ = SENT.try_with(|sent| {
            let server = server_id.unwrap_or("-");
            sent.borrow_mut()
                .push(format!("{user_id} {kind:?} {server}"))
        });
    }

    /// Run `run` and return what it sent as "user kind server", sorted
    async fn capture<T>(run: impl Future<Output = T>) -> (T, Vec<String>) {
        SENT.scope(RefCell::default(), async move {
            let output = run.await;
            let mut sent = SENT.with(|sent| sent.take());
            sent.sort();
            (output, sent)
        })
        .await
    }

    async fn install_indexes(db: &Database) {
        match db {
            Database::Reference(_) => {}
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                crate::models::admin_migrations::create_tv_indexes(&mongo.db())
                    .await
                    .expect("failed to create the indexes")
            }
        }
    }

    fn server(id: &str, owner: &str) -> TvServer {
        TvServer {
            id: id.to_string(),
            owner_id: owner.to_string(),
            name: format!("Server {id}"),
            label: format!("label-{id}"),
            credential_hash: format!("credential-{id}"),
            public_key: format!("key-{id}"),
            key_fingerprint: format!("fingerprint-{id}"),
            state: TvServerState::Active,
            desired_version: 5,
            desired_digest: "digest".to_string(),
            acked_version: 5,
            high_port: 20_001,
            port: Some(443),
            version: "1.0.0".to_string(),
            created_at: 1_000,
            last_seen: Some(2_000),
            desired_ip: Some("203.0.113.7".to_string()),
            applied_ip: Some("203.0.113.7".to_string()),
            probe: Some(TvProbe {
                ip: "203.0.113.7".to_string(),
                port: 443,
                ok: true,
                checked_at: 1_500,
                failures: 0,
                next_at: 2_500,
            }),
            dns_claimed_at: None,
            notices: vec![TvNotice {
                kind: TvNoticeKind::NetworkChanged,
                at: 1_700,
            }],
            problem: None,
            high_port_changed_at: None,
            replaced_at: None,
            replaced_credentials: vec![],
        }
    }

    async fn share(db: &Database, server: &str, user: &str, accepted: bool) {
        let share = TvShare {
            id: TvShareKey {
                server: server.to_string(),
                user: user.to_string(),
            },
            grant_id: format!("grant-{server}-{user}"),
            state: TvShareState::Pending,
            libraries: vec!["films".to_string()],
            created_at: 1_000,
            owes_removal: false,
            removed_in: None,
        };
        assert!(db.invite_tv_share(&share).await.unwrap());
        if accepted {
            let share = db.accept_tv_share(server, user).await.unwrap();
            assert!(share.is_some());
        }
    }

    fn device(id: &str, user: &str, kind: TvDeviceKind) -> TvDevice {
        let own = Some(format!("secret-{id}"));
        let (credential_hash, session_id) = match kind {
            TvDeviceKind::Tv => (own, None),
            TvDeviceKind::App => (None, own),
        };
        TvDevice {
            id: id.to_string(),
            user_id: user.to_string(),
            kind,
            credential_hash,
            session_id,
            name: "Living room".to_string(),
            created_at: 1_000,
            last_seen: 2_000,
        }
    }

    fn request(id: &str, server: &str, user: &str) -> TvRequest {
        let now = now_ms();
        TvRequest {
            id: id.to_string(),
            server_id: server.to_string(),
            kind: TvRequestKind::ApproveCode,
            user_id: user.to_string(),
            grant_id: "grant".to_string(),
            device_id: "device".to_string(),
            device_name: "Living room".to_string(),
            code: "123456".to_string(),
            secret_hash: "secret".to_string(),
            outcome: None,
            sessions: None,
            libraries: None,
            created_at: now,
            expires_at: now + 600_000,
        }
    }

    /// Approved by `user`, or still waiting
    fn pairing(id: &str, kind: TvPairingKind, user: Option<&str>) -> TvPairing {
        let now = now_ms();
        TvPairing {
            id: id.to_string(),
            kind,
            state: match user {
                Some(_) => TvPairingState::Approved,
                None => TvPairingState::Waiting,
            },
            code_hash: format!("code-{id}"),
            poll_secret_hash: format!("poll-{id}"),
            device_name: "Living room".to_string(),
            country: None,
            ip_hash: "network".to_string(),
            public_key: None,
            name: None,
            approved_by: user.map(str::to_string),
            approved_session: None,
            replaces: None,
            created_at: now,
            expires_at: now + 600_000,
        }
    }

    /// Everything stored for three people:
    ///
    /// | server | owner | viewers |
    /// |---|---|---|
    /// | `a1` | alice | bob, carol |
    /// | `a2` | alice | bob (invited) |
    /// | `b1` | bob | alice |
    /// | `c1` | carol | alice (invited), bob |
    #[derive(Debug, Clone, PartialEq)]
    struct World {
        servers: Vec<TvServer>,
        shares: Vec<TvShare>,
        requests: Vec<TvRequest>,
        pairings: Vec<TvPairing>,
        devices: Vec<TvDevice>,
    }

    const SERVERS: [&str; 4] = ["a1", "a2", "b1", "c1"];
    const REQUESTS: [&str; 4] = ["alice-r1", "alice-r2", "bob-r1", "carol-r1"];
    const PAIRINGS: [&str; 4] = ["alice-p1", "alice-p2", "bob-p1", "nobody-p1"];
    const DEVICES: [&str; 4] = ["alice-d1", "alice-d2", "bob-d1", "carol-d1"];

    impl World {
        async fn create(db: &Database) -> World {
            install_indexes(db).await;
            for (id, owner) in [
                ("a1", "alice"),
                ("a2", "alice"),
                ("b1", "bob"),
                ("c1", "carol"),
            ] {
                assert!(db.insert_tv_server(&server(id, owner)).await.unwrap());
            }
            for (server, user, accepted) in [
                ("a1", "bob", true),
                ("a1", "carol", true),
                ("a2", "bob", false),
                ("b1", "alice", true),
                ("c1", "alice", false),
                ("c1", "bob", true),
            ] {
                share(db, server, user, accepted).await;
            }
            for (id, server, user) in [
                ("alice-r1", "a1", "alice"),
                ("alice-r2", "b1", "alice"),
                ("bob-r1", "a1", "bob"),
                ("carol-r1", "c1", "carol"),
            ] {
                db.insert_tv_request(&request(id, server, user))
                    .await
                    .unwrap();
            }
            for (id, kind, user) in [
                ("alice-p1", TvPairingKind::Server, Some("alice")),
                ("alice-p2", TvPairingKind::Tv, Some("alice")),
                ("bob-p1", TvPairingKind::Tv, Some("bob")),
                ("nobody-p1", TvPairingKind::Tv, None),
            ] {
                let pairing = pairing(id, kind, user);
                assert!(db.insert_tv_pairing(&pairing).await.unwrap());
            }
            for (id, user, kind) in [
                ("alice-d1", "alice", TvDeviceKind::Tv),
                ("alice-d2", "alice", TvDeviceKind::App),
                ("bob-d1", "bob", TvDeviceKind::Tv),
                ("carol-d1", "carol", TvDeviceKind::App),
            ] {
                let device = device(id, user, kind);
                assert!(db.insert_tv_device(&device).await.unwrap());
            }

            let world = World::read(db).await;
            assert_eq!(
                (
                    world.servers.len(),
                    world.shares.len(),
                    world.requests.len(),
                    world.pairings.len(),
                    world.devices.len(),
                ),
                (4, 6, 4, 4, 4),
                "the control: every row is stored"
            );
            world
        }

        async fn read(db: &Database) -> World {
            let mut world = World {
                servers: db.fetch_all_tv_servers().await.unwrap(),
                shares: vec![],
                requests: vec![],
                pairings: vec![],
                devices: db
                    .fetch_tv_devices(&DEVICES.map(str::to_string))
                    .await
                    .unwrap(),
            };
            for id in SERVERS {
                let shares = db.fetch_tv_shares_by_server(id).await.unwrap();
                world.shares.extend(shares);
            }
            for id in REQUESTS {
                world
                    .requests
                    .extend(db.fetch_tv_request(id).await.unwrap());
            }
            for id in PAIRINGS {
                let pairing = db.fetch_tv_pairing(id, now_ms()).await.unwrap();
                world.pairings.extend(pairing);
            }
            world
        }

        /// The same, with the time of every notice that is no older than
        /// `since` set to `since`
        async fn read_with_notices(db: &Database, since: i64) -> World {
            let mut world = World::read(db).await;
            let now = now_ms();
            for notice in world.servers.iter_mut().flat_map(|row| &mut row.notices) {
                assert!(notice.at <= now);
                notice.at = notice.at.min(since);
            }
            world
        }

        fn end_share(&mut self, server: &str, user: &str) {
            self.shares.retain_mut(|row| {
                if row.id.server != server || row.id.user != user {
                    return true;
                }
                let accepted = row.state == TvShareState::Accepted;
                if accepted {
                    row.state = TvShareState::Removed;
                    row.owes_removal = true;
                }
                accepted
            });
        }

        fn unlink(&mut self, id: &str) {
            for row in self.servers.iter_mut().filter(|row| row.id == id) {
                row.state = TvServerState::Deleting;
                row.desired_version += 1;
                row.desired_digest.clear();
                row.desired_ip = None;
                row.probe = None;
            }
        }

        fn put_notice(&mut self, id: &str, kind: TvNoticeKind, at: i64) {
            for row in self.servers.iter_mut().filter(|row| row.id == id) {
                row.notices.push(TvNotice { kind, at });
            }
        }
    }

    /// The cascades that are about one user
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Cascade {
        SignOutEverywhere,
        PasswordChanged,
        UserDeleted,
    }

    impl Cascade {
        async fn run(self, db: &Database, user: &str) -> revolt_result::Result<()> {
            match self {
                Cascade::SignOutEverywhere => tv_on_sign_out_everywhere(db, user).await,
                Cascade::PasswordChanged => tv_on_password_changed(db, user).await,
                Cascade::UserDeleted => tv_on_user_deleted(db, user).await,
            }
        }

        /// The collections it writes to, in that order
        fn steps(self) -> &'static [&'static str] {
            match self {
                Cascade::SignOutEverywhere => {
                    &["tv_pairings", "tv_devices", "tv_requests", "tv_servers"]
                }
                Cascade::PasswordChanged => &["tv_servers"],
                Cascade::UserDeleted => &[
                    "tv_pairings",
                    "tv_servers",
                    "tv_shares",
                    "tv_devices",
                    "tv_requests",
                ],
            }
        }

        /// What the step on one collection does for alice
        fn apply(self, step: &str, world: &mut World, now: i64) {
            match (step, self) {
                ("tv_pairings", _) => world
                    .pairings
                    .retain(|row| row.approved_by.as_deref() != Some("alice")),
                ("tv_devices", _) => world.devices.retain(|row| row.user_id != "alice"),
                ("tv_requests", _) => world.requests.retain(|row| row.user_id != "alice"),
                ("tv_shares", _) => {
                    world.end_share("b1", "alice");
                    world.end_share("c1", "alice");
                }
                ("tv_servers", Cascade::UserDeleted) => {
                    world.unlink("a1");
                    world.unlink("a2");
                }
                ("tv_servers", _) => {
                    let kind = match self {
                        Cascade::PasswordChanged => TvNoticeKind::PasswordChanged,
                        _ => TvNoticeKind::SignedOutEverywhere,
                    };
                    world.put_notice("a1", kind, now);
                    world.put_notice("a2", kind, now);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Run it for alice twice: all of its steps are done, and nothing else;
    /// the second run changes nothing. `sent` is what each run sends.
    async fn does_it_all_once(db: &Database, cascade: Cascade, sent: [&[&str]; 2]) {
        let mut expected = World::create(db).await;
        let since = now_ms();
        for step in cascade.steps() {
            cascade.apply(step, &mut expected, since);
        }
        for sent_now in sent {
            let (result, events) = capture(cascade.run(db, "alice")).await;
            result.unwrap();
            assert_eq!(events, sent_now, "{cascade:?}");
            let stored = World::read_with_notices(db, since).await;
            assert_eq!(stored, expected, "{cascade:?}");
        }
    }

    #[tokio::test]
    async fn signing_out_everywhere_signs_out_every_device() {
        database_test!(|db| async move {
            let notices = ["alice Servers a1", "alice Servers a2"];
            let mut first = vec!["alice Devices -"];
            first.extend(notices);
            does_it_all_once(&db, Cascade::SignOutEverywhere, [&first, &notices]).await;
        });
    }

    #[tokio::test]
    async fn a_new_password_only_leaves_a_notice() {
        database_test!(|db| async move {
            let notices = ["alice Servers a1", "alice Servers a2"];
            does_it_all_once(&db, Cascade::PasswordChanged, [&notices, &notices]).await;
        });
    }

    #[tokio::test]
    async fn deleting_a_user_unlinks_their_servers_and_ends_their_shares() {
        database_test!(|db| async move {
            let sent = [
                // To viewers and invited people for a1 and a2, to the owners
                // for b1 and c1
                "bob Servers a1",
                "bob Shares a2",
                "bob Shares b1",
                "carol Servers a1",
                "carol Shares c1",
            ];
            does_it_all_once(&db, Cascade::UserDeleted, [&sent, &[]]).await;
        });
    }

    #[tokio::test]
    async fn a_block_ends_the_shares_in_both_directions() {
        database_test!(|db| async move {
            let mut expected = World::create(&db).await;
            for (server, user) in [("a1", "bob"), ("a2", "bob"), ("b1", "alice")] {
                expected.end_share(server, user);
            }
            let sent = [
                "alice Shares a1",
                "alice Shares a2",
                "alice Shares b1",
                "bob Shares a1",
                "bob Shares a2",
                "bob Shares b1",
            ];

            let (result, events) = capture(tv_on_block(&db, "alice", "bob")).await;
            result.unwrap();
            assert_eq!(events, sent);
            assert_eq!(World::read(&db).await, expected);

            for (a, b) in [("alice", "bob"), ("bob", "alice")] {
                let (result, events) = capture(tv_on_block(&db, a, b)).await;
                result.unwrap();
                assert!(events.is_empty(), "{events:?}");
                assert_eq!(World::read(&db).await, expected);
            }
        });
    }

    /// An invite that still owes the removal of an earlier share stays as a
    /// removed share
    #[tokio::test]
    async fn a_block_keeps_a_removal_the_server_has_not_confirmed() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            db.insert_tv_server(&server("a1", "alice")).await.unwrap();
            share(&db, "a1", "bob", true).await;
            assert!(db.end_tv_share("a1", "bob").await.unwrap());
            share(&db, "a1", "bob", false).await;

            tv_on_block(&db, "bob", "alice").await.unwrap();
            let stored = db.fetch_tv_share("a1", "bob").await.unwrap().unwrap();
            assert_eq!(stored.state, TvShareState::Removed);
            assert!(stored.owes_removal);
        });
    }

    #[tokio::test]
    async fn unlinking_a_server_leaves_its_rows_until_it_has_cleaned_up() {
        database_test!(|db| async move {
            let mut expected = World::create(&db).await;
            assert!(!tv_unlink_server(&db, "missing").await.unwrap());
            assert_eq!(World::read(&db).await, expected);

            expected.unlink("a1");
            assert!(tv_unlink_server(&db, "a1").await.unwrap());
            assert_eq!(World::read(&db).await, expected);
            assert!(!tv_unlink_server(&db, "a1").await.unwrap());
            assert_eq!(World::read(&db).await, expected);
        });
    }

    #[tokio::test]
    async fn a_user_with_nothing_here_changes_nothing() {
        database_test!(|db| async move {
            let expected = World::create(&db).await;
            let (_, events) = capture(async {
                for cascade in [
                    Cascade::SignOutEverywhere,
                    Cascade::PasswordChanged,
                    Cascade::UserDeleted,
                ] {
                    cascade.run(&db, "dave").await.unwrap();
                }
                tv_on_block(&db, "dave", "alice").await.unwrap();
                tv_on_block(&db, "bob", "dave").await.unwrap();
            })
            .await;
            assert!(events.is_empty(), "{events:?}");
            assert_eq!(World::read(&db).await, expected);
        });
    }

    /// The two ways a block is made: by someone who is not blocked yet, and by
    /// someone who is
    #[tokio::test]
    async fn blocking_someone_ends_the_shares() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let mut ann = User::create(&db, "Ann".to_string(), None, None)
                .await
                .unwrap();
            let mut ben = User::create(&db, "Ben".to_string(), None, None)
                .await
                .unwrap();
            db.insert_tv_server(&server("a1", &ann.id)).await.unwrap();
            db.insert_tv_server(&server("b1", &ben.id)).await.unwrap();

            for ann_blocks in [true, false] {
                share(&db, "a1", &ben.id, true).await;
                share(&db, "b1", &ann.id, true).await;
                if ann_blocks {
                    ann.block_user(&db, &mut ben).await.unwrap();
                } else {
                    let status = ben.relationship_with(&ann.id);
                    assert_eq!(status, RelationshipStatus::BlockedOther, "the control");
                    ben.block_user(&db, &mut ann).await.unwrap();
                }
                for (server, user) in [("a1", &ben.id), ("b1", &ann.id)] {
                    let stored = db.fetch_tv_share(server, user).await.unwrap().unwrap();
                    assert_eq!(stored.state, TvShareState::Removed, "{ann_blocks} {server}");
                }
            }
        });
    }

    #[tokio::test]
    async fn deleting_an_account_cleans_up_here_too() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let mut ann = User::create(&db, "Ann".to_string(), None, None)
                .await
                .unwrap();
            db.insert_tv_server(&server("a1", &ann.id)).await.unwrap();
            db.insert_tv_server(&server("b1", "bob")).await.unwrap();
            share(&db, "b1", &ann.id, true).await;
            db.insert_tv_device(&device("d1", &ann.id, TvDeviceKind::Tv))
                .await
                .unwrap();

            ann.delete(&db).await.unwrap();

            let state = |id| {
                let db = db.clone();
                async move { db.fetch_tv_server(id).await.unwrap().state }
            };
            assert_eq!(state("a1").await, TvServerState::Deleting);
            assert_eq!(state("b1").await, TvServerState::Active);
            let stored = db.fetch_tv_share("b1", &ann.id).await.unwrap().unwrap();
            assert_eq!(stored.state, TvShareState::Removed);
            assert_eq!(db.fetch_tv_device("d1").await.unwrap(), None);
        });
    }

    /// Failures are made on MongoDB only; nothing can fail in the reference
    /// driver
    #[cfg(feature = "mongodb")]
    mod failures {
        use bson::{Bson, Document};
        use revolt_result::ErrorType;

        use super::*;
        use crate::MongoDb;

        /// Put a view in place of a collection: it reads the same, and every
        /// write to it fails
        async fn make_read_only(mongo: &MongoDb, col: &str) {
            let db = mongo.db();
            rename(mongo, col, &format!("kept_{col}")).await;
            db.run_command(doc! {
                "create": col,
                "viewOn": format!("kept_{col}"),
                "pipeline": [],
            })
            .await
            .unwrap();
        }

        async fn make_writable(mongo: &MongoDb, col: &str) {
            mongo.col::<Document>(col).drop().await.unwrap();
            rename(mongo, &format!("kept_{col}"), col).await;
        }

        async fn rename(mongo: &MongoDb, from: &str, to: &str) {
            let db = mongo.db();
            mongo
                .database("admin")
                .run_command(doc! {
                    "renameCollection": format!("{}.{from}", db.name()),
                    "to": format!("{}.{to}", db.name()),
                })
                .await
                .unwrap();
        }

        async fn set(mongo: &MongoDb, col: &str, id: impl Into<Bson>, field: &str, value: Bson) {
            let result = mongo
                .col::<Document>(col)
                .update_one(doc! { "_id": id.into() }, doc! { "$set": { field: value } })
                .await
                .unwrap();
            assert_eq!(result.modified_count, 1, "{col}");
        }

        async fn get(mongo: &MongoDb, col: &str, id: impl Into<Bson>) -> Option<Document> {
            mongo
                .col::<Document>(col)
                .find_one(doc! { "_id": id.into() })
                .await
                .unwrap()
        }

        fn share_key(server: &str, user: &str) -> Document {
            doc! { "server": server, "user": user }
        }

        /// The collection an error is about
        fn failed_on(result: revolt_result::Result<()>) -> String {
            match result.unwrap_err().error_type {
                ErrorType::DatabaseError { collection, .. } => collection,
                other => panic!("{other:?}"),
            }
        }

        /// With one or two steps failing, all the others are done, the first
        /// error comes back, and a later run does the rest
        #[tokio::test]
        async fn a_failing_step_does_not_stop_the_others() {
            database_test!(|db| async move {
                let Database::MongoDb(mongo) = &db else {
                    return;
                };
                for cascade in [Cascade::SignOutEverywhere, Cascade::UserDeleted] {
                    let steps = cascade.steps();
                    let mut cases: Vec<Vec<&str>> = steps.iter().map(|step| vec![*step]).collect();
                    cases.extend(steps.windows(2).map(|pair| pair.to_vec()));

                    for broken in cases {
                        db.drop_database().await;
                        let mut expected = World::create(&db).await;
                        for col in &broken {
                            make_read_only(mongo, col).await;
                        }

                        let since = now_ms();
                        for step in steps.iter().filter(|step| !broken.contains(step)) {
                            cascade.apply(step, &mut expected, since);
                        }
                        let result = cascade.run(&db, "alice").await;
                        let case = format!("{cascade:?} without {broken:?}");
                        assert_eq!(failed_on(result), broken[0], "{case}");
                        let stored = World::read_with_notices(&db, since).await;
                        assert_eq!(stored, expected, "{case}");

                        for col in &broken {
                            make_writable(mongo, col).await;
                            cascade.apply(col, &mut expected, since);
                        }
                        cascade.run(&db, "alice").await.unwrap();
                        let stored = World::read_with_notices(&db, since).await;
                        assert_eq!(stored, expected, "{case}, repeated");
                    }
                }
            });
        }

        /// The same within one step: a server that cannot be changed is not in
        /// the way of the next one
        #[tokio::test]
        async fn a_failing_server_does_not_stop_the_others() {
            database_test!(|db| async move {
                let Database::MongoDb(mongo) = &db else {
                    return;
                };
                World::create(&db).await;
                set(mongo, "tv_servers", "a1", "notices", "text".into()).await;
                set(mongo, "tv_servers", "a1", "desired_version", "text".into()).await;

                assert_eq!(
                    failed_on(tv_on_password_changed(&db, "alice").await),
                    "tv_servers"
                );
                let server = db.fetch_tv_server("a2").await.unwrap();
                assert_eq!(server.notices.len(), 2);

                assert_eq!(
                    failed_on(tv_on_user_deleted(&db, "alice").await),
                    "tv_servers"
                );
                let server = db.fetch_tv_server("a2").await.unwrap();
                assert_eq!(server.state, TvServerState::Deleting);
                let share = db.fetch_tv_share("b1", "alice").await.unwrap().unwrap();
                assert_eq!(share.state, TvShareState::Removed);
            });
        }

        /// One direction of a block that fails is not in the way of the other
        #[tokio::test]
        async fn a_failing_direction_of_a_block_does_not_stop_the_other() {
            database_test!(|db| async move {
                let Database::MongoDb(mongo) = &db else {
                    return;
                };
                World::create(&db).await;
                // The ids of alice's servers can no longer be read
                mongo
                    .col::<Document>("tv_servers")
                    .insert_one(doc! {
                        "_id": 5,
                        "owner_id": "alice",
                        "label": "label-5",
                        "credential_hash": "credential-5",
                    })
                    .await
                    .unwrap();

                for (a, b, server, viewer) in [
                    ("alice", "bob", "b1", "alice"),
                    ("carol", "alice", "c1", "alice"),
                ] {
                    assert_eq!(failed_on(tv_on_block(&db, a, b).await), "tv_servers");
                    let share = db.fetch_tv_share(server, viewer).await.unwrap();
                    assert!(
                        share.is_none_or(|share| share.state == TvShareState::Removed),
                        "{server}"
                    );
                }
                let share = db.fetch_tv_share("a1", "bob").await.unwrap().unwrap();
                assert_eq!(share.state, TvShareState::Accepted, "the control");
            });
        }

        /// Rows that do not decode are cleaned up like the others
        #[tokio::test]
        async fn unreadable_rows_are_cleaned_up() {
            database_test!(|db| async move {
                let Database::MongoDb(mongo) = &db else {
                    return;
                };
                let spoil = || async {
                    db.drop_database().await;
                    World::create(&db).await;
                    let text = || Bson::from("text");
                    for id in ["a1", "b1"] {
                        set(mongo, "tv_servers", id, "high_port", text()).await;
                    }
                    for (server, user) in [("a1", "bob"), ("b1", "alice")] {
                        let key = share_key(server, user);
                        set(mongo, "tv_shares", key, "created_at", text()).await;
                    }
                    set(mongo, "tv_pairings", "alice-p1", "created_at", text()).await;
                    set(mongo, "tv_devices", "alice-d1", "created_at", text()).await;
                    set(mongo, "tv_requests", "alice-r1", "created_at", text()).await;
                    assert!(db.fetch_tv_server("a1").await.is_err());
                    assert!(db.fetch_tv_share("b1", "alice").await.is_err());
                    assert!(db.fetch_tv_device("alice-d1").await.is_err());
                };
                let state = |col: &'static str, id: Bson| async move {
                    let row = get(mongo, col, id).await.unwrap();
                    row.get_str("state").unwrap().to_string()
                };

                spoil().await;
                tv_on_block(&db, "alice", "bob").await.unwrap();
                for (server, user) in [("a1", "bob"), ("b1", "alice")] {
                    let key = share_key(server, user);
                    assert_eq!(state("tv_shares", key.into()).await, "removed", "{server}");
                }

                spoil().await;
                tv_on_sign_out_everywhere(&db, "alice").await.unwrap();
                tv_on_password_changed(&db, "alice").await.unwrap();
                for id in ["a1", "a2"] {
                    let row = get(mongo, "tv_servers", id).await.unwrap();
                    assert_eq!(row.get_array("notices").unwrap().len(), 3, "{id}");
                }
                for (col, id) in [
                    ("tv_pairings", "alice-p1"),
                    ("tv_devices", "alice-d1"),
                    ("tv_requests", "alice-r1"),
                ] {
                    assert_eq!(get(mongo, col, id).await, None, "{col}");
                }

                spoil().await;
                tv_on_user_deleted(&db, "alice").await.unwrap();
                for id in ["a1", "a2"] {
                    assert_eq!(state("tv_servers", id.into()).await, "deleting", "{id}");
                }
                let key = share_key("b1", "alice");
                assert_eq!(state("tv_shares", key.into()).await, "removed");
                assert_eq!(
                    get(mongo, "tv_shares", share_key("c1", "alice")).await,
                    None
                );
                for (col, id) in [
                    ("tv_pairings", "alice-p1"),
                    ("tv_devices", "alice-d1"),
                    ("tv_requests", "alice-r1"),
                ] {
                    assert_eq!(get(mongo, col, id).await, None, "{col}");
                }
            });
        }

        /// A block stands although nothing could be cleaned up
        #[tokio::test]
        async fn a_block_goes_through_when_the_clean_up_fails() {
            database_test!(|db| async move {
                let Database::MongoDb(mongo) = &db else {
                    return;
                };
                install_indexes(&db).await;
                let mut ann = User::create(&db, "Ann".to_string(), None, None)
                    .await
                    .unwrap();
                let mut ben = User::create(&db, "Ben".to_string(), None, None)
                    .await
                    .unwrap();
                db.insert_tv_server(&server("a1", &ann.id)).await.unwrap();
                share(&db, "a1", &ben.id, true).await;
                for col in ["tv_servers", "tv_shares"] {
                    make_read_only(mongo, col).await;
                }
                assert!(tv_on_block(&db, &ann.id, &ben.id).await.is_err());

                ann.block_user(&db, &mut ben).await.unwrap();
                let stored = db.fetch_user(&ann.id).await.unwrap();
                assert_eq!(
                    stored.relationship_with(&ben.id),
                    RelationshipStatus::Blocked
                );
            });
        }

        /// A failed clean-up ends the deletion before the user is marked as
        /// deleted. Deleting the user again does what is left.
        #[tokio::test]
        async fn a_deletion_can_be_repeated_when_the_clean_up_fails() {
            database_test!(|db| async move {
                let Database::MongoDb(mongo) = &db else {
                    return;
                };
                install_indexes(&db).await;
                for broken in Cascade::UserDeleted.steps() {
                    let mut ann = User::create(&db, "Ann".to_string(), None, None)
                        .await
                        .unwrap();
                    let own = format!("own-{broken}");
                    let shared = format!("shared-{broken}");
                    let (tv, asked, code) = (
                        format!("device-{broken}"),
                        format!("request-{broken}"),
                        format!("pairing-{broken}"),
                    );
                    db.insert_tv_server(&server(&own, &ann.id)).await.unwrap();
                    db.insert_tv_server(&server(&shared, "bob")).await.unwrap();
                    share(&db, &shared, &ann.id, true).await;
                    db.insert_tv_device(&device(&tv, &ann.id, TvDeviceKind::Tv))
                        .await
                        .unwrap();
                    db.insert_tv_request(&request(&asked, &shared, &ann.id))
                        .await
                        .unwrap();
                    db.insert_tv_pairing(&pairing(&code, TvPairingKind::Tv, Some(&ann.id)))
                        .await
                        .unwrap();

                    make_read_only(mongo, broken).await;
                    assert_eq!(failed_on(ann.delete(&db).await), *broken);
                    let mut stored = db.fetch_user(&ann.id).await.unwrap();
                    assert_eq!(stored.username, "Ann", "{broken}");

                    make_writable(mongo, broken).await;
                    stored.delete(&db).await.unwrap();
                    let stored = db.fetch_user(&ann.id).await.unwrap();
                    assert!(stored.username.starts_with("Deleted User"), "{broken}");

                    let stored = db.fetch_tv_server(&own).await.unwrap();
                    assert_eq!(stored.state, TvServerState::Deleting, "{broken}");
                    let stored = db.fetch_tv_share(&shared, &ann.id).await.unwrap();
                    assert_eq!(stored.unwrap().state, TvShareState::Removed, "{broken}");
                    assert_eq!(db.fetch_tv_device(&tv).await.unwrap(), None);
                    assert_eq!(db.fetch_tv_request(&asked).await.unwrap(), None);
                    let stored = db.fetch_tv_pairing(&code, now_ms()).await.unwrap();
                    assert_eq!(stored, None, "{broken}");
                }
            });
        }
    }
}
