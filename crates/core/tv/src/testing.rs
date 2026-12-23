//! Rows and a throwaway database for this crate's tests

use std::{
    ops::Deref,
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use revolt_config::FeaturesTv;
use revolt_database::{
    test_teardown::TestDatabaseGuard, Account, Database, DatabaseInfo, DeletionInfo,
    EmailVerification, TvServer, TvServerState, TvShare, TvShareKey, TvShareState, User,
};

pub const SERVER: &str = "01TVSERVER0000000000000000";
pub const OWNER: &str = "01TVOWNER00000000000000000";
pub const FRIEND: &str = "01TVFRIEND0000000000000000";
pub const OTHER: &str = "01TVOTHER00000000000000000";

static NEXT_DB: AtomicU32 = AtomicU32::new(0);

/// A throwaway database on the driver `TEST_DB` names, dropped at the end
pub struct TestDb {
    db: Database,
    _guard: TestDatabaseGuard,
}

impl Deref for TestDb {
    type Target = Database;

    fn deref(&self) -> &Database {
        &self.db
    }
}

pub async fn test_db() -> TestDb {
    // Without it the tests would run on the configured database
    assert!(
        std::env::var("TEST_DB").is_ok(),
        "TEST_DB has to be REFERENCE or MONGODB"
    );

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let name = format!(
        "revolt_test_{}{:09}{}",
        std::process::id(),
        nanos,
        NEXT_DB.fetch_add(1, Ordering::SeqCst)
    );
    let db = DatabaseInfo::Test(name).connect().await.unwrap();
    let guard = TestDatabaseGuard::arm(&db).await;
    TestDb { db, _guard: guard }
}

impl TestDb {
    /// A user in good standing
    pub async fn person(&self, id: &str) {
        self.person_with(id, |_| {}, false, None).await;
    }

    /// A user changed by `edit`, with an account in this state
    pub async fn person_with(
        &self,
        id: &str,
        edit: impl FnOnce(&mut User),
        disabled: bool,
        deletion: Option<DeletionInfo>,
    ) {
        let mut user = user(id);
        edit(&mut user);
        self.insert_user(&user).await.unwrap();
        self.insert_account(id, disabled, deletion).await;
    }

    pub async fn insert_account(&self, id: &str, disabled: bool, deletion: Option<DeletionInfo>) {
        self.save_account(&Account {
            id: id.to_string(),
            email: format!("{id}@example.test"),
            email_normalised: format!("{id}@example.test"),
            password: "hash".to_string(),
            disabled,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        })
        .await
        .unwrap();
        self.set_account_deletion(id, deletion).await.unwrap();
    }

    /// Remove the user and leave the account reusable by the next case
    pub async fn forget(&self, id: &str) {
        self.delete_user(id).await.unwrap();
    }

    /// Store a share in this state
    pub async fn share(&self, user: &str, grant: &str, state: TvShareState) {
        assert!(self
            .invite_tv_share(&TvShare {
                id: TvShareKey {
                    server: SERVER.to_string(),
                    user: user.to_string(),
                },
                grant_id: grant.to_string(),
                state: TvShareState::Pending,
                libraries: vec!["films".to_string()],
                created_at: 1,
                owes_removal: false,
                removed_in: None,
            })
            .await
            .unwrap());

        if state != TvShareState::Pending {
            self.accept_tv_share(SERVER, user).await.unwrap().unwrap();
        }
        if state == TvShareState::Removed {
            assert!(self.end_tv_share(SERVER, user).await.unwrap());
        }
    }
}

/// Settings with Sloga TV on for everyone
pub fn config() -> FeaturesTv {
    FeaturesTv {
        enabled: true,
        allowed_users: vec!["*".to_string()],
        code_key: "ab".repeat(32),
        ..Default::default()
    }
}

pub fn user(id: &str) -> User {
    User {
        id: id.to_string(),
        username: format!("name-{id}"),
        discriminator: "0001".to_string(),
        ..Default::default()
    }
}

pub fn server(id: &str, owner: &str) -> TvServer {
    TvServer {
        id: id.to_string(),
        owner_id: owner.to_string(),
        name: "Living room".to_string(),
        label: "abcdefgh".to_string(),
        credential_hash: "credential".to_string(),
        public_key: "key".to_string(),
        key_fingerprint: "print".to_string(),
        state: TvServerState::Active,
        desired_version: 0,
        desired_digest: String::new(),
        acked_version: 0,
        high_port: 23456,
        port: None,
        version: "1.0.0".to_string(),
        created_at: 1,
        last_seen: None,
        desired_ip: None,
        applied_ip: None,
        probe: None,
        dns_claimed_at: None,
        notices: vec![],
        problem: None,
        high_port_changed_at: None,
    }
}
