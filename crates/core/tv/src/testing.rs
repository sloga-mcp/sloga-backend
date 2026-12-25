//! Rows, a throwaway database and a small web server for this crate's tests

use std::{
    ops::Deref,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use revolt_config::FeaturesTv;
use revolt_database::{
    test_teardown::TestDatabaseGuard, Account, Database, DatabaseInfo, DeletionInfo,
    EmailVerification, TvCertState, TvCertificate, TvServer, TvServerState, TvShare, TvShareKey,
    TvShareState, User,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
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
        replaced_at: None,
        replaced_credentials: vec![],
    }
}

/// A certificate row that waits to be worked on, for the server above
pub fn certificate(id: &str) -> TvCertificate {
    TvCertificate {
        id: id.to_string(),
        host: "abcdefgh.sloga.tv".to_string(),
        state: TvCertState::Queued,
        csr: "csr".to_string(),
        key_fingerprint: "print".to_string(),
        pending_csr: None,
        pending_key: None,
        pending_fingerprint: None,
        chain_pem: None,
        serial: None,
        not_after: None,
        renew_at: None,
        issued_at: None,
        counted_at: None,
        attempts: 0,
        next_attempt_at: 0,
        claimed_at: None,
    }
}

/// A request to a [`FakeHttp`]
pub struct FakeRequest {
    pub method: String,
    pub path: String,
    /// Address of the server it came to
    pub base: String,
    pub body: Vec<u8>,
    query: Vec<(String, String)>,
    /// Names in lowercase
    headers: Vec<(String, String)>,
}

impl FakeRequest {
    pub fn query(&self, name: &str) -> Option<String> {
        find(&self.query, name).map(str::to_string)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        find(&self.headers, name)
    }

    /// Read one request, `None` if it ends early
    async fn read(stream: &mut TcpStream, base: &str) -> Option<Self> {
        let mut data = vec![];
        let head_end = loop {
            if let Some(end) = data.windows(4).position(|end| end == b"\r\n\r\n") {
                break end;
            }
            if stream.read_buf(&mut data).await.ok()? == 0 {
                return None;
            }
        };

        let head = String::from_utf8(data[..head_end].to_vec()).ok()?;
        let mut lines = head.split("\r\n");
        let mut start = lines.next()?.split(' ');
        let method = start.next()?.to_string();
        let url = reqwest::Url::parse(&format!("{base}{}", start.next()?)).ok()?;
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
            .collect();

        // Real services insist on the length as well
        let length = match find(&headers, "content-length") {
            Some(length) => length.parse().ok()?,
            None if method == "POST" || method == "PATCH" => return None,
            None => 0,
        };
        let mut body = data.split_off(head_end + 4);
        while body.len() < length {
            if stream.read_buf(&mut body).await.ok()? == 0 {
                return None;
            }
        }

        Some(Self {
            method,
            path: url.path().to_string(),
            base: base.to_string(),
            body,
            query: url.query_pairs().into_owned().collect(),
            headers,
        })
    }
}

fn find<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// The answer of a [`FakeHttp`]
pub struct FakeAnswer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

impl FakeAnswer {
    pub fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![],
            body: body.to_string(),
        }
    }

    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self::text(status, &body.to_string()).with("content-type", "application/json".to_string())
    }

    pub fn with(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// A web server on this computer, one request per connection. Stops when
/// dropped.
pub struct FakeHttp {
    /// Where it listens, without a final slash
    pub url: String,
    task: JoinHandle<()>,
}

impl FakeHttp {
    pub async fn start(serve: impl Fn(FakeRequest) -> FakeAnswer + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let base = url.clone();
        let serve = Arc::new(serve);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (serve, base) = (serve.clone(), base.clone());
                tokio::spawn(async move {
                    let Some(request) = FakeRequest::read(&mut stream, &base).await else {
                        return;
                    };
                    let answer = serve(request);
                    let mut text = format!(
                        "HTTP/1.1 {} Answer\r\nconnection: close\r\ncontent-length: {}\r\n",
                        answer.status,
                        answer.body.len()
                    );
                    for (name, value) in &answer.headers {
                        text.push_str(&format!("{name}: {value}\r\n"));
                    }
                    text.push_str(&format!("\r\n{}", answer.body));
                    let _ = stream.write_all(text.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { url, task }
    }
}

impl Drop for FakeHttp {
    fn drop(&mut self) {
        self.task.abort();
    }
}
