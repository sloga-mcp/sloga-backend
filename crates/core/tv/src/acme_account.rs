//! The account at the certificate authority
//!
//! It is made once and by hand, with the program `tv-acme-account`, because
//! somebody has to accept the terms of the authority. What comes of it is a
//! file with the text for `acme_credentials`.
//!
//! That file holds the account's private key. The key appears nowhere else: not
//! in an error, a log line or `Debug` output.

use std::{
    fmt,
    fs::{self, File, Metadata},
    io::{self, Write},
    path::{Path, PathBuf},
};

use bytes::Bytes;
use instant_acme::{Account, BodyWrapper, HttpClient, NewAccount};
use reqwest::{ClientBuilder, Url};
use revolt_config::FeaturesTv;
use serde_json::Value;

use crate::acme::{AcmeIssuer, Http, IssueError};

/// ACME requests have to say what sends them
const USER_AGENT: &str = concat!("revolt-tv/", env!("CARGO_PKG_VERSION"));

/// Which account to make, and where to save it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRequest {
    /// The authority's ACME directory, exactly as in `acme_directory`
    pub directory: String,
    /// Whoever asks has read the terms of the authority and accepts them
    pub agree_to_terms: bool,
    /// A file that does not exist yet
    pub out: PathBuf,
}

/// Why there is no account
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountError {
    /// The directory is not an `https://` address
    NotHttps,
    /// There is no ACME directory at that address
    NoDirectory,
    /// The terms were not accepted. Their address, if the authority has any
    TermsNotAccepted(Option<String>),
    /// The file is there already
    Exists,
    /// The file cannot be made
    File(io::ErrorKind),
    /// Others could read the file
    NotPrivate,
    /// The authority cannot be reached or refused, so it made no account
    Authority(IssueError),
    /// The authority was asked and gave no clear answer, so there may be an
    /// account
    Unclear(IssueError),
    /// There is an account at this address, but its key could not be saved
    NotSaved {
        account: String,
        reason: io::ErrorKind,
    },
    /// What went wrong first, and then the file could not be removed
    FileLeft {
        path: PathBuf,
        reason: io::ErrorKind,
        because: Box<AccountError>,
    },
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHttps => f.write_str("The directory has to be an https:// address."),
            Self::NoDirectory => f.write_str("There is no ACME directory at that address."),
            Self::TermsNotAccepted(terms) => {
                match terms {
                    Some(terms) => writeln!(f, "The terms of this authority: {terms}")?,
                    None => writeln!(f, "This authority names no terms.")?,
                }
                f.write_str(
                    "No account and no file were made. To accept the terms and make the \
                     account, run this again with --agree-to-terms.",
                )
            }
            Self::Exists => {
                f.write_str("The file is there already and stays as it is. No account was made.")
            }
            Self::File(reason) => {
                write!(f, "The file cannot be made: {reason}. No account was made.")
            }
            Self::NotPrivate => f.write_str(
                "In that folder others could read the file. No account was made. Pick a folder \
                 on a Linux disk.",
            ),
            Self::Authority(reason) => write!(f, "No account was made: {reason}."),
            Self::Unclear(reason) => write!(
                f,
                "There was no clear answer: {reason}. The authority may have made an account, but \
                 nobody has its key, so nobody can use it. You can run this again.",
            ),
            Self::NotSaved { account, reason } => write!(
                f,
                "The account {account} was made, but its key could not be saved: {reason}. Run \
                 this again for a new one.",
            ),
            Self::FileLeft {
                path,
                reason,
                because,
            } => {
                let holds = match **because {
                    Self::NotSaved { .. } => "It can hold the key of the account",
                    _ => "It is empty",
                };
                write!(
                    f,
                    "{because}\nThe file {} could not be removed: {reason}. {holds} and has to be \
                     deleted by hand.",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for AccountError {}

impl From<IssueError> for AccountError {
    fn from(error: IssueError) -> Self {
        Self::Authority(error)
    }
}

/// Make an account and save it in a new file that only its owner can read.
/// Returns the address of the account.
pub async fn make_account(request: &AccountRequest) -> Result<String, AccountError> {
    let directory = request.directory.parse::<http::Uri>();
    if !directory.is_ok_and(|address| address.scheme_str() == Some("https")) {
        return Err(AccountError::NotHttps);
    }
    make_with(request, Http::https_only()).await
}

async fn make_with(
    request: &AccountRequest,
    client: ClientBuilder,
) -> Result<String, AccountError> {
    let client = Http::new(client)?;
    let terms = read_terms(&client, &request.directory).await?;
    if !request.agree_to_terms {
        return Err(AccountError::TermsNotAccepted(terms));
    }

    // Before the account, because one whose key cannot be saved is lost
    let mut file = NewFile::create(&request.out)?;
    let result = ask_and_save(request, client, &mut file).await;
    result.map_err(|error| file.discard(error))
}

/// Have the account made, and fill the file
async fn ask_and_save(
    request: &AccountRequest,
    client: Http,
    file: &mut NewFile,
) -> Result<String, AccountError> {
    let (account, credentials) = Account::builder_with_http(Box::new(client))
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            request.directory.clone(),
            None,
        )
        .await
        .map_err(|error| no_account(error.into()))?;

    serde_json::to_string(&credentials)
        .map_err(io::Error::from)
        .and_then(|credentials| save(file, &request.directory, &credentials))
        .map_err(|error| AccountError::NotSaved {
            account: account.id().to_string(),
            reason: error.kind(),
        })?;
    Ok(account.id().to_string())
}

/// Why asking for an account failed. Only a refusal says that there is none.
fn no_account(error: IssueError) -> AccountError {
    match &error {
        IssueError::RateLimited => AccountError::Authority(error),
        IssueError::Refused(Some(problem)) if problem != "serverInternal" => {
            AccountError::Authority(error)
        }
        _ => AccountError::Unclear(error),
    }
}

/// The address of the authority's terms. Fails unless there is a directory at
/// this address.
async fn read_terms(client: &Http, directory: &str) -> Result<Option<String>, AccountError> {
    let request = http::Request::get(directory)
        .header(http::header::USER_AGENT, USER_AGENT)
        .body(BodyWrapper::<Bytes>::default())
        .map_err(|_| AccountError::NoDirectory)?;
    let mut answer = client.request(request).await.map_err(IssueError::from)?;
    match answer.parts.status {
        http::StatusCode::OK => {}
        http::StatusCode::TOO_MANY_REQUESTS => return Err(IssueError::RateLimited.into()),
        status if status.is_server_error() => return Err(IssueError::Unreachable.into()),
        _ => return Err(AccountError::NoDirectory),
    }

    let body = answer.body.into_bytes().await;
    let directory: Value = body
        .ok()
        .and_then(|body| serde_json::from_slice(&body).ok())
        .ok_or(AccountError::NoDirectory)?;
    if !["newNonce", "newAccount", "newOrder"]
        .iter()
        .all(|name| directory[name].is_string())
    {
        return Err(AccountError::NoDirectory);
    }

    match &directory["meta"]["termsOfService"] {
        Value::Null => Ok(None),
        // As an address it has no control characters, so it can be printed
        Value::String(terms) => Url::parse(terms)
            .map(|terms| Some(terms.into()))
            .map_err(|_| AccountError::NoDirectory),
        _ => Err(AccountError::NoDirectory),
    }
}

/// Fill the file and read it back the way the worker does. The errors do not
/// quote what is in it.
fn save(file: &mut NewFile, directory: &str, credentials: &str) -> io::Result<()> {
    writeln!(file.file, "{credentials}")?;
    file.file.sync_all()?;

    AcmeIssuer::new(&FeaturesTv {
        acme_directory: directory.to_string(),
        acme_credentials: fs::read_to_string(&file.path)?,
        ..Default::default()
    })
    .map_err(|_| io::ErrorKind::InvalidData)?;
    file.keep = true;
    Ok(())
}

/// A file made here, removed again unless it is to be kept
struct NewFile {
    file: File,
    path: PathBuf,
    keep: bool,
}

impl NewFile {
    /// Make an empty file only its owner can read. One that is there already is
    /// not touched, and links are not followed.
    fn create(path: &Path) -> Result<Self, AccountError> {
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

        let file = options.open(path).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => AccountError::Exists,
            reason => AccountError::File(reason),
        })?;
        let file = Self {
            file,
            path: path.to_path_buf(),
            keep: false,
        };

        // Not every disk knows permissions, a Windows one under WSL for example
        if !file.file.metadata().is_ok_and(|file| only_owner(&file)) {
            return Err(file.discard(AccountError::NotPrivate));
        }
        Ok(file)
    }

    /// Remove the file because of this error. If it stays, the error says so.
    fn discard(mut self, because: AccountError) -> AccountError {
        self.keep = true;
        match fs::remove_file(&self.path) {
            Ok(()) => because,
            Err(error) => AccountError::FileLeft {
                path: self.path.clone(),
                reason: error.kind(),
                because: Box::new(because),
            },
        }
    }
}

/// For a panic; otherwise `discard` does it
impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Whether nobody but the owner may do anything with a file
#[cfg(unix)]
fn only_owner(file: &Metadata) -> bool {
    std::os::unix::fs::PermissionsExt::mode(&file.permissions()) & 0o077 == 0
}

#[cfg(not(unix))]
fn only_owner(_: &Metadata) -> bool {
    false
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        sync::{Arc, Mutex},
    };

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use instant_acme::{Identifier, NewOrder};
    use rand::{rngs::OsRng, Rng};
    use reqwest::Client;
    use serde_json::json;

    use super::*;
    use crate::testing::{FakeAnswer, FakeHttp, FakeRequest};

    const TERMS: &str = "https://authority.example/terms.pdf";

    /// An empty folder, removed at the end
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let name = format!("tv-acme-account-{:016x}", OsRng.gen::<u64>());
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self) -> PathBuf {
            self.0.join("account.json")
        }

        fn is_empty(&self) -> bool {
            fs::read_dir(&self.0).unwrap().next().is_none()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The directory of an authority, with this for its terms
    fn directory(base: &str, terms: &str) -> Value {
        json!({
            "newNonce": format!("{base}/nonce"),
            "newAccount": format!("{base}/account"),
            "newOrder": format!("{base}/order"),
            "meta": { "termsOfService": terms },
        })
    }

    /// An authority on this computer
    struct Authority {
        http: FakeHttp,
        /// Method and path of every request
        requests: Arc<Mutex<Vec<String>>>,
        /// Payload of every new account
        accounts: Arc<Mutex<Vec<Value>>>,
    }

    impl Authority {
        async fn new() -> Self {
            Self::with(|_| None).await
        }

        /// `other` may answer first
        async fn with(
            other: impl Fn(&FakeRequest) -> Option<FakeAnswer> + Send + Sync + 'static,
        ) -> Self {
            let requests = Arc::new(Mutex::new(vec![]));
            let accounts = Arc::new(Mutex::new(vec![]));
            let (asked, made) = (requests.clone(), accounts.clone());
            let http = FakeHttp::start(move |request| {
                let base = &request.base;
                asked
                    .lock()
                    .unwrap()
                    .push(format!("{} {}", request.method, request.path));

                let answer = other(&request).unwrap_or_else(|| match request.path.as_str() {
                    "/directory" => FakeAnswer::json(200, directory(base, TERMS)),
                    "/nonce" => FakeAnswer::text(200, ""),
                    "/account" => {
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        let payload = URL_SAFE_NO_PAD
                            .decode(body["payload"].as_str().unwrap())
                            .unwrap();
                        made.lock()
                            .unwrap()
                            .push(serde_json::from_slice(&payload).unwrap());
                        FakeAnswer::json(201, json!({}))
                            .with("location", format!("{base}/account/1"))
                    }
                    other => panic!("{other} was not expected"),
                });
                answer.with("replay-nonce", "nonce".to_string())
            })
            .await;

            Self {
                http,
                requests,
                accounts,
            }
        }

        fn directory(&self) -> String {
            format!("{}/directory", self.http.url)
        }

        fn request(&self, out: PathBuf) -> AccountRequest {
            AccountRequest {
                directory: self.directory(),
                agree_to_terms: true,
                out,
            }
        }

        /// Whether it was asked for an account, whatever the answer was
        fn was_asked(&self) -> bool {
            let requests = self.requests.lock().unwrap();
            requests.contains(&"POST /account".to_string())
        }
    }

    async fn make(request: &AccountRequest) -> Result<String, AccountError> {
        make_with(request, Client::builder().no_proxy()).await
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// The private key in saved credentials
    fn key(credentials: &str) -> String {
        let credentials: Value = serde_json::from_str(credentials).unwrap();
        let key = credentials["key_pkcs8"].as_str().unwrap().to_string();
        assert!(key.len() > 100);
        key
    }

    /// Fails if: an account or a file is made for somebody who did not accept
    /// the terms, or their address is not shown.
    #[tokio::test]
    async fn nothing_is_made_without_consent() {
        let (authority, folder) = (Authority::new().await, Folder::new());
        let mut request = authority.request(folder.file());
        request.agree_to_terms = false;

        let error = make(&request).await.unwrap_err();
        assert_eq!(
            error,
            AccountError::TermsNotAccepted(Some(TERMS.to_string()))
        );
        let text = error.to_string();
        assert!(
            text.contains(TERMS) && text.contains("No account and no file were made"),
            "{text}"
        );
        assert_eq!(*authority.requests.lock().unwrap(), ["GET /directory"]);
        assert!(folder.is_empty());

        // The control. The consent is passed on.
        request.agree_to_terms = true;
        let address = make(&request).await.unwrap();
        assert_eq!(address, format!("{}/account/1", authority.http.url));
        let accounts = authority.accounts.lock().unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["termsOfServiceAgreed"], json!(true));
    }

    /// Fails if: a file that is there is changed, a link is followed, or an
    /// account is made that cannot be saved.
    #[tokio::test]
    async fn a_file_that_is_there_stays_as_it_is() {
        let (authority, folder) = (Authority::new().await, Folder::new());
        let there = folder.file();
        fs::write(&there, "another account").unwrap();
        let (link, elsewhere) = (folder.0.join("link"), folder.0.join("elsewhere"));
        symlink(&elsewhere, &link).unwrap();

        for out in [&there, &link] {
            let error = make(&authority.request(out.clone())).await.unwrap_err();
            assert_eq!(error, AccountError::Exists);
        }
        let result = make(&authority.request(folder.0.join("none/account.json"))).await;
        assert_eq!(result, Err(AccountError::File(io::ErrorKind::NotFound)));

        assert_eq!(fs::read_to_string(&there).unwrap(), "another account");
        assert!(!elsewhere.exists());
        assert!(!authority.was_asked());
    }

    /// Fails if: somebody else can read the file at any time, also before there
    /// is something in it.
    #[tokio::test]
    async fn only_the_owner_can_read_the_file() {
        let folder = Folder::new();
        let seen = Arc::new(Mutex::new(vec![]));
        let (path, modes) = (folder.file(), seen.clone());
        let authority = Authority::with(move |request| {
            if request.path == "/account" {
                let empty = fs::read(&path).unwrap().is_empty();
                modes.lock().unwrap().push((mode(&path), empty));
            }
            None
        })
        .await;

        make(&authority.request(folder.file())).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [(0o600, true)]);
        assert_eq!(mode(&folder.file()), 0o600);
    }

    /// Fails if: a file that others can read passes for a private one.
    #[test]
    fn a_file_for_others_is_noticed() {
        let folder = Folder::new();
        let path = folder.file();
        fs::write(&path, "").unwrap();
        for (mode, private) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o777, false),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let file = fs::metadata(&path).unwrap();
            assert_eq!(only_owner(&file), private, "{mode:o}");
        }
    }

    /// Fails if: a file stays behind without an account, an account that may
    /// exist is denied, or the text says more than the kind of the refusal.
    #[tokio::test]
    async fn no_file_stays_when_there_is_no_account() {
        type Answer = fn() -> FakeAnswer;
        fn problem(status: u16, name: &str) -> FakeAnswer {
            FakeAnswer::json(
                status,
                json!({
                    "type": format!("urn:ietf:params:acme:error:{name}"),
                    "detail": "secret detail 9.8.7.6",
                }),
            )
        }

        let refused = |name: &str| IssueError::Refused(Some(name.to_string()));
        let cases: [(&str, Answer, AccountError); 6] = [
            (
                "/account",
                || problem(403, "unauthorized"),
                AccountError::Authority(refused("unauthorized")),
            ),
            (
                "/account",
                || problem(429, "rateLimited"),
                AccountError::Authority(IssueError::RateLimited),
            ),
            (
                "/account",
                || problem(500, "serverInternal"),
                AccountError::Unclear(refused("serverInternal")),
            ),
            // An account without an address
            (
                "/account",
                || FakeAnswer::json(201, json!({})),
                AccountError::Unclear(IssueError::Unreachable),
            ),
            // The connection ends without an answer
            (
                "/account",
                || panic!("no answer, on purpose"),
                AccountError::Unclear(IssueError::Unreachable),
            ),
            (
                "/nonce",
                || FakeAnswer::text(500, ""),
                AccountError::Unclear(IssueError::Unreachable),
            ),
        ];

        let folder = Folder::new();
        for (path, answer, error) in cases {
            let authority =
                Authority::with(move |request| (request.path == path).then(answer)).await;
            let result = make(&authority.request(folder.file())).await.unwrap_err();
            assert_eq!(result, error);
            let text = result.to_string();
            assert!(!text.contains("9.8.7.6"), "{text}");
            let clear = matches!(error, AccountError::Authority(_));
            assert_eq!(text.contains("No account was made"), clear, "{text}");
            assert_eq!(text.contains("may have made an account"), !clear, "{text}");
            assert!(folder.is_empty(), "{result}");
        }

        // So the same name can be used again
        let authority = Authority::new().await;
        make(&authority.request(folder.file())).await.unwrap();
        assert!(!folder.is_empty());
    }

    /// Fails if: a file that cannot be written or that the worker could not use
    /// passes for a good one, or stays.
    #[tokio::test]
    async fn no_file_stays_when_it_is_not_good() {
        let (authority, folder) = (Authority::new().await, Folder::new());
        make(&authority.request(folder.file())).await.unwrap();
        let good = fs::read_to_string(folder.file()).unwrap();
        let own = authority.directory();

        let path = folder.0.join("next.json");
        let next = || NewFile::create(&path).unwrap();
        save(&mut next(), &own, &good).expect("the control");
        assert!(path.exists());
        fs::remove_file(&path).unwrap();

        // Open for reading only, so nothing can be written
        let mut closed = next();
        closed.file = File::open(&path).unwrap();
        assert!(save(&mut closed, &own, &good).is_err());
        drop(closed);
        assert!(!path.exists());

        for (directory, credentials) in [
            ("https://another.example/directory", good.as_str()),
            (own.as_str(), &good[..good.len() / 2]),
            (own.as_str(), ""),
        ] {
            let error = save(&mut next(), directory, credentials).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!path.exists());
        }
    }

    /// Fails if: the key shows up in what is returned or printed, or an account
    /// that was made for nothing or a file that is still there goes unmentioned.
    #[tokio::test]
    async fn the_key_is_only_in_the_file() {
        let folder = Folder::new();
        let moved = folder.0.join("moved.json");
        let (from, to) = (folder.file(), moved.clone());
        // The file goes elsewhere while the account is made, so it is written
        // but not found again
        let authority = Authority::with(move |request| {
            if request.path == "/account" {
                fs::rename(&from, &to).unwrap();
            }
            None
        })
        .await;
        let request = authority.request(folder.file());
        let error = make(&request).await.unwrap_err();
        let account = format!("{}/account/1", authority.http.url);
        let not_found = io::ErrorKind::NotFound;
        assert!(
            error
                == AccountError::FileLeft {
                    path: folder.file(),
                    reason: not_found,
                    because: Box::new(AccountError::NotSaved {
                        account: account.clone(),
                        reason: not_found,
                    }),
                }
        );
        let text = error.to_string();
        assert!(text.contains(&account), "no address");
        assert!(text.contains(&folder.file().display().to_string()));
        assert!(text.contains("can hold the key") && text.contains("has to be deleted"));
        let lost = fs::read_to_string(&moved).unwrap();

        let authority = Authority::new().await;
        let address = make(&authority.request(folder.file())).await.unwrap();
        let good = fs::read_to_string(folder.file()).unwrap();
        let mut next = NewFile::create(&folder.0.join("next.json")).unwrap();
        let not_loaded = save(&mut next, "https://another.example/directory", &good).unwrap_err();

        let shown = [
            error.to_string(),
            format!("{error:?}"),
            format!("{request:?}"),
            address,
            not_loaded.to_string(),
            format!("{not_loaded:?}"),
        ];
        for key in [key(&lost), key(&good)] {
            for text in &shown {
                assert!(!text.contains(&key[..16]), "the key is in it");
                assert!(!text.contains(&key[key.len() - 16..]), "its end is in it");
            }
        }
    }

    /// Fails if: an empty file that cannot be removed goes unmentioned, or is
    /// said to hold a key.
    #[tokio::test]
    async fn an_empty_file_that_stays_is_named() {
        let folder = Folder::new();
        let (from, to) = (folder.file(), folder.0.join("moved.json"));
        let authority = Authority::with(move |request| {
            (request.path == "/account").then(|| {
                fs::rename(&from, &to).unwrap();
                FakeAnswer::json(201, json!({}))
            })
        })
        .await;
        let error = make(&authority.request(folder.file())).await.unwrap_err();
        let text = error.to_string();
        assert!(matches!(error, AccountError::FileLeft { .. }), "{text}");
        assert!(text.contains("may have made an account"), "{text}");
        assert!(text.contains(&folder.file().display().to_string()));
        assert!(text.contains("It is empty"), "{text}");
    }

    /// Fails if: an authority that is busy or down is taken for a wrong address.
    #[tokio::test]
    async fn a_busy_authority_is_not_a_wrong_address() {
        type Answer = fn(&FakeRequest) -> Option<FakeAnswer>;
        let cases: [(Answer, IssueError); 3] = [
            (|_| Some(FakeAnswer::text(429, "")), IssueError::RateLimited),
            (|_| Some(FakeAnswer::text(500, "")), IssueError::Unreachable),
            (|_| Some(FakeAnswer::text(503, "")), IssueError::Unreachable),
        ];
        let folder = Folder::new();
        for (answer, error) in cases {
            let authority = Authority::with(answer).await;
            let result = make(&authority.request(folder.file())).await;
            assert_eq!(result, Err(AccountError::Authority(error)));
            assert!(!authority.was_asked());
            assert!(folder.is_empty());
        }
    }

    /// Fails if: the worker cannot use the saved account, or uses it at another
    /// authority.
    #[tokio::test]
    async fn the_worker_can_use_the_file() {
        let (authority, folder) = (Authority::new().await, Folder::new());
        let address = make(&authority.request(folder.file())).await.unwrap();
        let settings = |directory: String| FeaturesTv {
            acme_directory: directory,
            acme_credentials: fs::read_to_string(folder.file()).unwrap(),
            ..Default::default()
        };

        let cfg = settings(authority.directory());
        assert!(AcmeIssuer::new(&cfg).is_ok());
        let issuer = AcmeIssuer::with_client(&cfg, Client::builder().no_proxy()).unwrap();
        assert_eq!(issuer.account().await.unwrap().id(), address);

        let other = settings("https://another.example/directory".to_string());
        assert_eq!(AcmeIssuer::new(&other).err(), Some(IssueError::Settings));
    }

    /// Fails if: an open connection is used, or something that is no directory
    /// gets as far as a file or an account.
    #[tokio::test]
    async fn a_wrong_directory_is_refused() {
        let folder = Folder::new();
        let authority = Authority::new().await;
        for directory in [
            authority.directory().as_str(),
            "",
            "acme.example/directory",
            "https://",
            " https://acme.example/directory",
            "file:///etc/passwd",
        ] {
            let result = make_account(&AccountRequest {
                directory: directory.to_string(),
                ..authority.request(folder.file())
            })
            .await;
            assert_eq!(result, Err(AccountError::NotHttps), "{directory}");
        }
        assert!(authority.requests.lock().unwrap().is_empty());

        type Answer = fn(&FakeRequest) -> Option<FakeAnswer>;
        let cases: [(&str, Answer); 6] = [
            ("not found", |request| {
                // The rest of the answer is right
                (request.path == "/directory")
                    .then(|| FakeAnswer::json(404, directory(&request.base, TERMS)))
            }),
            ("moved", |request| {
                // To an address where there is one
                let to = format!("{}/directory?moved=1", request.base);
                (request.path == "/directory" && request.query("moved").is_none())
                    .then(|| FakeAnswer::text(302, "").with("location", to))
            }),
            ("a page", |_| Some(FakeAnswer::text(200, "<html></html>"))),
            ("empty", |_| Some(FakeAnswer::json(200, json!({})))),
            ("a list", |_| Some(FakeAnswer::json(200, json!([])))),
            ("odd terms", |request| {
                (request.path == "/directory")
                    .then(|| FakeAnswer::json(200, directory(&request.base, "\u{1b}[2J")))
            }),
        ];
        for (what, answer) in cases {
            let authority = Authority::with(answer).await;
            let result = make(&authority.request(folder.file())).await;
            assert_eq!(result, Err(AccountError::NoDirectory), "{what}");
            assert!(!authority.was_asked(), "{what}");
            assert!(folder.is_empty(), "{what}");
        }
    }

    /// Against Pebble on this computer. Needs `TV_PEBBLE_DIRECTORY` and
    /// `TV_PEBBLE_CA` (the certificate Pebble is signed with).
    ///
    /// Fails if: an authority other than the fake one makes no account, or takes
    /// no order from the saved one.
    #[tokio::test]
    #[ignore = "needs Pebble running, see the text above"]
    async fn pebble_makes_the_account() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let directory = var("TV_PEBBLE_DIRECTORY");
        assert!(directory.starts_with("https://127.0.0.1:"), "{directory}");
        let root = fs::read(var("TV_PEBBLE_CA")).unwrap();
        let client = || {
            Http::https_only()
                .no_proxy()
                .tls_certs_only([reqwest::Certificate::from_pem(&root).unwrap()])
        };

        let folder = Folder::new();
        let mut request = AccountRequest {
            directory: directory.clone(),
            agree_to_terms: false,
            out: folder.file(),
        };
        let refused = make_with(&request, client()).await;
        assert!(
            matches!(refused, Err(AccountError::TermsNotAccepted(Some(_)))),
            "{refused:?}"
        );
        assert!(folder.is_empty());

        request.agree_to_terms = true;
        let address = make_with(&request, client()).await.unwrap();
        assert_eq!(mode(&folder.file()), 0o600);

        let cfg = FeaturesTv {
            acme_directory: directory,
            acme_credentials: fs::read_to_string(folder.file()).unwrap(),
            ..Default::default()
        };
        let issuer = AcmeIssuer::with_client(&cfg, client()).unwrap();
        let account = issuer.account().await.unwrap();
        assert_eq!(account.id(), address);
        let names = [Identifier::Dns("abcdefgh.sloga.tv".to_string())];
        assert!(account.new_order(&NewOrder::new(&names)).await.is_ok());

        // Without its certificate it is not an authority to trust
        fs::remove_file(folder.file()).unwrap();
        assert_eq!(
            make_account(&request).await,
            Err(AccountError::Authority(IssueError::Unreachable))
        );
        assert!(folder.is_empty());
    }
}
